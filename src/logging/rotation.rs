use anyhow::{Result, bail, ensure};
use flate2::{Compression, write::GzEncoder};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Rotation {
    pub max_bytes: u64,
    pub interval_seconds: u64,
    pub keep: usize,
    pub gzip: bool,
}
impl Rotation {
    pub fn parse(args: &[String]) -> Result<Self> {
        if args == ["off"] {
            return Ok(Self::default());
        }
        ensure!(
            !args.is_empty(),
            "rgnix_log_rotation expects off or size=N interval=TIME keep=N gzip=on|off"
        );
        let mut policy = Self {
            keep: 7,
            ..Self::default()
        };
        let mut seen = BTreeSet::new();
        for arg in args {
            let Some((key, value)) = arg.split_once('=') else {
                bail!("rotation options require key=value");
            };
            ensure!(seen.insert(key), "duplicate rotation option {key}");
            match key {
                "size" => {
                    policy.max_bytes = crate::config::size(value)?;
                    ensure!(
                        (1..=1024 * 1024 * 1024 * 1024).contains(&policy.max_bytes),
                        "rotation size must be 1 byte..1 TiB"
                    );
                }
                "interval" => {
                    ensure!(!value.ends_with("ms"), "rotation interval must be 1s..365d");
                    policy.interval_seconds = crate::config::duration(value)?.as_secs();
                    ensure!(
                        (1..=365 * 86400).contains(&policy.interval_seconds),
                        "rotation interval must be 1s..365d"
                    );
                }
                "keep" => {
                    policy.keep = value.parse()?;
                    ensure!(
                        (1..=1000).contains(&policy.keep),
                        "rotation keep must be 1..1000"
                    );
                }
                "gzip" => {
                    policy.gzip = match value {
                        "on" => true,
                        "off" => false,
                        _ => bail!("rotation gzip must be on or off"),
                    }
                }
                _ => bail!("unsupported rotation option {key}"),
            }
        }
        ensure!(
            policy.max_bytes > 0 || policy.interval_seconds > 0,
            "rotation requires size or interval"
        );
        Ok(policy)
    }
    fn period(&self, time: SystemTime) -> u64 {
        time.duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / self.interval_seconds.max(1)
    }
    pub(super) fn enabled(&self) -> bool {
        self.max_bytes > 0 || self.interval_seconds > 0
    }
}

pub(super) struct FileSink {
    file: io::BufWriter<File>,
    bytes_written: u64,
    is_regular_file: bool,
    period: u64,
    policy: Rotation,
    consecutive_rotate_failures: u32,
    rotate_retry_after: Option<Instant>,
}

fn hard_link_fallback_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(libc::EPERM | libc::EXDEV | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK)
    )
}

fn archive_with_fallback(
    path: &Path,
    mut sequence: u64,
    replacement: tempfile::NamedTempFile,
    allow_hard_link: bool,
) -> io::Result<PathBuf> {
    let mut use_rename = !allow_hard_link;
    let archive = loop {
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("log archive sequence exhausted"))?;
        let name = archive_path(path, sequence);
        if !use_rename {
            match fs::hard_link(path, &name) {
                Ok(()) => break name,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) if hard_link_fallback_error(&e) => {
                    use_rename = true;
                }
                Err(e) => return Err(e),
            }
        }
        if fs::symlink_metadata(&name).is_ok() {
            continue;
        }
        fs::rename(path, &name)?;
        break name;
    };
    // Preserve the old inode before atomically publishing the new file. If publication
    // fails, restore the active path on rename fallback or remove the extra hard link.
    if let Err(e) = replacement.persist(path) {
        if use_rename {
            let _ = fs::rename(&archive, path);
        } else {
            let _ = fs::remove_file(&archive);
        }
        return Err(e.error);
    }
    Ok(archive)
}

pub(super) fn open_file(path: &Path) -> io::Result<File> {
    super::inherited_stdio(path)
        .unwrap_or_else(|| OpenOptions::new().create(true).append(true).open(path))
}

impl FileSink {
    pub fn open(path: &Path, policy: &Rotation) -> io::Result<Self> {
        let file = open_file(path)?;
        let meta = file.metadata()?;
        let modified = meta.modified().unwrap_or_else(|_| SystemTime::now());
        Ok(Self {
            bytes_written: meta.len(),
            is_regular_file: meta.is_file(),
            file: io::BufWriter::with_capacity(64 * 1024, file),
            period: policy.period(modified),
            policy: policy.clone(),
            consecutive_rotate_failures: 0,
            rotate_retry_after: None,
        })
    }

    pub fn write(&mut self, line: &str) -> io::Result<()> {
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.bytes_written = self.bytes_written.saturating_add(line.len() as u64 + 1);
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    pub fn set_policy(&mut self, policy: &Rotation) {
        if &self.policy != policy {
            self.period = policy.period(
                self.file
                    .get_ref()
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or_else(|_| SystemTime::now()),
            );
            self.policy = policy.clone();
            self.consecutive_rotate_failures = 0;
            self.rotate_retry_after = None;
        }
    }

    /// Rotate before appending a complete record. Special files and symlinks are never renamed.
    pub fn rotate_if_needed(
        &mut self,
        path: &Path,
        incoming: usize,
    ) -> io::Result<Option<PathBuf>> {
        if !self.policy.enabled() || !self.is_regular_file {
            return Ok(None);
        }
        if let Some(until) = self.rotate_retry_after
            && Instant::now() < until
        {
            return Ok(None);
        }
        // P26: Fast-path size & time check in memory; avoid fstat(2) on every log line.
        let size_due_est = self.policy.max_bytes > 0
            && self.bytes_written.saturating_add(incoming as u64) > self.policy.max_bytes;
        let now = if self.policy.interval_seconds > 0 || size_due_est {
            self.policy.period(SystemTime::now())
        } else {
            self.period
        };
        let time_due = self.policy.interval_seconds > 0 && now > self.period;
        if !size_due_est && !time_due {
            return Ok(None);
        }
        match self.try_rotate(path, incoming, now, time_due) {
            Ok(Some(archive)) => {
                self.consecutive_rotate_failures = 0;
                self.rotate_retry_after = None;
                Ok(Some(archive))
            }
            Ok(None) => {
                self.consecutive_rotate_failures = 0;
                self.rotate_retry_after = None;
                Ok(None)
            }
            Err(err) => {
                self.consecutive_rotate_failures =
                    self.consecutive_rotate_failures.saturating_add(1);
                // Allow the first failure to retry immediately (supporting prompt
                // directory repair), then back off exponentially up to 5s on
                // persistent filesystem errors to prevent per-line rotation storms.
                if self.consecutive_rotate_failures >= 2 {
                    let shift = (self.consecutive_rotate_failures - 2).min(6);
                    let backoff =
                        Duration::from_millis(100u64 << shift).min(Duration::from_secs(5));
                    self.rotate_retry_after = Some(Instant::now() + backoff);
                }
                Err(err)
            }
        }
    }

    fn try_rotate(
        &mut self,
        path: &Path,
        incoming: usize,
        now: u64,
        time_due: bool,
    ) -> io::Result<Option<PathBuf>> {
        self.file.flush()?;
        let metadata = self.file.get_ref().metadata()?;
        if !metadata.is_file() {
            self.is_regular_file = false;
            return Ok(None);
        }
        self.bytes_written = metadata.len();
        if metadata.len() == 0 {
            self.period = now;
            return Ok(None);
        }
        let size_due = self.policy.max_bytes > 0
            && metadata.len().saturating_add(incoming as u64) > self.policy.max_bytes;
        if !size_due && !time_due {
            return Ok(None);
        }
        let current = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // External logrotate moved/unlinked the file without recreating it yet.
                *self = Self::open(path, &self.policy)?;
                return Ok(None);
            }
            Err(e) => return Err(e),
        };
        if !current.is_file() {
            return Ok(None);
        }
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            // An external rename/create must not archive a file we have never written.
            *self = Self::open(path, &self.policy)?;
            return Ok(None);
        }
        let parent = parent_dir(path);
        let replacement = tempfile::NamedTempFile::new_in(parent)?;
        replacement
            .as_file()
            .set_permissions(metadata.permissions())?;
        let mut writer_opts = OpenOptions::new();
        writer_opts.append(true);
        #[cfg(unix)]
        writer_opts.custom_flags(libc::O_NOFOLLOW);
        let writer = writer_opts.open(replacement.path())?;
        let archives = archives(path)?;
        let sequence = archives.last_key_value().map_or(0, |(n, _)| *n);
        let archive = archive_with_fallback(path, sequence, replacement, true)?;
        self.file = io::BufWriter::with_capacity(64 * 1024, writer);
        self.bytes_written = 0;
        self.period = now;
        Ok(Some(archive))
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn archive_path(path: &Path, sequence: u64) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".rgnix.{sequence:020}"));
    PathBuf::from(name)
}

fn archives(path: &Path) -> io::Result<BTreeMap<u64, Vec<PathBuf>>> {
    let mut entries: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    let prefix = format!(
        "{}.rgnix.",
        path.file_name().unwrap_or_default().to_string_lossy()
    );
    for item in fs::read_dir(parent_dir(path))? {
        let item = item?;
        let filename = item.file_name();
        let Some(filename) = filename.to_str() else {
            continue;
        };
        let Some(number) = filename.strip_prefix(&prefix) else {
            continue;
        };
        let number = number.strip_suffix(".gz").unwrap_or(number);
        if number.len() != 20
            || !number.bytes().all(|b| b.is_ascii_digit())
            || !item.file_type()?.is_file()
        {
            continue;
        }
        if let Ok(number) = number.parse::<u64>() {
            entries.entry(number).or_default().push(item.path());
        }
    }
    Ok(entries)
}

pub(super) fn compress(path: &Path) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let input = opts.open(path)?;
    let meta = input.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rotated log archive is not a regular file",
        ));
    }
    let output = tempfile::NamedTempFile::new_in(parent_dir(path))?;
    output.as_file().set_permissions(meta.permissions())?;
    let mut gzip = GzEncoder::new(output, Compression::fast());
    // Bound compression read to the snapshot file size (+ small headroom, max 4 GiB) so a
    // malicious or externally growing file cannot exhaust disk space or stall file-logs-bg.
    let limit = meta
        .len()
        .saturating_add(16 * 1024 * 1024)
        .min(4 * 1024 * 1024 * 1024);
    let mut bounded = io::Read::take(input, limit);
    io::copy(&mut bounded, &mut gzip)?;
    let output = gzip.finish()?;
    let mut name = path.as_os_str().to_os_string();
    name.push(".gz");
    output
        .persist_noclobber(PathBuf::from(name))
        .map_err(|e| e.error)?;
    fs::remove_file(path)
}

pub(super) fn prune(path: &Path, keep: usize) -> io::Result<()> {
    let archives = archives(path)?;
    for (_, paths) in archives.iter().take(archives.len().saturating_sub(keep)) {
        for archive in paths {
            fs::remove_file(archive)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_dir_handles_relative_bare_filenames() {
        assert_eq!(parent_dir(Path::new("access.log")), Path::new("."));
        assert_eq!(parent_dir(Path::new("")), Path::new("."));
        assert_eq!(parent_dir(Path::new("./access.log")), Path::new("."));
        assert_eq!(parent_dir(Path::new("logs/access.log")), Path::new("logs"));
        assert_eq!(
            parent_dir(Path::new("/var/log/rgnix/access.log")),
            Path::new("/var/log/rgnix")
        );
        // Verify resolved parent_dir actually works with read_dir and NamedTempFile.
        assert!(fs::read_dir(parent_dir(Path::new("access.log"))).is_ok());
    }

    #[test]
    fn rotate_compress_and_prune_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let policy = Rotation {
            max_bytes: 32,
            interval_seconds: 0,
            keep: 2,
            gzip: true,
        };
        let mut sink = FileSink::open(&path, &policy).unwrap();
        for i in 0..6 {
            let line = format!("request-{i}-payload-0123456789abcdef");
            if let Some(archive) = sink.rotate_if_needed(&path, line.len() + 1).unwrap() {
                compress(&archive).unwrap();
                prune(&path, policy.keep).unwrap();
            }
            sink.write(&line).unwrap();
            sink.flush().unwrap();
        }
        let kept = archives(&path).unwrap();
        assert_eq!(kept.len(), 2);
        for paths in kept.values() {
            assert!(
                paths
                    .iter()
                    .all(|p| p.extension().is_some_and(|e| e == "gz"))
            );
        }
    }

    #[test]
    fn rename_fallback_rotates_cleanly_when_hard_link_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fuse.log");
        fs::write(&path, "first-record\n").unwrap();
        let replacement = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let archive = archive_with_fallback(&path, 0, replacement, false).unwrap();
        assert_eq!(fs::read_to_string(&archive).unwrap(), "first-record\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        assert!(hard_link_fallback_error(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(hard_link_fallback_error(&io::Error::from_raw_os_error(
            libc::EXDEV
        )));
        assert!(hard_link_fallback_error(&io::Error::from_raw_os_error(
            libc::EOPNOTSUPP
        )));
    }

    #[test]
    fn persistent_rotation_failure_backs_off_after_second_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backoff.log");
        let policy = Rotation {
            max_bytes: 16,
            interval_seconds: 0,
            keep: 2,
            gzip: false,
        };
        let mut sink = FileSink::open(&path, &policy).unwrap();
        sink.write("0123456789abcdef0123").unwrap();
        sink.flush().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o500)).unwrap();
        // Failure #1 returns Err and allows immediate retry after repair.
        let r1 = sink.rotate_if_needed(&path, 20);
        assert!(r1.is_err());
        assert!(sink.rotate_retry_after.is_none());
        // Failure #2 activates exponential backoff so subsequent lines don't storm.
        let r2 = sink.rotate_if_needed(&path, 20);
        assert!(r2.is_err());
        assert!(sink.rotate_retry_after.is_some());
        // Within backoff window, rotate_if_needed returns Ok(None) immediately without syscalls.
        assert_eq!(sink.rotate_if_needed(&path, 20).unwrap(), None);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn rotation_reopens_cleanly_when_external_tool_unlinked_active_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("external.log");
        let policy = Rotation {
            max_bytes: 16,
            interval_seconds: 0,
            keep: 2,
            gzip: false,
        };
        let mut sink = FileSink::open(&path, &policy).unwrap();
        sink.write("0123456789abcdef0123").unwrap();
        sink.flush().unwrap();
        let moved = dir.path().join("external.log.1");
        fs::rename(&path, &moved).unwrap();
        assert_eq!(sink.rotate_if_needed(&path, 20).unwrap(), None);
        sink.write("fresh-after-unlink").unwrap();
        sink.flush().unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "fresh-after-unlink\n");
        assert_eq!(
            fs::read_to_string(&moved).unwrap(),
            "0123456789abcdef0123\n"
        );
    }

    #[test]
    fn prop_rotation_backoff_and_fallback_state_machine() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Dangling symlink collision avoidance on rename fallback (symlink_metadata check).
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sym.log");
        fs::write(&path, "payload\n").unwrap();
        let colliding = archive_path(&path, 1);
        std::os::unix::fs::symlink(dir.path().join("nonexistent-target"), &colliding).unwrap();
        let replacement = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let archive = archive_with_fallback(&path, 0, replacement, false).unwrap();
        assert_eq!(
            archive,
            archive_path(&path, 2),
            "rename fallback must skip dangling symlink at sequence 1"
        );
        assert_eq!(fs::read_to_string(&archive).unwrap(), "payload\n");

        // 2. Backoff state machine: Ok(None) after failure resets consecutive_rotate_failures!
        let dir2 = tempfile::tempdir().unwrap();
        let path2 = dir2.path().join("reset.log");
        let policy = Rotation {
            max_bytes: 16,
            interval_seconds: 0,
            keep: 2,
            gzip: false,
        };
        let mut sink = FileSink::open(&path2, &policy).unwrap();
        sink.write("0123456789abcdef0123").unwrap();
        sink.flush().unwrap();
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o500)).unwrap();
        assert!(sink.rotate_if_needed(&path2, 20).is_err());
        assert_eq!(sink.consecutive_rotate_failures, 1);
        assert!(sink.rotate_retry_after.is_none());
        // Simulate external truncation to 0 bytes -> try_rotate returns Ok(None) -> MUST reset failures!
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path2, "").unwrap();
        assert_eq!(sink.rotate_if_needed(&path2, 20).unwrap(), None);
        assert_eq!(
            sink.consecutive_rotate_failures, 0,
            "Ok(None) from healthy rotation check must reset consecutive_rotate_failures"
        );
        assert!(sink.rotate_retry_after.is_none());

        // 3. Saturated consecutive_rotate_failures (up to u32::MAX) never panics/overflows shift.
        sink.write("0123456789abcdef0123").unwrap();
        sink.flush().unwrap();
        sink.consecutive_rotate_failures = u32::MAX - 1;
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o500)).unwrap();
        let t0 = Instant::now();
        assert!(sink.rotate_if_needed(&path2, 20).is_err());
        assert_eq!(sink.consecutive_rotate_failures, u32::MAX);
        let until = sink.rotate_retry_after.expect("backoff must be armed");
        assert!(until >= t0 + Duration::from_millis(4900));
        assert!(until <= t0 + Duration::from_secs(6));
        // Policy change resets backoff state cleanly.
        let policy2 = Rotation {
            max_bytes: 32,
            ..policy
        };
        sink.set_policy(&policy2);
        assert_eq!(sink.consecutive_rotate_failures, 0);
        assert!(sink.rotate_retry_after.is_none());
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
}
