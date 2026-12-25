use anyhow::{Result, bail, ensure};
use flate2::{Compression, write::GzEncoder};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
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
        let current = fs::symlink_metadata(path)?;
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
        let writer = OpenOptions::new().append(true).open(replacement.path())?;
        let archives = archives(path)?;
        let mut sequence = archives.last_key_value().map_or(0, |(n, _)| *n);
        let archive = loop {
            sequence = sequence
                .checked_add(1)
                .ok_or_else(|| io::Error::other("log archive sequence exhausted"))?;
            let name = archive_path(path, sequence);
            match fs::hard_link(path, &name) {
                Ok(()) => break name,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        // Preserve the old inode before atomically publishing the new file. If publication
        // fails, the old writer and active pathname still work and no records are truncated.
        if let Err(e) = replacement.persist(path) {
            let _ = fs::remove_file(&archive);
            return Err(e.error);
        }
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
    let mut input = File::open(path)?;
    let output = tempfile::NamedTempFile::new_in(parent_dir(path))?;
    output
        .as_file()
        .set_permissions(input.metadata()?.permissions())?;
    let mut gzip = GzEncoder::new(output, Compression::fast());
    io::copy(&mut input, &mut gzip)?;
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
}
