use crate::{config::bundle::Bundle, model::RuntimeSnapshot, script::Compiler};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    sync::Arc,
};

#[derive(Clone, Serialize, Deserialize)]
struct Revision {
    version: u64,
    bundle: Arc<Bundle>,
}
#[derive(Default, Serialize, Deserialize)]
struct Journal {
    source: PathBuf,
    revisions: Vec<Revision>,
}
pub struct History {
    directory: PathBuf,
    journal: Journal,
    _lock: File,
}
fn read(directory: &Path) -> Result<Option<Journal>> {
    let path = directory.join("history.json");
    if !path.exists() {
        return Ok(None);
    }
    let bytes = crate::controls::read_bounded(&path, 64 * 1024 * 1024)?;
    let journal: Journal = serde_json::from_slice(&bytes)?;
    ensure!(journal.revisions.len() <= 9, "invalid history length");
    Ok(Some(journal))
}
fn canonical_or_parent(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(parent.join(path.file_name()?))
}
fn same_config_source(recorded: &Path, requested: &Path) -> bool {
    if recorded == requested {
        return true;
    }
    match (
        canonical_or_parent(recorded),
        canonical_or_parent(requested),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}
fn matches_source(recorded: &Path, requested: &Path, migrate_from: Option<&Path>) -> bool {
    same_config_source(recorded, requested)
        || migrate_from.is_some_and(|from| same_config_source(recorded, from))
}
fn mismatch_message(recorded: &Path, requested: &Path) -> String {
    format!(
        "history belongs to another configuration file (recorded {}, requested {}; migrate before switching the symlink with `rgnix migrate history --history-dir <dir> -c <config>`, or explicitly with `--from <previous>` / `--history-migrate-from <previous>`)",
        recorded.display(),
        requested.display()
    )
}
pub fn initial(
    source: &Path,
    directory: Option<&Path>,
    compiler: &Compiler,
) -> Result<RuntimeSnapshot> {
    initial_with_migration(source, directory, None, compiler)
}
pub fn initial_with_migration(
    source: &Path,
    directory: Option<&Path>,
    migrate_from: Option<&Path>,
    compiler: &Compiler,
) -> Result<RuntimeSnapshot> {
    if let Some(directory) = directory
        && let Some(journal) = read(directory)?
    {
        ensure!(
            matches_source(&journal.source, source, migrate_from),
            "{}",
            mismatch_message(&journal.source, source)
        );
        if let Some(last) = journal.revisions.last() {
            let mut snapshot = last.bundle.compile(compiler, last.version)?;
            // A restart restores the committed revision. Watch for subsequent
            // edits, without immediately replacing it with uncommitted files.
            snapshot.defense_watch_baseline = snapshot.defense_file_digests();
            return Ok(snapshot);
        }
    }
    // Capture first so the compiled configuration and its durable assets agree.
    Bundle::load(source, compiler, 1)
}
fn acquire_lock(lock: &File) -> Result<()> {
    let fd = lock.as_raw_fd();
    for attempt in 0..5 {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == std::io::ErrorKind::WouldBlock && attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            continue;
        }
        anyhow::bail!("history directory already in use");
    }
    anyhow::bail!("history directory already in use")
}

pub fn migrate(
    directory: &Path,
    source: &Path,
    previous: Option<&Path>,
) -> Result<serde_json::Value> {
    let logical = std::path::absolute(source)?;
    let previous = previous.map(std::path::absolute).transpose()?;
    std::fs::metadata(&logical)
        .with_context(|| format!("configuration file not found: {}", logical.display()))?;
    ensure!(
        directory.join("history.json").exists(),
        "history directory does not contain history.json"
    );
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("lock"))?;
    acquire_lock(&lock)?;
    let mut journal =
        read(directory)?.context("history directory does not contain history.json")?;
    ensure!(
        matches_source(&journal.source, &logical, previous.as_deref()),
        "{}",
        mismatch_message(&journal.source, &logical)
    );
    let previous_source = journal.source.clone();
    let migrated = previous_source != logical;
    if migrated {
        journal.source = logical.clone();
        crate::controls::write_atomic(
            &directory.join("history.json"),
            &serde_json::to_vec(&journal)?,
            Some(0o600),
            true,
        )?;
    }
    let versions: Vec<u64> = journal.revisions.iter().map(|r| r.version).collect();
    Ok(serde_json::json!({
        "kind": "history-migration",
        "compatible": true,
        "history_dir": directory,
        "previous_source": previous_source,
        "source": logical,
        "migrated": migrated,
        "versions": versions,
    }))
}
fn verify_existing_dir_chmod(
    directory: &Path,
    chmod_result: std::io::Result<()>,
    mode: u32,
) -> Result<()> {
    match chmod_result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            ensure!(
                mode & 0o007 == 0,
                "history directory {} must not be world-accessible (mode {:04o}): {err}",
                directory.display(),
                mode & 0o7777
            );
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

impl History {
    pub fn open(directory: &Path, source: &Path) -> Result<Self> {
        Self::open_with_migration(directory, source, None)
    }
    pub fn open_with_migration(
        directory: &Path,
        source: &Path,
        migrate_from: Option<&Path>,
    ) -> Result<Self> {
        let existed = directory.exists();
        std::fs::create_dir_all(directory)?;
        if !existed {
            std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))?;
        } else {
            let chmod_result =
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700));
            let mode = std::fs::metadata(directory)?.permissions().mode();
            verify_existing_dir_chmod(directory, chmod_result, mode)?;
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(directory.join("lock"))?;
        acquire_lock(&lock)?;
        let existing = read(directory)?;
        let had_existing = existing.is_some();
        let mut journal = existing.unwrap_or_else(|| Journal {
            source: source.into(),
            ..Default::default()
        });
        ensure!(
            matches_source(&journal.source, source, migrate_from),
            "{}",
            mismatch_message(&journal.source, source)
        );
        if had_existing && journal.source != source {
            // Migrate legacy canonicalized paths to the stable logical symlink path.
            journal.source = source.into();
            crate::controls::write_atomic(
                &directory.join("history.json"),
                &serde_json::to_vec(&journal)?,
                Some(0o600),
                true,
            )?;
        }
        Ok(Self {
            directory: directory.into(),
            journal,
            _lock: lock,
        })
    }
    pub fn versions(&self) -> Vec<u64> {
        self.journal.revisions.iter().map(|r| r.version).collect()
    }
    pub fn restore(&self, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
        self.journal
            .revisions
            .iter()
            .find(|r| r.version == version)
            .context("version is not retained")?
            .bundle
            .compile(compiler, version)
    }
    pub fn record(&mut self, snapshot: &RuntimeSnapshot) -> Result<()> {
        let bundle = snapshot
            .source_bundle
            .clone()
            .context("snapshot has no source bundle")?;
        let mut revisions = self.journal.revisions.clone();
        if let Some(last) = revisions.last() {
            if last.version == snapshot.version {
                return Ok(());
            }
            ensure!(
                snapshot.version > last.version,
                "refusing to record non-monotonic history revision {} behind {}",
                snapshot.version,
                last.version
            );
        }
        const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;
        revisions.push(Revision {
            version: snapshot.version,
            bundle,
        });
        while revisions.len() > 1
            && (revisions.len() > 9
                || revisions
                    .iter()
                    .map(|r| r.bundle.assets.values().map(Vec::len).sum::<usize>())
                    .sum::<usize>()
                    > 32 * 1024 * 1024
                || revisions
                    .iter()
                    .map(|r| r.bundle.config_bytes())
                    .sum::<usize>()
                    > 8 * 1024 * 1024)
        {
            revisions.remove(0);
        }
        let mut journal = Journal {
            source: self.journal.source.clone(),
            revisions,
        };
        let mut encoded = serde_json::to_vec(&journal)?;
        while encoded.len() > MAX_HISTORY_BYTES && journal.revisions.len() > 1 {
            journal.revisions.remove(0);
            encoded = serde_json::to_vec(&journal)?;
        }
        ensure!(
            encoded.len() <= MAX_HISTORY_BYTES,
            "history journal exceeds 64 MiB"
        );
        crate::controls::write_atomic(
            &self.directory.join("history.json"),
            &encoded,
            Some(0o600),
            true,
        )?;
        self.journal = journal;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_config_reload_and_restart_preserve_logical_source_path() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hist_dir = dir.path().join("history");
        let v1 = dir.path().join("v1.conf");
        let v2 = dir.path().join("v2.conf");
        std::fs::write(
            &v1,
            "events {}\nhttp { server { listen 127.0.0.1:18080; location / { return 200 v1; } } }\n",
        )?;
        std::fs::write(
            &v2,
            "events {}\nhttp { server { listen 127.0.0.1:18080; location / { return 200 v2; } } }\n",
        )?;
        let link = dir.path().join("current.conf");
        std::os::unix::fs::symlink(&v1, &link)?;

        let logical = std::path::absolute(&link)?;
        assert_eq!(logical, link);

        let compiler = Compiler::new()?;
        let snap1 = initial(&logical, Some(&hist_dir), &compiler)?;
        let mut history = History::open(&hist_dir, &logical)?;
        history.record(&snap1)?;
        assert_eq!(history.versions(), vec![1]);
        assert!(matches!(
            &snap1.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v1"
        ));

        // Atomically switch symlink to v2 and reload through the logical path.
        let tmp_link = dir.path().join("current.conf.next");
        std::os::unix::fs::symlink(&v2, &tmp_link)?;
        std::fs::rename(&tmp_link, &link)?;

        let mut snap2 = Arc::new(Bundle::capture(&logical)?).compile(&compiler, 2)?;
        snap2.version = 2;
        assert!(matches!(
            &snap2.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v2"
        ));
        history.record(&snap2)?;
        assert_eq!(history.versions(), vec![1, 2]);
        drop(history);

        // Restarting with the same symlink path matches history.json and loads v2.
        let restarted = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(restarted.version, 2);
        assert!(matches!(
            &restarted.hosts[0].routes[0].action,
            crate::model::Action::Return { status: 200, text } if text == "v2"
        ));
        let _reopened = History::open(&hist_dir, &logical)?;
        Ok(())
    }

    #[test]
    fn legacy_canonical_history_source_migrates_to_symlink_path_on_upgrade() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let hist_dir = dir.path().join("history");
        let v1 = dir.path().join("v1.conf");
        let v2 = dir.path().join("v2.conf");
        let other = dir.path().join("other.conf");
        std::fs::write(
            &v1,
            "events {}\nhttp { server { listen 127.0.0.1:18084; location / { return 200 v1; } } }\n",
        )?;
        std::fs::write(
            &v2,
            "events {}\nhttp { server { listen 127.0.0.1:18084; location / { return 200 v2; } } }\n",
        )?;
        std::fs::write(
            &other,
            "events {}\nhttp { server { listen 127.0.0.1:18084; location / { return 200 other; } } }\n",
        )?;
        let link = dir.path().join("active.conf");
        std::os::unix::fs::symlink(&v1, &link)?;

        let compiler = Compiler::new()?;
        // Simulate older binary writing canonicalized target path into history.json.
        let legacy_canonical = link.canonicalize()?;
        let snap1 = initial(&legacy_canonical, Some(&hist_dir), &compiler)?;
        let mut legacy_history = History::open(&hist_dir, &legacy_canonical)?;
        legacy_history.record(&snap1)?;
        drop(legacy_history);

        // Upgrade to new binary using the original symlink argument: must accept & migrate.
        let logical = std::path::absolute(&link)?;
        let upgraded = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(upgraded.version, 1);
        let migrated_history = History::open(&hist_dir, &logical)?;
        assert_eq!(migrated_history.journal.source, logical);
        drop(migrated_history);

        // Switching symlink to v2 and restarting must now match the migrated logical path.
        let tmp = dir.path().join("active.conf.next");
        std::os::unix::fs::symlink(&v2, &tmp)?;
        std::fs::rename(&tmp, &link)?;
        let restarted = initial(&logical, Some(&hist_dir), &compiler)?;
        assert_eq!(restarted.version, 1);
        let _reopened = History::open(&hist_dir, &logical)?;

        // A genuinely unrelated config file must still be rejected.
        let other_logical = std::path::absolute(&other)?;
        assert!(initial(&other_logical, Some(&hist_dir), &compiler).is_err());
        Ok(())
    }

    #[test]
    fn legacy_symlink_history_supports_pre_switch_and_explicit_post_switch_migration() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let v1 = dir.path().join("v1.conf");
        let v2 = dir.path().join("v2.conf");
        let other = dir.path().join("other.conf");
        std::fs::write(
            &v1,
            "events {}\nhttp { server { listen 127.0.0.1:18085; location / { return 200 v1; } } }\n",
        )?;
        std::fs::write(
            &v2,
            "events {}\nhttp { server { listen 127.0.0.1:18085; location / { return 200 v2; } } }\n",
        )?;
        std::fs::write(
            &other,
            "events {}\nhttp { server { listen 127.0.0.1:18085; location / { return 200 other; } } }\n",
        )?;
        let compiler = Compiler::new()?;

        // Case A: Offline pre-switch migration (`rgnix migrate history`) before switching active.conf.
        let hist_a = dir.path().join("hist_a");
        let link_a = dir.path().join("active_a.conf");
        std::os::unix::fs::symlink(&v1, &link_a)?;
        let legacy_canon = link_a.canonicalize()?;
        let snap_a = initial(&legacy_canon, Some(&hist_a), &compiler)?;
        let mut h_a = History::open(&hist_a, &legacy_canon)?;
        h_a.record(&snap_a)?;
        drop(h_a);

        let report_a = migrate(&hist_a, &link_a, None)?;
        assert_eq!(report_a["migrated"], true);
        let tmp_a = dir.path().join("active_a.conf.next");
        std::os::unix::fs::symlink(&v2, &tmp_a)?;
        std::fs::rename(&tmp_a, &link_a)?;
        let logical_a = std::path::absolute(&link_a)?;
        let loaded_a = initial(&logical_a, Some(&hist_a), &compiler)?;
        assert_eq!(loaded_a.version, 1);
        let _reopened_a = History::open(&hist_a, &logical_a)?;

        // Case B: Symlink already switched to v2 simultaneously with binary upgrade.
        let hist_b = dir.path().join("hist_b");
        let link_b = dir.path().join("active_b.conf");
        std::os::unix::fs::symlink(&v1, &link_b)?;
        let snap_b = initial(&legacy_canon, Some(&hist_b), &compiler)?;
        let mut h_b = History::open(&hist_b, &legacy_canon)?;
        h_b.record(&snap_b)?;
        drop(h_b);

        // Switch symlink to v2 BEFORE running the new binary.
        let tmp_b = dir.path().join("active_b.conf.next");
        std::os::unix::fs::symlink(&v2, &tmp_b)?;
        std::fs::rename(&tmp_b, &link_b)?;
        let logical_b = std::path::absolute(&link_b)?;

        // Without verifiable migration, startup must still fail closed.
        let err = initial(&logical_b, Some(&hist_b), &compiler)
            .err()
            .expect("unmigrated switched symlink must fail");
        assert!(
            err.to_string()
                .contains("history belongs to another configuration file")
        );
        // Wrong `--from` must also be rejected.
        assert!(migrate(&hist_b, &link_b, Some(&other)).is_err());
        assert!(
            initial_with_migration(&logical_b, Some(&hist_b), Some(&other), &compiler).is_err()
        );

        // Verifiable startup migration with `--history-migrate-from v1.conf` succeeds & persists.
        let migrated_snap =
            initial_with_migration(&logical_b, Some(&hist_b), Some(&v1), &compiler)?;
        assert_eq!(migrated_snap.version, 1);
        let migrated_h = History::open_with_migration(&hist_b, &logical_b, Some(&v1))?;
        assert_eq!(migrated_h.journal.source, logical_b);
        drop(migrated_h);

        // Subsequent restarts with the original command (no --history-migrate-from) succeed.
        let restarted_b = initial(&logical_b, Some(&hist_b), &compiler)?;
        assert_eq!(restarted_b.version, 1);
        let _reopened_b = History::open(&hist_b, &logical_b)?;

        // Case C: Offline post-switch migration with `--from v1.conf` even after v1.conf is removed.
        let hist_c = dir.path().join("hist_c");
        let link_c = dir.path().join("active_c.conf");
        std::os::unix::fs::symlink(&v1, &link_c)?;
        let snap_c = initial(&legacy_canon, Some(&hist_c), &compiler)?;
        let mut h_c = History::open(&hist_c, &legacy_canon)?;
        h_c.record(&snap_c)?;
        drop(h_c);
        let tmp_c = dir.path().join("active_c.conf.next");
        std::os::unix::fs::symlink(&v2, &tmp_c)?;
        std::fs::rename(&tmp_c, &link_c)?;
        std::fs::remove_file(&v1)?;
        let report_c = migrate(&hist_c, &link_c, Some(&v1))?;
        assert_eq!(report_c["migrated"], true);
        let logical_c = std::path::absolute(&link_c)?;
        assert_eq!(initial(&logical_c, Some(&hist_c), &compiler)?.version, 1);
        Ok(())
    }

    #[test]
    fn record_retains_latest_revision_even_when_single_revision_exceeds_soft_budget() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let source = dir.path().join("rgnix.conf");
        let hist_dir = dir.path().join("history");
        std::fs::write(
            &source,
            "events {}\nhttp { server { listen 127.0.0.1:18080; location / { return 200 ok; } } }\n",
        )?;
        let mut history = History::open(&hist_dir, &source)?;
        let mut bundle = Bundle::capture(&source)?;
        // Exceed the 32 MiB soft assets budget with a single revision (33 MiB)
        // while keeping serialized history.json under the 64 MiB hard file cap.
        bundle
            .assets
            .insert("large-asset".into(), vec![b'a'; 33 * 1024 * 1024]);
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.version = 1;
        snap.source_bundle = Some(Arc::new(bundle));
        history.record(&snap)?;
        assert_eq!(
            history.versions(),
            vec![1],
            "eviction loop must retain at least the latest revision instead of leaving history empty"
        );
        drop(history);
        let reopened = History::open(&hist_dir, &source)?;
        assert_eq!(reopened.versions(), vec![1]);
        Ok(())
    }

    #[test]
    fn existing_fsgroup_history_dir_tolerates_eperm_when_not_world_accessible() -> Result<()> {
        let dir = Path::new("/var/lib/rgnix/history");
        let eperm = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40770).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o42770).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40700).is_ok());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40755).is_err());
        assert!(verify_existing_dir_chmod(dir, Err(eperm()), 0o40777).is_err());
        assert!(
            verify_existing_dir_chmod(
                dir,
                Err(std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem)),
                0o40770
            )
            .is_err()
        );

        // Newly created history dir still receives strict 0700 permissions.
        let tmp = tempfile::tempdir()?;
        let source = tmp.path().join("rgnix.conf");
        std::fs::write(
            &source,
            "events {}\nhttp { server { listen 127.0.0.1:18080; location / { return 200 ok; } } }\n",
        )?;
        let fresh = tmp.path().join("fresh-history");
        let _h = History::open(&fresh, &source)?;
        assert_eq!(
            std::fs::metadata(&fresh)?.permissions().mode() & 0o777,
            0o700
        );
        Ok(())
    }
}
