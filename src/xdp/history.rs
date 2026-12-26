use super::{
    artifact::Candidate,
    config::{self, Config},
};
use anyhow::{Context, Result, ensure};
use std::path::Path;

#[cfg(any(target_os = "linux", test))]
const DEFAULT_HISTORY_RETENTION: usize = 20;

#[cfg(any(target_os = "linux", test))]
fn history_retention() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_XDP_HISTORY_RETENTION",
        DEFAULT_HISTORY_RETENTION,
        1,
        1000,
    )
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::controls::write_atomic(path, bytes, None, true)
}

#[cfg(any(target_os = "linux", test))]
pub fn save(directory: &Path, candidate: &Candidate) -> Result<()> {
    save_with_retention(directory, candidate, history_retention())
}

#[cfg(any(target_os = "linux", test))]
fn save_with_retention(directory: &Path, candidate: &Candidate, retention: usize) -> Result<()> {
    let retention = retention.max(1);
    std::fs::create_dir_all(directory)?;
    let directory = std::fs::canonicalize(directory)?;
    let object = directory.join(format!("{}.o", candidate.object_digest));
    if !object.exists() {
        atomic_write(&object, &candidate.object)?;
    }
    let mut config = candidate.config.clone();
    config.policy = Some(object);
    config.policy_sha256 = Some(candidate.object_digest.clone());
    let current_name = format!("{}.json", candidate.digest);
    atomic_write(
        &directory.join(&current_name),
        &serde_json::to_vec_pretty(&config)?,
    )?;
    // History is explicitly bounded; always keep the newly published revision even when
    // multiple saves happen within the same filesystem mtime tick.
    let mut entries = std::fs::read_dir(&directory)?
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|name| name.strip_suffix(".json"))
                .is_some_and(valid_revision)
        })
        .collect::<Vec<_>>();
    entries.sort_by_key(|e| {
        let is_current = e.file_name().to_str() == Some(current_name.as_str());
        (is_current, e.metadata().and_then(|m| m.modified()).ok())
    });
    let drop_count = entries.len().saturating_sub(retention);
    for entry in entries.iter().take(drop_count) {
        std::fs::remove_file(entry.path())?;
    }
    let mut used = std::collections::BTreeSet::new();
    for entry in entries.iter().skip(drop_count) {
        if let Ok(config) = Config::read(Some(&entry.path()))
            && let Some(policy) = config.policy
        {
            used.insert(policy);
        }
    }
    for entry in std::fs::read_dir(&directory)? {
        let entry = entry?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".o"))
            .is_some_and(valid_revision)
            && !used.contains(&path)
        {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}
fn valid_revision(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}
pub fn rollback(directory: &Path, revision: &str, output: &Path) -> Result<()> {
    ensure!(
        valid_revision(revision),
        "revision must be the 64-character digest from /status"
    );
    let path = directory.join(format!("{revision}.json"));
    let config = Config::read(Some(&path))?;
    let policy = config
        .policy
        .as_ref()
        .context("history lacks compiled object")?;
    let object = config::read_bounded(policy, 4 * 1024 * 1024)?;
    ensure!(
        Some(config::digest(&object)) == config.policy_sha256,
        "history object digest mismatch"
    );
    super::artifact::metadata(&object)?;
    atomic_write(output, &serde_json::to_vec_pretty(&config)?)?;
    println!("rollback configuration published; wait for /status applied revision and readyz");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn rapid_history_saves_retain_newest_revision_and_ignore_double_suffix() {
        let dir = tempfile::tempdir().unwrap();
        let decoy = dir.path().join(format!("{}.json.json", "0".repeat(64)));
        std::fs::write(&decoy, b"keep-unrelated").unwrap();
        let mut last_digest = String::new();
        for i in 0..6u8 {
            let digest = format!("{:064x}", 100u64 - u64::from(i));
            let obj_digest = format!("{:064x}", 200u64 + u64::from(i));
            let cand = Candidate {
                object: Arc::new(vec![i; 16]),
                metadata: config::Metadata {
                    abi: config::ABI,
                    compiler: "test".into(),
                    source_sha256: "a".repeat(64),
                    rules: vec![],
                    sets: vec![],
                    keyed_rates: false,
                    rate_ids: vec![],
                    syncookie_compiled: false,
                    per_cpu_rates_compiled: false,
                    hook: config::HookKind::Xdp,
                    dispatcher_config: None,
                },
                config: Config::default(),
                digest: digest.clone(),
                object_digest: obj_digest,
                input_digest: digest.clone(),
            };
            save_with_retention(dir.path(), &cand, 3).unwrap();
            last_digest = digest;
        }
        assert!(
            dir.path().join(format!("{last_digest}.json")).exists(),
            "newest revision must never be evicted on mtime ties"
        );
        assert!(decoy.exists(), "unrelated .json.json must not be matched");
        let kept_json = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".json"))
                    .is_some_and(valid_revision)
            })
            .count();
        assert_eq!(kept_json, 3);
    }
}
