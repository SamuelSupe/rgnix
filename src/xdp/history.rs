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
    crate::controls::write_atomic(path, bytes, Some(0o600), true)
}

#[cfg(any(target_os = "linux", test))]
pub fn save_with_cipher(
    directory: &Path,
    candidate: &Candidate,
    cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<()> {
    save_with_retention_and_cipher(directory, candidate, history_retention(), cipher)
}

#[cfg(any(target_os = "linux", test))]
#[cfg_attr(not(test), allow(dead_code))]
fn save_with_retention(directory: &Path, candidate: &Candidate, retention: usize) -> Result<()> {
    save_with_retention_and_cipher(directory, candidate, retention, None)
}

#[cfg(any(target_os = "linux", test))]
fn save_with_retention_and_cipher(
    directory: &Path,
    candidate: &Candidate,
    retention: usize,
    cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<()> {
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
    let plain = serde_json::to_vec_pretty(&config)?;
    let payload = match cipher {
        Some(c) => {
            let ctx = crate::history::HistoryContext::new(&directory);
            c.encrypt_with_context(&plain, &ctx)?
        }
        None => plain,
    };
    atomic_write(&directory.join(&current_name), &payload)?;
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
        if let Ok(config) = read_history_config(&directory, &entry.path(), cipher)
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

fn read_history_config(
    directory: &Path,
    path: &Path,
    cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<Config> {
    let raw = config::read_bounded(path, 4 * 1024 * 1024)?;
    let plain = match cipher {
        Some(c) if c.is_encrypted(&raw) => {
            let ctx = crate::history::HistoryContext::new(directory);
            c.decrypt_with_context(&raw, &ctx)?
        }
        Some(_) => {
            if serde_json::from_slice::<Config>(&raw).is_err() {
                anyhow::bail!(
                    "XDP history revision {} is encrypted with an unrecognized cipher",
                    path.display()
                );
            }
            raw
        }
        None => {
            if serde_json::from_slice::<Config>(&raw).is_err() {
                anyhow::bail!(
                    "XDP history revision {} is encrypted or invalid; configure a HistoryCipher",
                    path.display()
                );
            }
            raw
        }
    };
    let mut cfg: Config = serde_json::from_slice(&plain)?;
    if let Some(base) = path.parent()
        && let Some(p) = &cfg.policy
        && p.is_relative()
    {
        cfg.policy = Some(base.join(p));
    }
    Ok(cfg)
}

fn valid_revision(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

pub fn rollback_with_extensions(
    directory: &Path,
    revision: &str,
    output: &Path,
    cipher: Option<&dyn crate::history::HistoryCipher>,
    audit_sink: Option<&dyn crate::audit::AuditSink>,
) -> Result<()> {
    ensure!(
        valid_revision(revision),
        "revision must be the 64-character digest from /status"
    );
    let canon_dir = std::fs::canonicalize(directory).unwrap_or_else(|_| directory.to_path_buf());
    let path = canon_dir.join(format!("{revision}.json"));
    let config = read_history_config(&canon_dir, &path, cipher)?;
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
    let detail = format!("revision={revision} target={}", output.display());
    if let Some(sink) = audit_sink {
        let rec = crate::audit::AuditRecord::new("xdp-cli", "xdp/rollback", 0, "attempt", true)
            .with_detail(Some(&detail));
        sink.record_event(&rec)?;
    }
    atomic_write(output, &serde_json::to_vec_pretty(&config)?)?;
    if let Some(sink) = audit_sink {
        let rec = crate::audit::AuditRecord::new("xdp-cli", "xdp/rollback", 0, "committed", true)
            .with_detail(Some(&detail));
        if let Err(e) = sink.record_event(&rec) {
            log::error!("XDP rollback audit: {e}");
        }
    }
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
                    builtin: false,
                },
                builtin_program: None,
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
