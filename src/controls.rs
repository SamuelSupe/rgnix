use crate::runtime::{BackgroundService, ShutdownWatch};
use anyhow::{Result, ensure};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path, sync::Arc, time::Duration};

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use anyhow::Context;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| path.display().to_string())?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {} bytes",
        path.display(),
        limit
    );
    Ok(bytes)
}

pub(crate) fn load_ca_certs(ca_path: &Path, label: &str) -> Result<Vec<reqwest::Certificate>> {
    use anyhow::Context;
    let pem = read_bounded(ca_path, 1024 * 1024)
        .with_context(|| format!("read {label} CA file {}", ca_path.display()))?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem)
        .with_context(|| format!("invalid {label} CA bundle {}", ca_path.display()))?;
    ensure!(
        !certs.is_empty(),
        "{label} CA bundle {} contains no certificates",
        ca_path.display()
    );
    Ok(certs)
}

pub(crate) fn write_atomic(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    sync_dir: bool,
) -> Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    file.write_all(bytes)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    if sync_dir {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}
pub struct State {
    pub credentials: crate::diagnostics::auth::Credentials,
    pub tenant_policy: Option<crate::tenancy::Policy>,
    pub digest: String,
    pub metrics: crate::rollout::metrics::Metrics,
}
pub struct Controls {
    pub active: ArcSwap<State>,
    options: crate::diagnostics::Options,
    limits: crate::runtime::Limits,
}
impl Controls {
    pub fn new(
        options: crate::diagnostics::Options,
        limits: crate::runtime::Limits,
    ) -> Result<Self> {
        let state = Self::load(&options, &limits)?;
        Ok(Self {
            active: ArcSwap::from_pointee(state),
            options,
            limits,
        })
    }
    fn digest(
        options: &crate::diagnostics::Options,
        limits: &crate::runtime::Limits,
    ) -> Result<String> {
        let mut digest = Sha256::new();
        for path in [
            &options.admin_token_file,
            &options.admin_read_token_file,
            &options.admin_users_file,
            &limits.tenant_policy_file,
            &limits.rollout_metrics_file,
        ]
        .into_iter()
        .flatten()
        {
            let bytes = read_bounded(path, 1024 * 1024)?;
            digest.update(path.as_os_str().as_encoded_bytes());
            digest.update([0]);
            digest.update(&bytes);
            if limits.rollout_metrics_file.as_ref() == Some(path)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
                && let Some(gates) = val.get("gates").and_then(serde_json::Value::as_object)
            {
                let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
                let mut ca_paths = std::collections::BTreeSet::new();
                for gate in gates.values() {
                    if let Some(raw) = gate.get("ca_file").and_then(serde_json::Value::as_str) {
                        let ca = Path::new(raw);
                        let resolved = if ca.is_relative() {
                            base_dir.map_or_else(|| ca.to_path_buf(), |dir| dir.join(ca))
                        } else {
                            ca.to_path_buf()
                        };
                        ca_paths.insert(resolved);
                    }
                }
                for ca_path in ca_paths {
                    digest.update(ca_path.as_os_str().as_encoded_bytes());
                    digest.update([0]);
                    digest.update(read_bounded(&ca_path, 1024 * 1024)?);
                }
            }
        }
        Ok(format!("{:x}", digest.finalize()))
    }
    fn load(
        options: &crate::diagnostics::Options,
        limits: &crate::runtime::Limits,
    ) -> Result<State> {
        let digest = Self::digest(options, limits)?;
        let credentials = crate::diagnostics::auth::Credentials::load(options)?;
        let tenant_policy = limits
            .tenant_policy_file
            .as_ref()
            .map(|p| crate::tenancy::Policy::load(p))
            .transpose()?;
        if let Some(policy) = &tenant_policy {
            for quota in policy.default.iter().chain(policy.namespaces.values()) {
                ensure!(
                    quota.max_inflight < limits.max_inflight
                        && quota.max_plugins < limits.max_plugin_instances,
                    "namespace request/plugin quotas must be smaller than global budgets"
                );
            }
        }
        let metrics =
            crate::rollout::metrics::Metrics::load(limits.rollout_metrics_file.as_deref())?;
        ensure!(
            digest == Self::digest(options, limits)?,
            "control files changed during validation; retrying"
        );
        Ok(State {
            metrics,
            credentials,
            tenant_policy,
            digest,
        })
    }
    pub fn refresh(&self, audit: &crate::audit::Audit, version: u64) -> Result<bool> {
        if Self::digest(&self.options, &self.limits)? == self.active.load().digest {
            return Ok(false);
        }
        let next = Self::load(&self.options, &self.limits)?;
        let operation = format!("reload-access-policy/{}", next.digest);
        audit.record("control", &operation, version, "attempt")?;
        self.active.store(Arc::new(next));
        if let Err(error) = audit.record("control", &operation, version, "committed") {
            log::error!("control reload audit: {error}");
        }
        Ok(true)
    }
}
pub struct Watch(pub Arc<crate::runtime::Shared>);
#[async_trait]
impl BackgroundService for Watch {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut last_error = String::new();
        loop {
            tokio::select! { _=shutdown.changed()=>break, _=tick.tick()=>{} }
            let controls = self.0.controls.clone();
            let audit = self.0.audit.clone();
            let version = self.0.snapshot.load().version;
            match tokio::task::spawn_blocking(move || controls.refresh(&audit, version)).await {
                Ok(Ok(changed)) => {
                    last_error.clear();
                    if changed {
                        self.0.telemetry.control_reloads.inc();
                    }
                }
                error => {
                    let message = format!("{error:?}");
                    if message != last_error {
                        self.0.telemetry.control_reload_errors.inc();
                        log::error!("management/tenant policy reload rejected: {message}");
                        last_error = message;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_gate_ca_file_rotation_triggers_controls_refresh() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let ca_path = dir.path().join("ca.pem");
        let metrics_path = dir.path().join("metrics.json");
        let audit_path = dir.path().join("audit.log");
        let (cert1, _, _) = crate::certificates::test_self_signed("ca-v1", &[], &[], 1);
        let (cert2, _, _) = crate::certificates::test_self_signed("ca-v2", &[], &[], 1);
        std::fs::write(&ca_path, cert1.to_pem()?)?;
        std::fs::write(
            &metrics_path,
            serde_json::json!({
                "gates": {
                    "orders": {
                        "url": "https://metrics.internal/query",
                        "pointer": "/val",
                        "max": 100.0,
                        "ca_file": "ca.pem"
                    }
                }
            })
            .to_string(),
        )?;
        let limits = crate::runtime::Limits {
            rollout_metrics_file: Some(metrics_path),
            ..crate::runtime::Limits::for_test()
        };
        let controls = Controls::new(crate::diagnostics::Options::default(), limits)?;
        let audit = crate::audit::Audit::open(&audit_path)?;
        let initial_digest = controls.active.load().digest.clone();
        assert!(!controls.refresh(&audit, 1)?);

        // Rotate ca.pem in place without changing metrics.json.
        std::fs::write(&ca_path, cert2.to_pem()?)?;
        assert!(
            controls.refresh(&audit, 1)?,
            "in-place metric gate ca_file rotation must trigger controls reload"
        );
        assert_ne!(controls.active.load().digest, initial_digest);
        Ok(())
    }
}
