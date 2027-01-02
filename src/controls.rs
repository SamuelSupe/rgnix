use crate::diagnostics::auth::{AuthDecision, AuthIdentity, AuthVerifier, Credentials, Principal};
use crate::runtime::{BackgroundService, ShutdownWatch};
use anyhow::{Result, ensure};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub(crate) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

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

pub(crate) fn load_ca_certs(
    ca_path: &Path,
    label: &str,
) -> Result<Vec<crate::http_client::Certificate>> {
    use anyhow::Context;
    let pem = read_bounded(ca_path, 1024 * 1024)
        .with_context(|| format!("read {label} CA file {}", ca_path.display()))?;
    let certs = crate::http_client::Certificate::from_pem_bundle(&pem)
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
    pub credentials: Credentials,
    pub tenant_policy: Option<crate::tenancy::Policy>,
    pub digest: String,
    pub metrics: crate::rollout::metrics::Metrics,
}

#[derive(Clone, Debug)]
pub enum AuthOutcome {
    Authenticated(AuthIdentity),
    Denied(String),
    Unauthorized,
    Disabled,
    StaleUnavailable,
}

impl AuthOutcome {
    pub fn identity(&self) -> Option<&AuthIdentity> {
        match self {
            Self::Authenticated(id) => Some(id),
            _ => None,
        }
    }

    pub fn principal(&self) -> Option<&Principal> {
        self.identity().map(|id| &id.principal)
    }
}

#[derive(Clone)]
pub struct AuthStatus {
    pub digest: String,
    pub generation: u64,
    pub loaded_at: i64,
    pub failing_since: Option<Instant>,
    pub failing_since_unix: Option<i64>,
    pub last_error: Option<String>,
    pub max_stale_secs: u64,
    pub disabled: bool,
}

impl AuthStatus {
    pub fn is_stale_fail_closed(&self) -> bool {
        self.is_stale_fail_closed_at(Instant::now())
    }

    pub fn is_stale_fail_closed_at(&self, now: Instant) -> bool {
        self.max_stale_secs > 0
            && self.failing_since.is_some_and(|since| {
                now.saturating_duration_since(since) >= Duration::from_secs(self.max_stale_secs)
            })
    }

    pub fn is_fail_closed_at(&self, now: Instant) -> bool {
        self.disabled || self.is_stale_fail_closed_at(now)
    }

    pub fn is_healthy(&self) -> bool {
        self.last_error.is_none()
    }
}

#[derive(Clone)]
struct DomainMeta {
    digest: String,
    generation: u64,
    loaded_at: i64,
    last_error: Option<String>,
}

#[derive(Clone, Default)]
pub struct RefreshSummary {
    pub auth_changed: bool,
    pub tenancy_changed: bool,
    pub metrics_changed: bool,
    pub plugin_trust_changed: bool,
    pub auth_error: Option<String>,
    pub tenancy_error: Option<String>,
    pub metrics_error: Option<String>,
    pub plugin_trust_error: Option<String>,
}

impl RefreshSummary {
    pub fn any_changed(&self) -> bool {
        self.auth_changed
            || self.tenancy_changed
            || self.metrics_changed
            || self.plugin_trust_changed
    }

    pub fn first_error(&self) -> Option<&str> {
        self.auth_error
            .as_deref()
            .or(self.tenancy_error.as_deref())
            .or(self.metrics_error.as_deref())
            .or(self.plugin_trust_error.as_deref())
    }
}

struct Tracking {
    tenancy: DomainMeta,
    metrics: DomainMeta,
    plugin_trust: DomainMeta,
}

pub struct Controls {
    pub active: ArcSwap<State>,
    pub auth: ArcSwap<AuthStatus>,
    pub plugin_trust: ArcSwap<Option<crate::script::trust::PluginTrustPolicy>>,
    tracking: Mutex<Tracking>,
    refresh_lock: Mutex<()>,
    options: crate::diagnostics::Options,
    limits: crate::runtime::Limits,
    custom_verifier: Option<Arc<dyn AuthVerifier>>,
}

fn hash_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Result<String> {
    let mut digest = Sha256::new();
    for path in paths {
        let bytes = read_bounded(path, 1024 * 1024)?;
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(&bytes);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn auth_digest(options: &crate::diagnostics::Options) -> Result<String> {
    hash_paths(
        [
            options.admin_token_file.as_deref(),
            options.admin_read_token_file.as_deref(),
            options.admin_users_file.as_deref(),
        ]
        .into_iter()
        .flatten(),
    )
}

fn tenancy_digest(limits: &crate::runtime::Limits) -> Result<String> {
    hash_paths(limits.tenant_policy_file.as_deref())
}

fn metrics_digest(limits: &crate::runtime::Limits) -> Result<String> {
    let mut digest = Sha256::new();
    if let Some(path) = limits.rollout_metrics_file.as_deref() {
        let bytes = read_bounded(path, 1024 * 1024)?;
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(&bytes);
        if let Ok(val) = serde_json::from_slice::<Value>(&bytes)
            && let Some(gates) = val.get("gates").and_then(Value::as_object)
        {
            let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
            let mut ca_paths = std::collections::BTreeSet::new();
            for gate in gates.values() {
                if let Some(raw) = gate.get("ca_file").and_then(Value::as_str) {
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

fn plugin_trust_digest(limits: &crate::runtime::Limits) -> Result<String> {
    hash_paths(limits.plugin_trust_policy_file.as_deref())
}

fn composite_digest(auth: &str, tenancy: &str, metrics: &str, plugin_trust: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(auth.as_bytes());
    digest.update([0]);
    digest.update(tenancy.as_bytes());
    digest.update([0]);
    digest.update(metrics.as_bytes());
    digest.update([0]);
    digest.update(plugin_trust.as_bytes());
    format!("{:x}", digest.finalize())
}

fn load_auth_domain(options: &crate::diagnostics::Options) -> Result<(String, Credentials)> {
    let digest = auth_digest(options)?;
    let credentials = Credentials::load(options)?;
    ensure!(
        digest == auth_digest(options)?,
        "auth control files changed during validation; retrying"
    );
    Ok((digest, credentials))
}

fn load_tenancy_domain(
    limits: &crate::runtime::Limits,
) -> Result<(String, Option<crate::tenancy::Policy>)> {
    let digest = tenancy_digest(limits)?;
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
    ensure!(
        digest == tenancy_digest(limits)?,
        "tenant policy file changed during validation; retrying"
    );
    Ok((digest, tenant_policy))
}

fn load_metrics_domain(
    limits: &crate::runtime::Limits,
) -> Result<(String, crate::rollout::metrics::Metrics)> {
    let digest = metrics_digest(limits)?;
    let metrics = crate::rollout::metrics::Metrics::load(limits.rollout_metrics_file.as_deref())?;
    ensure!(
        digest == metrics_digest(limits)?,
        "rollout metrics files changed during validation; retrying"
    );
    Ok((digest, metrics))
}

fn load_plugin_trust_domain(
    limits: &crate::runtime::Limits,
) -> Result<(String, Option<crate::script::trust::PluginTrustPolicy>)> {
    let digest = plugin_trust_digest(limits)?;
    let policy = limits
        .plugin_trust_policy_file
        .as_ref()
        .map(|p| crate::script::trust::PluginTrustPolicy::load(p))
        .transpose()?;
    ensure!(
        digest == plugin_trust_digest(limits)?,
        "plugin trust policy file changed during validation; retrying"
    );
    Ok((digest, policy))
}

impl Controls {
    pub fn new(
        options: crate::diagnostics::Options,
        limits: crate::runtime::Limits,
    ) -> Result<Self> {
        Self::new_with_verifier(options, limits, None)
    }

    pub fn new_with_verifier(
        options: crate::diagnostics::Options,
        limits: crate::runtime::Limits,
        custom_verifier: Option<Arc<dyn AuthVerifier>>,
    ) -> Result<Self> {
        let now = now_unix_secs();
        let (a_dig, credentials) = load_auth_domain(&options)?;
        let (t_dig, tenant_policy) = load_tenancy_domain(&limits)?;
        let (m_dig, metrics) = load_metrics_domain(&limits)?;
        let (p_dig, plugin_trust) = load_plugin_trust_domain(&limits)?;
        let digest = composite_digest(&a_dig, &t_dig, &m_dig, &p_dig);
        let disabled = credentials.is_disabled();
        let state = State {
            credentials,
            tenant_policy,
            digest,
            metrics,
        };
        let auth_status = AuthStatus {
            digest: a_dig,
            generation: 1,
            loaded_at: now,
            failing_since: None,
            failing_since_unix: None,
            last_error: None,
            max_stale_secs: options.admin_auth_max_stale_seconds,
            disabled,
        };
        let tracking = Tracking {
            tenancy: DomainMeta {
                digest: t_dig,
                generation: 1,
                loaded_at: now,
                last_error: None,
            },
            metrics: DomainMeta {
                digest: m_dig,
                generation: 1,
                loaded_at: now,
                last_error: None,
            },
            plugin_trust: DomainMeta {
                digest: p_dig,
                generation: 1,
                loaded_at: now,
                last_error: None,
            },
        };
        Ok(Self {
            active: ArcSwap::from_pointee(state),
            auth: ArcSwap::from_pointee(auth_status),
            plugin_trust: ArcSwap::from_pointee(plugin_trust),
            tracking: Mutex::new(tracking),
            refresh_lock: Mutex::new(()),
            options,
            limits,
            custom_verifier,
        })
    }

    pub fn options(&self) -> &crate::diagnostics::Options {
        &self.options
    }

    pub fn has_blocking_verifier(&self) -> bool {
        self.custom_verifier.as_ref().is_some_and(|v| v.may_block())
    }

    pub fn authenticate(&self, headers: &http::HeaderMap) -> AuthOutcome {
        self.authenticate_at(headers, Instant::now())
    }

    pub fn authenticate_at(&self, headers: &http::HeaderMap, now: Instant) -> AuthOutcome {
        let auth = self.auth.load();
        if auth.is_stale_fail_closed_at(now) {
            return AuthOutcome::StaleUnavailable;
        }
        let active = self.active.load();
        if active.credentials.is_disabled() {
            return AuthOutcome::Disabled;
        }
        if let Some(custom) = &self.custom_verifier {
            match custom.verify(headers) {
                AuthDecision::Authenticated(identity) => {
                    return AuthOutcome::Authenticated(identity);
                }
                AuthDecision::Deny { reason } => return AuthOutcome::Denied(reason),
                AuthDecision::Abstain => {}
            }
        }
        match active.credentials.verify(headers) {
            AuthDecision::Authenticated(identity) => AuthOutcome::Authenticated(identity),
            AuthDecision::Deny { reason } => AuthOutcome::Denied(reason),
            AuthDecision::Abstain => AuthOutcome::Unauthorized,
        }
    }

    pub fn diagnostic(&self) -> Value {
        let auth = self.auth.load();
        let now = Instant::now();
        let stale_seconds = auth
            .failing_since
            .map_or(0, |since| now.saturating_duration_since(since).as_secs());
        let (tenancy, metrics, plugin_trust) = {
            let guard = self.tracking.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.tenancy.clone(),
                guard.metrics.clone(),
                guard.plugin_trust.clone(),
            )
        };
        json!({
            "auth": {
                "sha256": auth.digest,
                "generation": auth.generation,
                "healthy": auth.is_healthy(),
                "disabled": auth.disabled,
                "fail_closed": auth.is_fail_closed_at(now),
                "max_stale_seconds": auth.max_stale_secs,
                "stale_seconds": stale_seconds,
                "loaded_at": auth.loaded_at,
                "failing_since": auth.failing_since_unix,
                "last_error": auth.last_error,
            },
            "tenancy": {
                "sha256": tenancy.digest,
                "generation": tenancy.generation,
                "healthy": tenancy.last_error.is_none(),
                "loaded_at": tenancy.loaded_at,
                "last_error": tenancy.last_error,
            },
            "metrics": {
                "sha256": metrics.digest,
                "generation": metrics.generation,
                "healthy": metrics.last_error.is_none(),
                "loaded_at": metrics.loaded_at,
                "last_error": metrics.last_error,
            },
            "plugin_trust": {
                "sha256": plugin_trust.digest,
                "generation": plugin_trust.generation,
                "healthy": plugin_trust.last_error.is_none(),
                "loaded_at": plugin_trust.loaded_at,
                "last_error": plugin_trust.last_error,
            }
        })
    }

    /// Independently reloads authentication, tenancy, and rollout-metrics control domains so
    /// an invalid unrelated configuration can never block urgent credential revocation.
    pub fn refresh_domains(&self, audit: &crate::audit::Audit, version: u64) -> RefreshSummary {
        let _guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut summary = RefreshSummary::default();
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();

        let prev_active = self.active.load_full();
        let prev_auth = self.auth.load_full();
        let (mut next_creds, mut next_auth) =
            (prev_active.credentials.clone(), (*prev_auth).clone());
        let (
            mut next_tenancy_pol,
            mut next_tenancy_meta,
            mut next_metrics,
            mut next_metrics_meta,
            mut next_plugin_trust,
            mut next_plugin_trust_meta,
        ) = {
            let track = self.tracking.lock().unwrap_or_else(|e| e.into_inner());
            (
                prev_active.tenant_policy.clone(),
                track.tenancy.clone(),
                prev_active.metrics.clone(),
                track.metrics.clone(),
                (*self.plugin_trust.load_full()).clone(),
                track.plugin_trust.clone(),
            )
        };

        // 1. Auth / revocation domain (isolated from tenancy & rollout metrics failures).
        match auth_digest(&self.options) {
            Ok(dig) if dig == next_auth.digest => {
                if next_auth.failing_since.is_some() || next_auth.last_error.is_some() {
                    next_auth.failing_since = None;
                    next_auth.failing_since_unix = None;
                    next_auth.last_error = None;
                }
            }
            Ok(_) => match load_auth_domain(&self.options) {
                Ok((dig, creds)) => {
                    let op = format!("reload-auth-policy/{dig}");
                    match audit.record("control", &op, version, "attempt") {
                        Ok(()) => {
                            next_auth.disabled = creds.is_disabled();
                            next_auth.digest = dig;
                            next_auth.generation = next_auth.generation.saturating_add(1);
                            next_auth.loaded_at = now_unix;
                            next_auth.failing_since = None;
                            next_auth.failing_since_unix = None;
                            next_auth.last_error = None;
                            next_creds = creds;
                            summary.auth_changed = true;
                            if let Err(error) = audit.record("control", &op, version, "committed") {
                                log::error!("auth control reload audit: {error}");
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            if next_auth.failing_since.is_none() {
                                next_auth.failing_since = Some(now_inst);
                                next_auth.failing_since_unix = Some(now_unix);
                            }
                            next_auth.last_error = Some(msg.clone());
                            summary.auth_error = Some(msg);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    if next_auth.failing_since.is_none() {
                        next_auth.failing_since = Some(now_inst);
                        next_auth.failing_since_unix = Some(now_unix);
                    }
                    next_auth.last_error = Some(msg.clone());
                    summary.auth_error = Some(msg);
                }
            },
            Err(e) => {
                let msg = format!("{e:#}");
                if next_auth.failing_since.is_none() {
                    next_auth.failing_since = Some(now_inst);
                    next_auth.failing_since_unix = Some(now_unix);
                }
                next_auth.last_error = Some(msg.clone());
                summary.auth_error = Some(msg);
            }
        }

        // 2. Tenancy policy domain.
        match tenancy_digest(&self.limits) {
            Ok(dig) if dig == next_tenancy_meta.digest => {
                next_tenancy_meta.last_error = None;
            }
            Ok(_) => match load_tenancy_domain(&self.limits) {
                Ok((dig, policy)) => {
                    let op = format!("reload-tenant-policy/{dig}");
                    match audit.record("control", &op, version, "attempt") {
                        Ok(()) => {
                            next_tenancy_meta.digest = dig;
                            next_tenancy_meta.generation =
                                next_tenancy_meta.generation.saturating_add(1);
                            next_tenancy_meta.loaded_at = now_unix;
                            next_tenancy_meta.last_error = None;
                            next_tenancy_pol = policy;
                            summary.tenancy_changed = true;
                            if let Err(error) = audit.record("control", &op, version, "committed") {
                                log::error!("tenant control reload audit: {error}");
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            next_tenancy_meta.last_error = Some(msg.clone());
                            summary.tenancy_error = Some(msg);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    next_tenancy_meta.last_error = Some(msg.clone());
                    summary.tenancy_error = Some(msg);
                }
            },
            Err(e) => {
                let msg = format!("{e:#}");
                next_tenancy_meta.last_error = Some(msg.clone());
                summary.tenancy_error = Some(msg);
            }
        }

        // 3. Rollout metrics provider domain.
        match metrics_digest(&self.limits) {
            Ok(dig) if dig == next_metrics_meta.digest => {
                next_metrics_meta.last_error = None;
            }
            Ok(_) => match load_metrics_domain(&self.limits) {
                Ok((dig, metrics)) => {
                    let op = format!("reload-metrics-policy/{dig}");
                    match audit.record("control", &op, version, "attempt") {
                        Ok(()) => {
                            next_metrics_meta.digest = dig;
                            next_metrics_meta.generation =
                                next_metrics_meta.generation.saturating_add(1);
                            next_metrics_meta.loaded_at = now_unix;
                            next_metrics_meta.last_error = None;
                            next_metrics = metrics;
                            summary.metrics_changed = true;
                            if let Err(error) = audit.record("control", &op, version, "committed") {
                                log::error!("metrics control reload audit: {error}");
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            next_metrics_meta.last_error = Some(msg.clone());
                            summary.metrics_error = Some(msg);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    next_metrics_meta.last_error = Some(msg.clone());
                    summary.metrics_error = Some(msg);
                }
            },
            Err(e) => {
                let msg = format!("{e:#}");
                next_metrics_meta.last_error = Some(msg.clone());
                summary.metrics_error = Some(msg);
            }
        }

        // 4. Platform plugin trust & provenance domain.
        match plugin_trust_digest(&self.limits) {
            Ok(dig) if dig == next_plugin_trust_meta.digest => {
                next_plugin_trust_meta.last_error = None;
            }
            Ok(_) => match load_plugin_trust_domain(&self.limits) {
                Ok((dig, policy)) => {
                    let op = format!("reload-plugin-trust-policy/{dig}");
                    match audit.record("control", &op, version, "attempt") {
                        Ok(()) => {
                            next_plugin_trust_meta.digest = dig;
                            next_plugin_trust_meta.generation =
                                next_plugin_trust_meta.generation.saturating_add(1);
                            next_plugin_trust_meta.loaded_at = now_unix;
                            next_plugin_trust_meta.last_error = None;
                            next_plugin_trust = policy;
                            summary.plugin_trust_changed = true;
                            if let Err(error) = audit.record("control", &op, version, "committed") {
                                log::error!("plugin_trust control reload audit: {error}");
                            }
                        }
                        Err(e) => {
                            let msg = format!("{e:#}");
                            next_plugin_trust_meta.last_error = Some(msg.clone());
                            summary.plugin_trust_error = Some(msg);
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    next_plugin_trust_meta.last_error = Some(msg.clone());
                    summary.plugin_trust_error = Some(msg);
                }
            },
            Err(e) => {
                let msg = format!("{e:#}");
                next_plugin_trust_meta.last_error = Some(msg.clone());
                summary.plugin_trust_error = Some(msg);
            }
        }

        let auth_meta_changed = next_auth.digest != prev_auth.digest
            || next_auth.last_error != prev_auth.last_error
            || next_auth.failing_since.is_some() != prev_auth.failing_since.is_some()
            || next_auth.disabled != prev_auth.disabled;
        if auth_meta_changed {
            self.auth.store(Arc::new(next_auth.clone()));
        }
        {
            let mut track = self.tracking.lock().unwrap_or_else(|e| e.into_inner());
            track.tenancy = next_tenancy_meta.clone();
            track.metrics = next_metrics_meta.clone();
            track.plugin_trust = next_plugin_trust_meta.clone();
        }
        if summary.plugin_trust_changed {
            self.plugin_trust.store(Arc::new(next_plugin_trust));
        }
        if summary.any_changed() {
            let digest = composite_digest(
                &next_auth.digest,
                &next_tenancy_meta.digest,
                &next_metrics_meta.digest,
                &next_plugin_trust_meta.digest,
            );
            self.active.store(Arc::new(State {
                credentials: next_creds,
                tenant_policy: next_tenancy_pol,
                digest,
                metrics: next_metrics,
            }));
        }
        summary
    }

    /// Convenience wrapper preserving legacy `Result<bool>` semantics for callers and tests.
    pub fn refresh(&self, audit: &crate::audit::Audit, version: u64) -> Result<bool> {
        let summary = self.refresh_domains(audit, version);
        if let Some(err) = summary.first_error()
            && !summary.any_changed()
        {
            anyhow::bail!("{err}");
        }
        Ok(summary.any_changed())
    }
}

pub struct Watch(pub Arc<crate::runtime::Shared>);

#[async_trait]
impl BackgroundService for Watch {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let watch_ms = crate::runtime::env_parse_clamped(
            "RGNIX_CONTROL_WATCH_INTERVAL_MS",
            1000u64,
            100,
            60_000,
        );
        let mut tick = tokio::time::interval(Duration::from_millis(watch_ms));
        let mut last_errors = [String::new(), String::new(), String::new(), String::new()];
        let sync_auth_gauges = || {
            let auth = self.0.controls.auth.load();
            self.0
                .telemetry
                .control_auth_generation
                .set(auth.generation as i64);
            self.0
                .telemetry
                .control_auth_healthy
                .set(i64::from(auth.is_healthy()));
            self.0
                .telemetry
                .control_auth_fail_closed
                .set(i64::from(auth.is_fail_closed_at(Instant::now())));
        };
        sync_auth_gauges();
        loop {
            tokio::select! { _=shutdown.changed()=>break, _=tick.tick()=>{} }
            let controls = self.0.controls.clone();
            let audit = self.0.audit.clone();
            let version = self.0.snapshot.load().version;
            match tokio::task::spawn_blocking(move || controls.refresh_domains(&audit, version))
                .await
            {
                Ok(summary) => {
                    let domains = [
                        ("auth", summary.auth_changed, summary.auth_error),
                        ("tenancy", summary.tenancy_changed, summary.tenancy_error),
                        ("metrics", summary.metrics_changed, summary.metrics_error),
                        (
                            "plugin_trust",
                            summary.plugin_trust_changed,
                            summary.plugin_trust_error,
                        ),
                    ];
                    for (idx, (name, changed, err)) in domains.into_iter().enumerate() {
                        if changed {
                            self.0.telemetry.control_reloads.inc();
                            self.0
                                .telemetry
                                .control_domain_reloads
                                .with_label_values(&[name])
                                .inc();
                        }
                        match err {
                            Some(message) => {
                                if message != last_errors[idx] {
                                    self.0.telemetry.control_reload_errors.inc();
                                    self.0
                                        .telemetry
                                        .control_domain_reload_errors
                                        .with_label_values(&[name])
                                        .inc();
                                    log::error!("{name} control policy reload rejected: {message}");
                                    last_errors[idx] = message;
                                }
                            }
                            None => last_errors[idx].clear(),
                        }
                    }
                    sync_auth_gauges();
                }
                Err(error) => {
                    let message = format!("{error:?}");
                    if message != last_errors[0] {
                        self.0.telemetry.control_reload_errors.inc();
                        log::error!("control reload task failed: {message}");
                        last_errors[0] = message;
                    }
                    sync_auth_gauges();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(raw: &str) -> String {
        format!("{:x}", Sha256::digest(raw.as_bytes()))
    }

    fn bearer_headers(token: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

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

    #[test]
    fn auth_revocation_succeeds_despite_invalid_unrelated_metrics_and_tenancy_configs() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let users_path = dir.path().join("users.json");
        let token_path = dir.path().join("admin.token");
        let tenancy_path = dir.path().join("tenancy.json");
        let metrics_path = dir.path().join("metrics.json");
        let audit_path = dir.path().join("audit.log");

        let tok_static = "static-admin-token-0123456789abcdef0123456789";
        let tok_alice = "alice-token-0123456789abcdef0123456789abcdef";
        let tok_bob = "bob-token-0123456789abcdef0123456789abcdef01";

        std::fs::write(&token_path, tok_static)?;
        std::fs::write(
            &users_path,
            json!({
                "users": [
                    { "name": "alice", "role": "writer", "token_sha256": sha256_hex(tok_alice) },
                    { "name": "bob", "role": "reader", "token_sha256": sha256_hex(tok_bob) }
                ]
            })
            .to_string(),
        )?;
        std::fs::write(
            &tenancy_path,
            json!({ "namespaces": { "orders": { "max_inflight": 16, "max_plugins": 2 } } })
                .to_string(),
        )?;
        std::fs::write(
            &metrics_path,
            json!({
                "gates": {
                    "latency": { "url": "http://127.0.0.1:9000/q", "pointer": "/v", "max": 50.0 }
                }
            })
            .to_string(),
        )?;

        let diag_opts = crate::diagnostics::Options {
            admin_token_file: Some(token_path),
            admin_users_file: Some(users_path.clone()),
            ..Default::default()
        };
        let limits = crate::runtime::Limits {
            tenant_policy_file: Some(tenancy_path.clone()),
            rollout_metrics_file: Some(metrics_path.clone()),
            ..crate::runtime::Limits::for_test()
        };
        let controls = Controls::new(diag_opts, limits)?;
        let audit = crate::audit::Audit::open(&audit_path)?;

        // Initial auth works for static writer, alice, and bob.
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_static)),
            AuthOutcome::Authenticated(id) if id.principal.name == "writer"
        ));
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_alice)),
            AuthOutcome::Authenticated(id) if id.principal.name == "alice"
        ));
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_bob)),
            AuthOutcome::Authenticated(id) if id.principal.name == "bob"
        ));

        // Corrupt BOTH unrelated control files (metrics + tenancy) AND revoke alice + static token!
        std::fs::write(&metrics_path, "{broken-json")?;
        std::fs::write(&tenancy_path, "{broken-tenancy")?;
        std::fs::write(
            &users_path,
            json!({
                "users": [
                    { "name": "bob", "role": "reader", "token_sha256": sha256_hex(tok_bob) }
                ],
                "revoked_tokens_sha256": [sha256_hex(tok_static)]
            })
            .to_string(),
        )?;

        let summary = controls.refresh_domains(&audit, 2);
        assert!(summary.auth_changed, "valid auth revocation must commit");
        assert!(summary.auth_error.is_none());
        assert!(!summary.tenancy_changed && summary.tenancy_error.is_some());
        assert!(!summary.metrics_changed && summary.metrics_error.is_some());
        assert_eq!(controls.auth.load().generation, 2);

        // Verify REAL authentication outcomes (not just reload metrics):
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_alice)),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_static)),
            AuthOutcome::Unauthorized
        ));
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_bob)),
            AuthOutcome::Authenticated(id) if id.principal.name == "bob"
        ));
        // Unrelated last-known-good tenancy & metrics remain intact while reporting domain errors.
        assert!(controls.active.load().tenant_policy.is_some());
        assert!(controls.active.load().metrics.gates.contains_key("latency"));
        let diag = controls.diagnostic();
        assert_eq!(diag["auth"]["healthy"], true);
        assert_eq!(diag["auth"]["generation"], 2);
        assert_eq!(diag["tenancy"]["healthy"], false);
        assert_eq!(diag["metrics"]["healthy"], false);
        Ok(())
    }

    #[test]
    fn auth_max_stale_seconds_fails_closed_and_recovers_plus_emergency_disable() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let users_path = dir.path().join("users.json");
        let audit_path = dir.path().join("audit.log");
        let tok_alice = "alice-token-0123456789abcdef0123456789abcdef";

        std::fs::write(
            &users_path,
            json!({
                "users": [
                    { "name": "alice", "role": "writer", "token_sha256": sha256_hex(tok_alice) }
                ]
            })
            .to_string(),
        )?;

        let diag_opts = crate::diagnostics::Options {
            admin_users_file: Some(users_path.clone()),
            admin_auth_max_stale_seconds: 30,
            ..Default::default()
        };
        let controls = Controls::new(diag_opts, crate::runtime::Limits::for_test())?;
        let audit = crate::audit::Audit::open(&audit_path)?;

        // Corrupt auth file: enters failing state with bounded staleness.
        std::fs::write(&users_path, "{corrupt-auth")?;
        let summary = controls.refresh_domains(&audit, 1);
        assert!(summary.auth_error.is_some());
        let failing_since = controls
            .auth
            .load()
            .failing_since
            .expect("failing_since must be recorded");

        // Within max_stale_seconds (29s): still serves last-known-good.
        assert!(matches!(
            controls.authenticate_at(&bearer_headers(tok_alice), failing_since + Duration::from_secs(29)),
            AuthOutcome::Authenticated(id) if id.principal.name == "alice"
        ));
        // At/beyond max_stale_seconds (30s): MUST fail closed with StaleUnavailable.
        assert!(matches!(
            controls.authenticate_at(
                &bearer_headers(tok_alice),
                failing_since + Duration::from_secs(30)
            ),
            AuthOutcome::StaleUnavailable
        ));

        // Emergency disable immediately fails closed with Disabled even when file is valid.
        std::fs::write(
            &users_path,
            json!({
                "disabled": true,
                "users": [
                    { "name": "alice", "role": "writer", "token_sha256": sha256_hex(tok_alice) }
                ]
            })
            .to_string(),
        )?;
        let summary_disable = controls.refresh_domains(&audit, 2);
        assert!(summary_disable.auth_changed && summary_disable.auth_error.is_none());
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_alice)),
            AuthOutcome::Disabled
        ));

        // Re-enabling recovers cleanly.
        std::fs::write(
            &users_path,
            json!({
                "disabled": false,
                "users": [
                    { "name": "alice", "role": "writer", "token_sha256": sha256_hex(tok_alice) }
                ]
            })
            .to_string(),
        )?;
        let summary_recover = controls.refresh_domains(&audit, 3);
        assert!(summary_recover.auth_changed && summary_recover.auth_error.is_none());
        assert!(matches!(
            controls.authenticate(&bearer_headers(tok_alice)),
            AuthOutcome::Authenticated(id) if id.principal.name == "alice"
        ));
        Ok(())
    }

    #[test]
    fn custom_verifier_survives_auth_domain_hot_reload_and_honors_kill_switches() -> Result<()> {
        struct HeaderVerifier;
        impl AuthVerifier for HeaderVerifier {
            fn verify(&self, headers: &http::HeaderMap) -> AuthDecision {
                match headers.get("x-ext-auth").and_then(|v| v.to_str().ok()) {
                    Some("ok") => AuthDecision::Authenticated(AuthIdentity {
                        principal: Principal {
                            name: "ext-writer".into(),
                            role: crate::diagnostics::auth::Role::Writer,
                            namespaces: None,
                        },
                        agent_id: Some("agt-1".into()),
                        human_sponsor: Some("bob@example.com".into()),
                        auth_method: Some("mtls_oidc".into()),
                        groups: vec!["secops".into()],
                    }),
                    Some("bad") => AuthDecision::Deny {
                        reason: "certificate revoked".into(),
                    },
                    _ => AuthDecision::Abstain,
                }
            }
        }

        let dir = tempfile::tempdir()?;
        let users_path = dir.path().join("users.json");
        let audit_path = dir.path().join("audit.log");
        let tok_static = "static-admin-token-0123456789abcdef0123456789";
        std::fs::write(
            &users_path,
            json!({
                "users": [
                    { "name": "alice", "role": "reader", "token_sha256": sha256_hex(tok_static) }
                ]
            })
            .to_string(),
        )?;

        let diag_opts = crate::diagnostics::Options {
            admin_users_file: Some(users_path.clone()),
            admin_auth_max_stale_seconds: 15,
            ..Default::default()
        };
        let controls = Controls::new_with_verifier(
            diag_opts,
            crate::runtime::Limits::for_test(),
            Some(Arc::new(HeaderVerifier)),
        )?;
        let audit = crate::audit::Audit::open(&audit_path)?;
        assert!(controls.has_blocking_verifier());

        let mut ext_ok = http::HeaderMap::new();
        ext_ok.insert("x-ext-auth", http::HeaderValue::from_static("ok"));
        assert!(matches!(
            controls.authenticate(&ext_ok),
            AuthOutcome::Authenticated(ref id)
                if id.principal.name == "ext-writer" && id.agent_id.as_deref() == Some("agt-1")
        ));

        // Explicit Deny must block static bearer fallback.
        let mut ext_bad = bearer_headers(tok_static);
        ext_bad.insert("x-ext-auth", http::HeaderValue::from_static("bad"));
        assert!(matches!(
            controls.authenticate(&ext_bad),
            AuthOutcome::Denied(ref r) if r.contains("revoked")
        ));

        // Hot-reload admin_users_file: custom verifier MUST survive reload intact.
        std::fs::write(&users_path, json!({ "users": [] }).to_string())?;
        let summary = controls.refresh_domains(&audit, 2);
        assert!(summary.auth_changed && summary.auth_error.is_none());
        assert!(matches!(
            controls.authenticate(&ext_ok),
            AuthOutcome::Authenticated(ref id) if id.principal.name == "ext-writer"
        ));

        // Emergency disable in admin_users_file MUST fail closed even with custom verifier.
        std::fs::write(
            &users_path,
            json!({ "disabled": true, "users": [] }).to_string(),
        )?;
        let summary_dis = controls.refresh_domains(&audit, 3);
        assert!(summary_dis.auth_changed);
        assert!(matches!(
            controls.authenticate(&ext_ok),
            AuthOutcome::Disabled
        ));

        // Re-enable, then corrupt file past max_stale_seconds -> StaleUnavailable overrides verifier.
        std::fs::write(
            &users_path,
            json!({ "disabled": false, "users": [] }).to_string(),
        )?;
        controls.refresh_domains(&audit, 4);
        std::fs::write(&users_path, "{corrupt")?;
        controls.refresh_domains(&audit, 5);
        let since = controls.auth.load().failing_since.unwrap();
        assert!(matches!(
            controls.authenticate_at(&ext_ok, since + Duration::from_secs(15)),
            AuthOutcome::StaleUnavailable
        ));
        Ok(())
    }
}
