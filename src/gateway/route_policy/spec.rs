use super::{GROUP, ValidatedPolicy, apply::apply_spec_fields};
use crate::{backend, model::Settings, rollout, traffic};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Spec {
    pub target_refs: Vec<super::super::spec::Reference>,
    #[serde(default)]
    pub traffic: Option<TrafficSpec>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitSpec>,
    #[serde(default)]
    pub concurrency: Option<ConcurrencySpec>,
    #[serde(default)]
    pub security: Option<SecuritySpec>,
    #[serde(default)]
    pub request: Option<RequestSpec>,
    #[serde(default)]
    pub cache: Option<CacheSpec>,
    #[serde(default)]
    pub upstream: Option<UpstreamSpec>,
    #[serde(default)]
    pub body: Option<BodySpec>,
    #[serde(default)]
    pub script: Option<ScriptSpec>,
    #[serde(default)]
    pub compression: Vec<String>,
    #[serde(default)]
    pub gzip_level: Option<u32>,
    #[serde(default)]
    pub brotli_level: Option<u32>,
    #[serde(default)]
    pub max_body_size: Option<String>,
    #[serde(default)]
    pub timeouts: Option<IoTimeoutsSpec>,
    #[serde(default)]
    pub access_log: Option<bool>,
    #[serde(default)]
    pub cors: Option<crate::cors::CorsPolicy>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficSpec {
    pub revision: String,
    pub backends: Vec<TrafficBackend>,
    #[serde(default)]
    pub cohort: Option<String>,
    #[serde(default)]
    pub cohort_hash: Option<rollout::CohortHash>,
    #[serde(default)]
    pub mirror: Option<TrafficMirror>,
    #[serde(default)]
    pub mirrors: Vec<TrafficMirror>,
    #[serde(default)]
    pub rollback: Option<TrafficRollback>,
    #[serde(default)]
    pub steps: Vec<TrafficStep>,
    #[serde(default)]
    pub metric_gates: Vec<String>,
    #[serde(default)]
    pub metric_rollback: Option<TrafficMetricRollback>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub max_experiment_ttl: Option<String>,
    #[serde(default)]
    pub force_trace_sample: bool,
    #[serde(default)]
    pub experiments_disabled: bool,
    #[serde(default)]
    pub experiment_id: Option<String>,
    #[serde(default)]
    pub agent_task_id: Option<String>,
    #[serde(default)]
    pub mirror_guard: Option<MirrorGuardSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorGuardSpec {
    #[serde(default)]
    pub max_qps: Option<u32>,
    #[serde(default)]
    pub max_concurrency: Option<usize>,
    #[serde(default)]
    pub budget_scope: crate::model::MirrorBudgetScope,
    #[serde(default = "default_mirror_guard_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_mirror_guard_timeout")]
    pub timeout: String,
    #[serde(default)]
    pub new_trace_id: bool,
    #[serde(default)]
    pub allow_self_mirror: bool,
    #[serde(default)]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub allow_headers: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default)]
    pub replace_header_from_secret: Option<ReplaceHeaderSecretSpec>,
}

fn default_mirror_guard_body() -> usize {
    262_144
}
fn default_mirror_guard_timeout() -> String {
    "5s".into()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplaceHeaderSecretSpec {
    pub header: String,
    pub secret_ref: String,
    pub key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficBackend {
    pub service: String,
    pub weight: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficMirror {
    pub service: String,
    pub percent: u32,
    #[serde(default = "default_mirror_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_mirror_timeout")]
    pub timeout_ms: u64,
}
fn default_mirror_body() -> usize {
    65536
}
fn default_mirror_timeout() -> u64 {
    500
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficRollback {
    pub fallback: String,
    pub min_requests: usize,
    #[serde(default)]
    pub error_percent: u32,
    #[serde(default)]
    pub error_basis_points: Option<u32>,
    pub window_seconds: u64,
    #[serde(default)]
    pub max_p95_ms: Option<u64>,
    #[serde(default)]
    pub latency_percentile: Option<u8>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficStep {
    pub weights: BTreeMap<String, u32>,
    pub duration_seconds: u64,
    #[serde(default = "default_min_requests")]
    pub min_requests: usize,
    #[serde(default)]
    pub approval: bool,
}
fn default_min_requests() -> usize {
    20
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficMetricRollback {
    pub consecutive_failures: usize,
    #[serde(default)]
    pub failure_seconds: u64,
    #[serde(default)]
    pub unavailable: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitSpec {
    #[serde(default)]
    pub local: Option<LocalRateSpec>,
    #[serde(default)]
    pub external: Option<ExternalRateSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LocalRateSpec {
    pub requests_per_second: u32,
    #[serde(default)]
    pub burst: Option<u32>,
    #[serde(default = "default_ip")]
    pub key: String,
    #[serde(default)]
    pub scope: traffic::RateScope,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalRateSpec {
    pub endpoint: String,
    pub domain: String,
    #[serde(default = "default_rls_timeout")]
    pub timeout: String,
    #[serde(default)]
    pub failure_mode: traffic::FailureMode,
    #[serde(default = "default_ip")]
    pub key: String,
    #[serde(default)]
    pub descriptor_key: Option<String>,
    #[serde(default = "default_true")]
    pub headers_passthrough: bool,
    #[serde(default)]
    pub ca_secret: Option<String>,
}
fn default_ip() -> String {
    "ip".into()
}
fn default_rls_timeout() -> String {
    "50ms".into()
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConcurrencySpec {
    pub limit: u32,
    #[serde(default = "default_ip")]
    pub key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecuritySpec {
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub jwt: Option<JwtSpec>,
    #[serde(default)]
    pub external_auth: Option<ExternalAuthSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtSpec {
    pub secret_name: String,
    pub issuer: String,
    pub audience: String,
    #[serde(default = "default_rs256")]
    pub algorithm: String,
}
fn default_rs256() -> String {
    "RS256".into()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalAuthSpec {
    pub service: String,
    #[serde(default = "default_auth_timeout")]
    pub timeout: String,
    #[serde(default)]
    pub response_headers: Vec<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub forward_headers: Vec<String>,
    #[serde(default)]
    pub ca_secret_ref: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
}
fn default_auth_timeout() -> String {
    "3s".into()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestSpec {
    #[serde(default = "default_true")]
    pub buffering: bool,
    #[serde(default)]
    pub buffer_size: Option<String>,
    #[serde(default)]
    pub next_upstream: Vec<String>,
    #[serde(default)]
    pub tries: Option<usize>,
    #[serde(default)]
    pub timeout: Option<String>,
    #[serde(default)]
    pub backoff: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CacheSpec {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub valid: BTreeMap<String, String>,
    #[serde(default)]
    pub bypass: Vec<String>,
    #[serde(default)]
    pub no_cache: Vec<String>,
    #[serde(default)]
    pub lock: bool,
    #[serde(default)]
    pub lock_timeout: Option<String>,
    #[serde(default)]
    pub use_stale: Vec<String>,
    #[serde(default)]
    pub buffering: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamSpec {
    #[serde(default)]
    pub balance: Option<String>,
    #[serde(default)]
    pub max_inflight: Option<usize>,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub health_interval: Option<String>,
    #[serde(default)]
    pub health_timeout: Option<String>,
    #[serde(default)]
    pub health_status: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub ca_secret: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub ssl_pqc: Option<String>,
    #[serde(default)]
    pub ssl_groups: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BodySpec {
    pub mode: String,
    #[serde(default)]
    pub max_size: Option<String>,
    #[serde(default)]
    pub timeout: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptSpec {
    #[serde(default)]
    pub config_map_ref: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub artifact: Option<ArtifactSpec>,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
    #[serde(default)]
    pub config_ref: Option<ConfigRefSpec>,
    #[serde(default)]
    pub metrics: Vec<String>,
    #[serde(default)]
    pub fuel: Option<u64>,
    #[serde(default)]
    pub strict_null_check: bool,
    #[serde(default)]
    pub on_error: Option<String>,
    #[serde(default)]
    pub fallback_backend: Option<String>,
    #[serde(default)]
    pub capabilities: Option<crate::model::ScriptCapabilities>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactSpec {
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub pull_secret_ref: Option<String>,
    #[serde(default)]
    pub signature: Option<ArtifactSignatureSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactSignatureSpec {
    #[serde(default)]
    pub public_key_ref: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigRefSpec {
    pub config_map_ref: String,
    pub key: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IoTimeoutsSpec {
    #[serde(default)]
    pub connect: Option<String>,
    #[serde(default)]
    pub read: Option<String>,
    #[serde(default)]
    pub send: Option<String>,
    #[serde(default)]
    pub keepalive: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_body_total: Option<String>,
}

pub(super) fn validate_spec(spec: &Spec) -> Result<ValidatedPolicy> {
    ensure!(
        spec.target_refs.len() == 1,
        "RoutePolicy requires exactly one targetRef"
    );
    let target = &spec.target_refs[0];
    let group = crate::gateway::references::target_group(target.group.as_deref());
    let kind = target.kind.as_deref().unwrap_or("");
    ensure!(
        group == GROUP
            && matches!(kind, "HTTPRoute" | "GRPCRoute")
            && target.namespace.is_none()
            && target.section_name.is_none()
            && target.port.is_none()
            && !target.name.is_empty(),
        "targetRef must be a same-namespace HTTPRoute or GRPCRoute"
    );

    let rollout = if let Some(t) = &spec.traffic {
        let to_mirror = |m: &TrafficMirror| rollout::Mirror {
            service: m.service.clone(),
            percent: m.percent,
            max_body_bytes: m.max_body_bytes,
            timeout_ms: m.timeout_ms,
        };
        let metric_rollback = t
            .metric_rollback
            .as_ref()
            .map(|mr| -> Result<rollout::metrics::Rollback> {
                let unavailable = match mr.unavailable.as_deref().unwrap_or("pause") {
                    "pause" => rollout::metrics::Unavailable::Pause,
                    "rollback" => rollout::metrics::Unavailable::Rollback,
                    other => bail!("invalid metricRollback unavailable mode {other}"),
                };
                Ok(rollout::metrics::Rollback {
                    consecutive_failures: u32::try_from(mr.consecutive_failures)
                        .context("invalid consecutiveFailures")?,
                    failure_seconds: mr.failure_seconds,
                    unavailable,
                })
            })
            .transpose()?;
        let parsed = rollout::Policy {
            revision: t.revision.clone(),
            backends: t
                .backends
                .iter()
                .map(|b| rollout::Target {
                    service: b.service.clone(),
                    weight: b.weight,
                })
                .collect(),
            mirror: t.mirror.as_ref().map(to_mirror),
            mirrors: t.mirrors.iter().map(to_mirror).collect(),
            rollback: t.rollback.as_ref().map(|r| rollout::Rollback {
                fallback: r.fallback.clone(),
                min_requests: r.min_requests,
                error_percent: r.error_percent,
                error_basis_points: r.error_basis_points,
                window_seconds: r.window_seconds,
                max_p95_ms: r.max_p95_ms,
                latency_percentile: r.latency_percentile,
            }),
            steps: t
                .steps
                .iter()
                .map(|s| rollout::Step {
                    weights: s.weights.clone(),
                    duration_seconds: s.duration_seconds,
                    min_requests: s.min_requests,
                    approval: s.approval,
                })
                .collect(),
            cohort: t.cohort.clone(),
            cohort_hash: t.cohort_hash,
            metric_gates: t.metric_gates.clone(),
            metric_rollback,
            expires_at: t.expires_at.clone(),
            force_trace_sample: t.force_trace_sample,
            experiment_id: t.experiment_id.clone(),
            agent_task_id: t.agent_task_id.clone(),
        };
        parsed.validate()?;
        Some(parsed)
    } else {
        None
    };

    // Dry-run validate all settings fields so invalid policies fail immediately at build time.
    let mut dummy_settings = Settings::default();
    let mut dummy_upstream = backend::Options::default();
    apply_spec_fields(spec, &mut dummy_settings, &mut dummy_upstream, None, None)?;
    if let Some(script) = &spec.script {
        validate_script_spec(script)?;
    }

    Ok(ValidatedPolicy {
        spec: spec.clone(),
        rollout,
    })
}

fn validate_script_spec(script: &ScriptSpec) -> Result<()> {
    let has_cm = script.config_map_ref.is_some() || script.key.is_some();
    let has_artifact = script.artifact.is_some();
    let has_declarative_cfg = script.config_ref.is_some() || script.config.is_some();
    ensure!(
        !(has_cm && has_artifact),
        "RoutePolicy script configMapRef+key and artifact are mutually exclusive"
    );
    ensure!(
        has_cm || has_artifact || has_declarative_cfg,
        "RoutePolicy script must specify configMapRef+key, artifact, or configRef/config"
    );
    if has_cm {
        ensure!(
            script
                .config_map_ref
                .as_deref()
                .is_some_and(|s| !s.is_empty())
                && script.key.as_deref().is_some_and(|s| !s.is_empty()),
            "RoutePolicy script requires non-empty configMapRef and key"
        );
    }
    if let Some(artifact) = &script.artifact {
        crate::script::artifact::parse_sha256_hex(&artifact.sha256)?;
        ensure!(
            artifact.url.starts_with("https://") || artifact.url.starts_with("oci://"),
            "RoutePolicy script artifact.url must use https:// or oci://"
        );
        if let Some(secret) = &artifact.pull_secret_ref {
            ensure!(!secret.is_empty(), "pullSecretRef cannot be empty");
        }
        if let Some(sig) = &artifact.signature {
            ensure!(
                !sig.public_key_ref.is_empty() || sig.value.is_some(),
                "signature requires publicKeyRef or value"
            );
            if let Some(val) = &sig.value {
                crate::script::decode_base64(val)
                    .context("signature.value must be valid base64")?;
            }
        }
    }
    if let Some(cfg) = &script.config {
        ensure!(
            serde_json::to_vec(cfg)?.len() <= 256 * 1024,
            "RoutePolicy script.config exceeds 256 KiB"
        );
    }
    if let Some(cfg_ref) = &script.config_ref {
        ensure!(
            !cfg_ref.config_map_ref.is_empty() && !cfg_ref.key.is_empty(),
            "RoutePolicy script.configRef requires non-empty configMapRef and key"
        );
    }
    if let Some(mode) = &script.on_error {
        ensure!(
            matches!(mode.as_str(), "failClosed" | "failOpen" | "fallback"),
            "RoutePolicy script.onError must be failClosed, failOpen, or fallback"
        );
        if mode == "fallback" {
            ensure!(
                script
                    .fallback_backend
                    .as_deref()
                    .is_some_and(|s| !s.is_empty()),
                "RoutePolicy script.onError=fallback requires fallbackBackend"
            );
        }
    }
    if let Some(caps) = &script.capabilities {
        caps.validate()?;
    }
    crate::script::PluginConfig::default().with_policy(&script.metrics, script.fuel)?;
    Ok(())
}
