//! Gateway API Policy Attachment CRD (`rgnix.io/v1beta1`, legacy `rgnix.io/v1alpha1`, kind `RoutePolicy`).
//!
//! Replaces multiline JSON annotations with strongly typed, schema-validated Kubernetes YAML
//! targeting `HTTPRoute` or `GRPCRoute` resources in the same namespace.

use super::{
    CONTROLLER, GROUP,
    controller::{Options, Resources},
    references::{find, objects, text},
    status::{Update, condition},
};
use crate::{backend, model::Settings, rollout, traffic};
use anyhow::{Context, Result, bail, ensure};
use kube::ResourceExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeMap, time::Duration};

pub const POLICY_GROUP: &str = "rgnix.io";
pub const POLICY_VERSION: &str = "v1beta1";
pub const LEGACY_POLICY_VERSION: &str = "v1alpha1";
pub const POLICY_API_VERSION: &str = "rgnix.io/v1beta1";
pub const LEGACY_POLICY_API_VERSION: &str = "rgnix.io/v1alpha1";
pub const POLICY_KIND: &str = "RoutePolicy";

pub fn is_supported_version(version: &str) -> bool {
    matches!(version, POLICY_VERSION | LEGACY_POLICY_VERSION)
}

pub fn is_supported_api_version(api_version: &str) -> bool {
    matches!(api_version, POLICY_API_VERSION | LEGACY_POLICY_API_VERSION)
}

type Target = (String, String, String); // (namespace, kind, name)

pub(crate) struct Policies(BTreeMap<Target, std::result::Result<ValidatedPolicy, String>>);

#[derive(Clone)]
pub(crate) struct ValidatedPolicy {
    pub spec: Spec,
    pub rollout: Option<rollout::Policy>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Spec {
    pub target_refs: Vec<super::spec::Reference>,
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
    pub max_body_size: Option<String>,
    #[serde(default)]
    pub timeouts: Option<IoTimeoutsSpec>,
    #[serde(default)]
    pub access_log: Option<bool>,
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
    pub rollback: Option<TrafficRollback>,
    #[serde(default)]
    pub steps: Vec<TrafficStep>,
    #[serde(default)]
    pub metric_gates: Vec<String>,
    #[serde(default)]
    pub metric_rollback: Option<TrafficMetricRollback>,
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
    pub error_percent: u32,
    pub window_seconds: u64,
    #[serde(default)]
    pub max_p95_ms: Option<u64>,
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

fn validate_spec(spec: &Spec) -> Result<ValidatedPolicy> {
    ensure!(
        spec.target_refs.len() == 1,
        "RoutePolicy requires exactly one targetRef"
    );
    let target = &spec.target_refs[0];
    let group = target.group.as_deref().unwrap_or(GROUP);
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
        let mut raw = json!({
            "revision": t.revision,
            "backends": t.backends,
            "metric_gates": t.metric_gates,
        });
        if let Some(c) = &t.cohort {
            raw["cohort"] = json!(c);
        }
        if let Some(h) = t.cohort_hash {
            raw["cohort_hash"] = json!(h);
        }
        if let Some(m) = &t.mirror {
            raw["mirror"] = json!({
                "service": m.service,
                "percent": m.percent,
                "max_body_bytes": m.max_body_bytes,
                "timeout_ms": m.timeout_ms,
            });
        }
        if let Some(r) = &t.rollback {
            raw["rollback"] = json!({
                "fallback": r.fallback,
                "min_requests": r.min_requests,
                "error_percent": r.error_percent,
                "window_seconds": r.window_seconds,
                "max_p95_ms": r.max_p95_ms,
            });
        }
        if !t.steps.is_empty() {
            raw["steps"] = json!(
                t.steps
                    .iter()
                    .map(|s| json!({
                        "weights": s.weights,
                        "duration_seconds": s.duration_seconds,
                        "min_requests": s.min_requests,
                        "approval": s.approval,
                    }))
                    .collect::<Vec<_>>()
            );
        }
        if let Some(mr) = &t.metric_rollback {
            raw["metric_rollback"] = json!({
                "consecutive_failures": mr.consecutive_failures,
                "failure_seconds": mr.failure_seconds,
                "unavailable": mr.unavailable.as_deref().unwrap_or("pause"),
            });
        }
        let parsed = rollout::Policy::parse(&raw.to_string())?;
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
    ensure!(
        has_cm ^ script.artifact.is_some(),
        "RoutePolicy script must specify either configMapRef+key or artifact (mutually exclusive)"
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
                !sig.public_key_ref.is_empty(),
                "signature.publicKeyRef cannot be empty"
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
    crate::script::PluginConfig::default().with_policy(&script.metrics, script.fuel)?;
    Ok(())
}

fn apply_spec_fields(
    spec: &Spec,
    settings: &mut Settings,
    upstream: &mut backend::Options,
    cache_zone: Option<&crate::cache::ZoneConfig>,
    upload_temp_dir: Option<&std::path::Path>,
) -> Result<()> {
    if let Some(rl) = &spec.rate_limit {
        if let Some(local) = &rl.local {
            settings.traffic.rate = Some(traffic::Rate {
                per_second: local.requests_per_second,
                burst: local.burst.unwrap_or(local.requests_per_second),
                key: traffic::Key::parse(&local.key)?,
            });
        }
        if let Some(ext) = &rl.external {
            let key = traffic::Key::parse(&ext.key)?;
            let descriptor_key = ext
                .descriptor_key
                .clone()
                .unwrap_or_else(|| key.default_descriptor_key());
            let timeout = crate::config::duration(&ext.timeout)?;
            if let Some(ca) = &ext.ca_secret {
                ensure!(
                    crate::tenancy::namespace_name(ca),
                    "invalid external rateLimit caSecret name"
                );
            }
            let parsed = traffic::ExternalRateLimit {
                endpoint: ext.endpoint.clone(),
                domain: ext.domain.clone(),
                timeout,
                failure: ext.failure_mode,
                key,
                descriptor_key,
                headers_passthrough: ext.headers_passthrough,
                ca_pem: None,
            };
            parsed.validate()?;
            parsed.validate_kubernetes()?;
            if ext.ca_secret.is_some() {
                ensure!(
                    parsed
                        .endpoints()?
                        .first()
                        .is_some_and(|u| u.scheme_str() == Some("https")),
                    "external rateLimit caSecret requires an https:// endpoint"
                );
            }
            settings.traffic.external_rate = Some(parsed);
        }
    }
    if let Some(conc) = &spec.concurrency {
        settings.traffic.concurrency = Some(traffic::Concurrency {
            limit: conc.limit,
            key: traffic::Key::parse(&conc.key)?,
        });
    }
    settings.traffic.validate()?;

    if let Some(sec) = &spec.security {
        if !sec.allow_cidrs.is_empty() {
            settings.identity.access.clear();
            for cidr in &sec.allow_cidrs {
                settings.identity.access.push(crate::identity::AccessRule {
                    network: Some(crate::identity::network(cidr.trim())?),
                    allow: true,
                });
            }
            settings.identity.access.push(crate::identity::AccessRule {
                network: None,
                allow: false,
            });
            settings.identity.validate()?;
        }
        if let Some(jwt) = &sec.jwt {
            ensure!(
                !jwt.secret_name.is_empty() && crate::tenancy::namespace_name(&jwt.secret_name),
                "invalid JWT secretName"
            );
            ensure!(
                !jwt.issuer.is_empty()
                    && jwt.issuer.len() <= 1024
                    && !jwt.audience.is_empty()
                    && jwt.audience.len() <= 1024,
                "JWT issuer and audience must be 1..=1024 bytes"
            );
            ensure!(
                matches!(jwt.algorithm.as_str(), "RS256" | "ES256"),
                "JWT algorithm must be RS256 or ES256"
            );
        }
        if let Some(auth) = &sec.external_auth {
            crate::ingress::policy::auth_service(&auth.service)?;
            let timeout = crate::config::duration(&auth.timeout)?;
            ensure!(
                !timeout.is_zero() && timeout <= Duration::from_secs(30),
                "externalAuth timeout must be 1ms..=30s"
            );
            let check = crate::security::External {
                url: "http://auth/".into(),
                timeout,
                response_headers: auth
                    .response_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .collect(),
                ..Default::default()
            };
            check.validate()?;
        }
    }

    if let Some(req) = &spec.request {
        settings.proxy_request.configured = true;
        settings.proxy_request.buffering = req.buffering;
        if let Some(size) = &req.buffer_size {
            let bytes = usize::try_from(crate::config::size(size)?)?;
            ensure!(
                bytes <= 64 * 1024 * 1024,
                "request bufferSize must be 0..=64m"
            );
            settings.proxy_request.buffer_size = bytes;
        }
        if let Some(dir) = upload_temp_dir {
            settings.proxy_request.temp_path = dir.to_path_buf();
        }
        if !req.next_upstream.is_empty() {
            settings.proxy_request.next.clear();
            for cond in &req.next_upstream {
                ensure!(
                    [
                        "error",
                        "timeout",
                        "invalid_header",
                        "non_idempotent",
                        "http_500",
                        "http_502",
                        "http_503",
                        "http_504",
                        "http_403",
                        "http_404",
                        "http_429",
                    ]
                    .contains(&cond.as_str()),
                    "unsupported retry condition {cond}"
                );
                settings.proxy_request.next.insert(cond.clone());
            }
        }
        if let Some(tries) = req.tries {
            ensure!(tries <= 1024, "request tries must be 0..=1024");
            settings.proxy_request.tries = tries;
        }
        if let Some(timeout) = &req.timeout {
            settings.proxy_request.timeout = crate::config::duration(timeout)?;
        }
        if let Some(backoff) = &req.backoff {
            let b = crate::config::duration(backoff)?;
            ensure!(b <= Duration::from_secs(30), "retry backoff must be <= 30s");
            settings.proxy_request.backoff = b;
        }
    }

    if let Some(cache) = &spec.cache {
        settings.proxy.configured = true;
        if let Some(buffering) = cache.buffering {
            settings.proxy.buffering = buffering;
        }
        if let Some(key) = &cache.key {
            ensure!(
                !key.is_empty() && key.len() <= 2048 && !key.chars().any(char::is_control),
                "invalid cache key"
            );
            crate::config::validate_variables(key)?;
            settings.proxy.key = key.clone();
        }
        if !cache.valid.is_empty() {
            settings.proxy.valid.clear();
            for (code_str, dur_str) in &cache.valid {
                let dur = crate::config::duration(dur_str)?;
                if code_str == "any" {
                    for code in [200u16, 301, 302, 307, 308, 404] {
                        settings.proxy.valid.insert(code, dur);
                    }
                } else {
                    let code: u16 = code_str.parse().context("invalid cache status code")?;
                    ensure!(
                        (200..=599).contains(&code),
                        "cache status code must be 200..=599"
                    );
                    settings.proxy.valid.insert(code, dur);
                }
            }
        }
        ensure!(
            cache.bypass.len() <= 16 && cache.no_cache.len() <= 16,
            "cache bypass and noCache support at most 16 entries each"
        );
        for v in &cache.bypass {
            ensure!(
                !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control),
                "invalid cache bypass condition"
            );
            crate::config::validate_cache_condition(v, false)?;
        }
        for v in &cache.no_cache {
            ensure!(
                !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control),
                "invalid cache noCache condition"
            );
            crate::config::validate_cache_condition(v, true)?;
        }
        settings.proxy.bypass = cache.bypass.clone();
        settings.proxy.no_cache = cache.no_cache.clone();
        settings.proxy.lock = cache.lock;
        if let Some(lt) = &cache.lock_timeout {
            let d = crate::config::duration(lt)?;
            ensure!(
                d <= Duration::from_secs(60),
                "cache lockTimeout must be <= 60s"
            );
            settings.proxy.lock_timeout = d;
        }
        if !cache.use_stale.is_empty() {
            for cond in &cache.use_stale {
                ensure!(
                    [
                        "error", "timeout", "http_500", "http_502", "http_503", "http_504",
                        "http_403", "http_404", "http_429",
                    ]
                    .contains(&cond.as_str()),
                    "unsupported cache stale condition {cond}"
                );
            }
            settings.proxy.stale = cache.use_stale.clone();
        }
        if cache.enabled {
            if let Some(zone) = cache_zone {
                settings.proxy.cache = Some(zone.name.clone());
                settings.proxy.zone = Some(zone.clone());
            } else {
                settings.proxy.cache = Some("controller".into());
            }
        }
    }

    if let Some(up) = &spec.upstream {
        if let Some(bal) = &up.balance {
            upstream.balance = backend::Balance::parse(bal)?;
        }
        if let Some(mi) = up.max_inflight {
            upstream.max_inflight = mi;
        }
        if let Some(hp) = &up.health_path {
            upstream.health = Some(backend::HealthCheck {
                path: hp.clone(),
                interval: Duration::from_secs(10),
                timeout: Duration::from_secs(1),
                status: 200,
            });
        }
        if let Some(proto) = &up.protocol {
            settings.upstream.protocol = crate::upstream::Protocol::parse(proto)?;
        }
        if let Some(sni) = &up.server_name {
            crate::upstream::validate_server_name(sni)?;
            settings.upstream.server_name = Some(sni.clone());
        }
        if let Some(ca) = &up.ca_secret {
            ensure!(crate::tenancy::namespace_name(ca), "invalid caSecret name");
        }
        if let Some(client) = &up.client_secret {
            ensure!(
                crate::tenancy::namespace_name(client),
                "invalid clientSecret name"
            );
        }
        if let Some(pqc) = &up.ssl_pqc {
            settings.upstream.tls_policy.pqc = crate::tls_policy::PqcMode::parse(pqc)?;
        }
        if let Some(groups) = &up.ssl_groups {
            settings.upstream.tls_policy.groups =
                crate::tls_policy::TlsPolicy::parse_groups_list(groups)?;
        }
        settings.upstream.tls_policy.validate(false)?;
        settings
            .upstream
            .tls_policy
            .openssl_groups(true, crate::tls_policy::CryptoCapabilities::detect())?;
        upstream.validate()?;
    }

    if let Some(body) = &spec.body {
        let mut ann = BTreeMap::new();
        let directive = match body.mode.as_str() {
            "off" => "off".to_owned(),
            "full" | "prefix" => format!(
                "{} {}",
                body.mode,
                body.max_size
                    .as_deref()
                    .context("body maxSize is required for full/prefix")?
            ),
            other => bail!("body mode expects off, full or prefix (got {other})"),
        };
        ann.insert("rgnix.io/request-body".into(), directive);
        if let Some(t) = &body.timeout {
            ann.insert("rgnix.io/request-body-timeout".into(), t.clone());
        }
        settings.body_policy = crate::body::BodyPolicy::from_annotations(&ann)?;
    }

    if let Some(script) = &spec.script
        && let (Some(cm), Some(key)) = (&script.config_map_ref, &script.key)
    {
        ensure!(
            crate::tenancy::namespace_name(cm) && !key.is_empty() && !key.contains('/'),
            "invalid script configMapRef/key"
        );
    }

    if !spec.compression.is_empty() {
        for algo in &spec.compression {
            match algo.as_str() {
                "gzip" => settings.compression.gzip = 1,
                "br" => settings.compression.brotli = 4,
                other => bail!("compression expects gzip or br (got {other})"),
            }
        }
    }

    if let Some(max_body) = &spec.max_body_size {
        let bytes = crate::config::size(max_body)?;
        ensure!(
            bytes <= 1024 * 1024 * 1024 * 1024,
            "maxBodySize exceeds 1 TiB"
        );
        settings.max_body = bytes;
    }

    if let Some(t) = &spec.timeouts {
        let check = |s: &str, zero_ok: bool| -> Result<Duration> {
            let d = crate::config::duration(s)?;
            ensure!(
                d <= Duration::from_secs(86400) && (zero_ok || !d.is_zero()),
                "timeout must be positive and at most 24h"
            );
            Ok(d)
        };
        if let Some(v) = &t.connect {
            settings.connect_timeout = check(v, false)?;
        }
        if let Some(v) = &t.read {
            settings.read_timeout = check(v, false)?;
        }
        if let Some(v) = &t.send {
            settings.write_timeout = check(v, false)?;
        }
        if let Some(v) = &t.client_body_total {
            settings.client_body_total_timeout = crate::config::upload_timeout(v)?;
        }
        if let Some(v) = &t.keepalive {
            settings.keepalive = check(v, true)?;
        }
    }

    if let Some(enabled) = spec.access_log {
        settings.access_log = enabled.then(|| "/dev/stdout".into());
    }
    Ok(())
}

pub(crate) fn effective_traffic_policy<'a>(
    policies: impl IntoIterator<Item = &'a kube::core::DynamicObject>,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<Option<rollout::Policy>> {
    let mut matching: Vec<&kube::core::DynamicObject> = policies
        .into_iter()
        .filter(|object| {
            object.namespace().as_deref() == Some(namespace)
                && object.data["spec"]["targetRefs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|target| {
                        let same_ns_route = target
                            .get("namespace")
                            .is_none_or(serde_json::Value::is_null)
                            && target
                                .get("sectionName")
                                .is_none_or(serde_json::Value::is_null)
                            && target.get("port").is_none_or(serde_json::Value::is_null);
                        same_ns_route
                            && text(target, "group", GROUP) == GROUP
                            && text(target, "kind", "") == kind
                            && text(target, "name", "") == name
                    })
        })
        .collect();
    matching.sort_by_key(|p| {
        (
            p.creation_timestamp().is_none(),
            p.creation_timestamp(),
            p.namespace(),
            p.name_any(),
        )
    });
    let Some(winner) = matching.first() else {
        return Ok(None);
    };
    let spec: Spec = serde_json::from_value(winner.data["spec"].clone())
        .map_err(|e| anyhow::anyhow!("unsupported RoutePolicy: {e}"))?;
    let validated = validate_spec(&spec)?;
    Ok(validated.rollout)
}

impl Policies {
    pub(crate) fn build(
        resources: &Resources,
        options: &Options,
        updates: &mut Vec<Update>,
    ) -> Self {
        let mut policies: Vec<_> = objects(resources, POLICY_KIND).iter().collect();
        // Timestamped cluster policies strictly sort ahead of untimestamped drafts (CE-13).
        policies.sort_by_key(|p| {
            (
                p.creation_timestamp().is_none(),
                p.creation_timestamp(),
                p.namespace(),
                p.name_any(),
            )
        });
        let mut targets = BTreeMap::new();
        for object in policies {
            let namespace = object.namespace().unwrap_or_default();
            let parsed = serde_json::from_value::<Spec>(object.data["spec"].clone())
                .map_err(|e| anyhow::anyhow!("unsupported RoutePolicy: {e}"))
                .and_then(|s| validate_spec(&s))
                .map_err(|e| format!("{e:#}"));
            let mut conflicted = false;
            let mut found = false;
            for target in object.data["spec"]["targetRefs"]
                .as_array()
                .into_iter()
                .flatten()
            {
                let group = text(target, "group", GROUP);
                let kind = text(target, "kind", "");
                let name = text(target, "name", "");
                let same_ns_route = target
                    .get("namespace")
                    .is_none_or(serde_json::Value::is_null)
                    && target
                        .get("sectionName")
                        .is_none_or(serde_json::Value::is_null)
                    && target.get("port").is_none_or(serde_json::Value::is_null);
                if same_ns_route
                    && group == GROUP
                    && matches!(kind, "HTTPRoute" | "GRPCRoute")
                    && !name.is_empty()
                {
                    found |= find(resources, kind, &namespace, name).is_some();
                    let key = (namespace.clone(), kind.to_owned(), name.to_owned());
                    // Even an invalid same-namespace policy claims its target: routes fail closed.
                    if let std::collections::btree_map::Entry::Vacant(entry) = targets.entry(key) {
                        entry.insert(parsed.clone());
                    } else {
                        conflicted = true;
                    }
                }
            }
            let accepted = parsed.is_ok() && found && !conflicted;
            let reason = if conflicted {
                "Conflicted"
            } else if !found {
                "TargetNotFound"
            } else if accepted {
                "Accepted"
            } else {
                "Invalid"
            };
            let message = parsed
                .as_ref()
                .err()
                .map(String::as_str)
                .unwrap_or(if conflicted {
                    "An older RoutePolicy already owns this target"
                } else if !found {
                    "Target HTTPRoute or GRPCRoute not found in namespace"
                } else {
                    "RoutePolicy accepted"
                });
            updates.push(Update::new(
                POLICY_KIND,
                object,
                json!({"ancestors": [{
                    "ancestorRef": {
                        "group": GROUP,
                        "kind": "Gateway",
                        "namespace": options.namespace,
                        "name": options.name,
                    },
                    "controllerName": CONTROLLER,
                    "conditions": [condition(object, "Accepted", accepted, reason, message)],
                }]}),
            ));
        }
        Self(targets)
    }

    pub(super) fn script_spec(
        &self,
        namespace: &str,
        kind: &str,
        name: &str,
    ) -> Option<&ScriptSpec> {
        let policy = self
            .0
            .get(&(namespace.into(), kind.into(), name.into()))?
            .as_ref()
            .ok()?;
        policy.spec.script.as_ref()
    }

    pub(crate) fn apply(
        &self,
        target: (&str, &str, &str),
        settings: &mut Settings,
        upstream: &mut backend::Options,
        rollout: &mut Option<rollout::Policy>,
        dependencies: (
            &crate::ingress::Resources,
            &crate::ingress::BackendResources<'_>,
        ),
        options: &Options,
    ) -> Result<()> {
        let (namespace, kind, name) = target;
        let cache_zone = options.cache_zone.as_ref();
        let upload_temp_dir = options.upload_temp_dir.as_deref();
        let Some(entry) = self.0.get(&(namespace.into(), kind.into(), name.into())) else {
            return Ok(());
        };
        let policy = entry.as_ref().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(cache) = &policy.spec.cache
            && cache.enabled
        {
            ensure!(
                cache_zone.is_some(),
                "RoutePolicy enables proxy caching, but controller has no --cache-dir configured"
            );
        }
        apply_spec_fields(
            &policy.spec,
            settings,
            upstream,
            cache_zone,
            upload_temp_dir,
        )?;
        if let Some(rl) = &policy.spec.rate_limit
            && let Some(ext) = &rl.external
            && let Some(ca_name) = &ext.ca_secret
            && let Some(external_rate) = settings.traffic.external_rate.as_mut()
        {
            let secret = dependencies
                .1
                .secret(namespace, ca_name)
                .or_else(|| {
                    dependencies
                        .0
                        .secrets
                        .iter()
                        .find(|s| {
                            s.metadata.namespace.as_deref() == Some(namespace)
                                && s.name_any() == *ca_name
                        })
                        .map(std::sync::Arc::as_ref)
                })
                .with_context(|| format!("external rateLimit caSecret {ca_name} missing"))?;
            let bytes = secret
                .data
                .as_ref()
                .and_then(|d| d.get("ca.crt"))
                .with_context(|| format!("external rateLimit caSecret {ca_name} missing ca.crt"))?;
            let pem = String::from_utf8(bytes.0.clone())
                .context("external rateLimit caSecret ca.crt must be UTF-8 PEM")?;
            external_rate.ca_pem = Some(pem);
            external_rate.validate()?;
        }
        // Resolve same-namespace Secret/Service dependencies declared in RoutePolicy.
        let mut synthetic_annotations = BTreeMap::new();
        if let Some(sec) = &policy.spec.security {
            if let Some(jwt) = &sec.jwt {
                synthetic_annotations.insert("rgnix.io/jwt-secret".into(), jwt.secret_name.clone());
                synthetic_annotations.insert("rgnix.io/jwt-issuer".into(), jwt.issuer.clone());
                synthetic_annotations.insert("rgnix.io/jwt-audience".into(), jwt.audience.clone());
                synthetic_annotations
                    .insert("rgnix.io/jwt-algorithm".into(), jwt.algorithm.clone());
            }
            if let Some(auth) = &sec.external_auth {
                synthetic_annotations.insert("rgnix.io/auth-service".into(), auth.service.clone());
                synthetic_annotations.insert("rgnix.io/auth-timeout".into(), auth.timeout.clone());
                if !auth.response_headers.is_empty() {
                    synthetic_annotations.insert(
                        "rgnix.io/auth-response-headers".into(),
                        auth.response_headers.join(","),
                    );
                }
            }
        }
        if let Some(up) = &policy.spec.upstream {
            if let Some(ca) = &up.ca_secret {
                synthetic_annotations.insert("rgnix.io/upstream-ca-secret".into(), ca.clone());
            }
            if let Some(client) = &up.client_secret {
                synthetic_annotations
                    .insert("rgnix.io/upstream-client-secret".into(), client.clone());
            }
        }
        if !synthetic_annotations.is_empty() {
            crate::ingress::policy::apply_resources(
                settings,
                &synthetic_annotations,
                dependencies.0,
                dependencies.1,
                namespace,
            )?;
        }
        if let Some(policy_rollout) = &policy.rollout {
            ensure!(
                rollout.is_none(),
                "RoutePolicy traffic cannot be combined with rgnix.io/traffic-policy annotation on the same route"
            );
            *rollout = Some(policy_rollout.clone());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::core::DynamicObject;
    use std::sync::Arc;

    fn dyn_obj(kind: &str, ns: &str, name: &str, spec: serde_json::Value) -> Arc<DynamicObject> {
        Arc::new(
            serde_json::from_value(json!({
                "apiVersion": if kind == POLICY_KIND { "rgnix.io/v1alpha1" } else { "gateway.networking.k8s.io/v1" },
                "kind": kind,
                "metadata": {"name": name, "namespace": ns},
                "spec": spec
            }))
            .unwrap(),
        )
    }

    #[test]
    fn route_policy_attaches_and_enforces_older_wins_and_fail_closed() {
        let mut resources = Resources::new();
        resources.insert(
            "HTTPRoute".into(),
            vec![dyn_obj("HTTPRoute", "app", "checkout", json!({}))],
        );
        resources.insert(
            POLICY_KIND.into(),
            vec![
                dyn_obj(
                    POLICY_KIND,
                    "app",
                    "a-first",
                    json!({
                        "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                        "rateLimit": {
                            "local": {"requestsPerSecond": 50, "burst": 100, "key": "ip"},
                            "external": {
                                "endpoint": "http://rls.platform.svc:8081",
                                "domain": "checkout",
                                "timeout": "40ms",
                                "failureMode": "local",
                                "key": "header:x-tenant"
                            }
                        },
                        "timeouts": {"clientBodyTotal": "12s"},
                        "request": {
                            "buffering": true,
                            "nextUpstream": ["error", "timeout", "http_503"],
                            "tries": 2,
                            "backoff": "50ms"
                        },
                        "upstream": {
                            "sslPqc": "required",
                            "sslGroups": "X25519MLKEM768"
                        }
                    }),
                ),
                dyn_obj(
                    POLICY_KIND,
                    "app",
                    "b-conflict",
                    json!({
                        "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                        "concurrency": {"limit": 10, "key": "ip"}
                    }),
                ),
            ],
        );
        let options = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec!["app".into()],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "test".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        let mut updates = vec![];
        let policies = Policies::build(&resources, &options, &mut updates);
        assert_eq!(updates.len(), 2);
        assert_eq!(
            updates[0].status["ancestors"][0]["conditions"][0]["reason"],
            "Accepted"
        );
        assert_eq!(
            updates[1].status["ancestors"][0]["conditions"][0]["reason"],
            "Conflicted"
        );
        let mut settings = Settings::default();
        let mut upstream = backend::Options::default();
        let mut rollout = None;
        let deps = crate::ingress::Resources {
            ingresses: vec![],
            classes: vec![],
            services: vec![],
            slices: vec![],
            secrets: vec![],
            maps: vec![],
        };
        policies
            .apply(
                ("app", "HTTPRoute", "checkout"),
                &mut settings,
                &mut upstream,
                &mut rollout,
                (&deps, &crate::ingress::BackendResources::new(&[], &[])),
                &options,
            )
            .unwrap();
        assert_eq!(settings.traffic.rate.as_ref().unwrap().per_second, 50);
        assert_eq!(
            settings.traffic.external_rate.as_ref().unwrap().domain,
            "checkout"
        );
        assert!(settings.proxy_request.buffering);
        assert_eq!(settings.proxy_request.tries, 2);
        assert_eq!(settings.proxy_request.backoff, Duration::from_millis(50));
        assert_eq!(settings.client_body_total_timeout, Duration::from_secs(12));
        assert_eq!(
            settings.upstream.tls_policy.pqc,
            crate::tls_policy::PqcMode::Required
        );
        assert_eq!(
            settings.upstream.tls_policy.groups,
            Some(vec![crate::tls_policy::KxGroup::X25519MLKEM768])
        );
    }

    #[test]
    fn route_policy_traffic_rollback_accepts_integer_error_percent_and_rejects_invalid() {
        let mut resources = Resources::new();
        resources.insert(
            "HTTPRoute".into(),
            vec![
                dyn_obj("HTTPRoute", "app", "canary-ok", json!({})),
                dyn_obj("HTTPRoute", "app", "canary-float", json!({})),
                dyn_obj("HTTPRoute", "app", "canary-zero", json!({})),
            ],
        );
        resources.insert(
            POLICY_KIND.into(),
            vec![
                dyn_obj(
                    POLICY_KIND,
                    "app",
                    "p-ok",
                    json!({
                        "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "canary-ok"}],
                        "traffic": {
                            "revision": "rev-1",
                            "backends": [
                                {"service": "stable:80", "weight": 80},
                                {"service": "canary:80", "weight": 20}
                            ],
                            "rollback": {
                                "fallback": "stable:80",
                                "minRequests": 10,
                                "errorPercent": 50,
                                "windowSeconds": 60
                            }
                        }
                    }),
                ),
                dyn_obj(
                    POLICY_KIND,
                    "app",
                    "p-float",
                    json!({
                        "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "canary-float"}],
                        "traffic": {
                            "revision": "rev-2",
                            "backends": [{"service": "stable:80", "weight": 100}],
                            "rollback": {
                                "fallback": "stable:80",
                                "minRequests": 10,
                                "errorPercent": 50.5,
                                "windowSeconds": 60
                            }
                        }
                    }),
                ),
                dyn_obj(
                    POLICY_KIND,
                    "app",
                    "p-zero",
                    json!({
                        "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "canary-zero"}],
                        "traffic": {
                            "revision": "rev-3",
                            "backends": [{"service": "stable:80", "weight": 100}],
                            "rollback": {
                                "fallback": "stable:80",
                                "minRequests": 10,
                                "errorPercent": 0,
                                "windowSeconds": 60
                            }
                        }
                    }),
                ),
            ],
        );
        let options = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec!["app".into()],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "test".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        let mut updates = vec![];
        let policies = Policies::build(&resources, &options, &mut updates);
        let reason_of = |name: &str| {
            updates
                .iter()
                .find(|u| u.object.name_any() == name)
                .unwrap()
                .status["ancestors"][0]["conditions"][0]["reason"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(reason_of("p-ok"), "Accepted");
        assert_eq!(reason_of("p-float"), "Invalid");
        assert_eq!(reason_of("p-zero"), "Invalid");

        let mut settings = Settings::default();
        let mut upstream = backend::Options::default();
        let mut rollout = None;
        let deps = crate::ingress::Resources {
            ingresses: vec![],
            classes: vec![],
            services: vec![],
            slices: vec![],
            secrets: vec![],
            maps: vec![],
        };
        policies
            .apply(
                ("app", "HTTPRoute", "canary-ok"),
                &mut settings,
                &mut upstream,
                &mut rollout,
                (&deps, &crate::ingress::BackendResources::new(&[], &[])),
                &options,
            )
            .unwrap();
        let rollback = rollout.unwrap().rollback.unwrap();
        assert_eq!(rollback.fallback, "stable:80");
        assert_eq!(rollback.error_percent, 50);
    }
}
