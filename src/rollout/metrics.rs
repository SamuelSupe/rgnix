use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Instant,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    pub consecutive_failures: u32,
    pub failure_seconds: u64,
    #[serde(default)]
    pub unavailable: Unavailable,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unavailable {
    #[default]
    Pause,
    Rollback,
}
impl Rollback {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=120).contains(&self.consecutive_failures) && self.failure_seconds <= 3600,
            "metric rollback requires 1..120 failures and at most 3600 failure seconds"
        );
        Ok(())
    }
}
fn metric_gate_fresh_secs() -> u64 {
    crate::runtime::env_parse_clamped("RGNIX_METRIC_GATE_FRESH_SECS", 60u64, 5, 3600)
}

fn metric_gate_poll_secs() -> u64 {
    crate::runtime::env_parse_clamped("RGNIX_METRIC_GATE_POLL_SECS", 5u64, 1, 300)
}

fn metric_gate_concurrency() -> usize {
    crate::runtime::env_parse_clamped("RGNIX_METRIC_GATE_CONCURRENCY", 8usize, 1, 64)
}

pub struct Observation {
    pub digest: String,
    pub passed: Option<bool>,
    pub checked: Instant,
}
impl Observation {
    pub fn fresh(&self, digest: &str) -> bool {
        self.digest == digest && self.checked.elapsed().as_secs() <= metric_gate_fresh_secs()
    }
    pub fn passed(&self, digest: &str) -> bool {
        self.fresh(digest) && self.passed == Some(true)
    }
}
#[derive(Default)]
pub(super) struct Failures {
    digest: String,
    stage: usize,
    gates: BTreeMap<String, (Instant, Instant, u32)>,
}
impl super::State {
    pub fn evaluate_metrics(&self, digest: &str, results: &BTreeMap<String, Observation>) -> bool {
        self.evaluate_metrics_checked(digest, results, || true)
    }
    pub fn evaluate_metrics_checked(
        &self,
        digest: &str,
        results: &BTreeMap<String, Observation>,
        is_active: impl Fn() -> bool,
    ) -> bool {
        if !is_active() {
            return false;
        }
        let Some(rule) = &self.policy.metric_rollback else {
            return false;
        };
        let stage = self.stage();
        let mut failures = self
            .metric_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if failures.digest != digest || failures.stage != stage {
            *failures = Failures {
                digest: digest.into(),
                stage,
                ..Default::default()
            };
        }
        for name in &self.policy.metric_gates {
            let Some(result) = results.get(name).filter(|r| r.fresh(digest)) else {
                failures.gates.remove(name);
                continue;
            };
            let failing = result.passed == Some(false)
                || (result.passed.is_none() && matches!(rule.unavailable, Unavailable::Rollback));
            if !failing {
                failures.gates.remove(name);
                continue;
            }
            let entry =
                failures
                    .gates
                    .entry(name.clone())
                    .or_insert((result.checked, result.checked, 1));
            if result.checked > entry.1 {
                // A gap in provider observations cannot count as continuous failure.
                if result.checked.duration_since(entry.1).as_secs() > metric_gate_fresh_secs() {
                    *entry = (result.checked, result.checked, 1);
                } else {
                    entry.1 = result.checked;
                    entry.2 = entry.2.saturating_add(1);
                }
            }
            if entry.2 >= rule.consecutive_failures
                && entry.1.duration_since(entry.0).as_secs() >= rule.failure_seconds
            {
                if !is_active() {
                    return false;
                }
                let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
                if !window.rolled_back {
                    window.rolled_back = true;
                    self.rolled_back_flag
                        .store(true, std::sync::atomic::Ordering::Release);
                    window.reason = format!(
                        "external metric {name} {}",
                        if result.passed.is_none() {
                            "unavailable"
                        } else {
                            "threshold"
                        }
                    );
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};

    fn state(unavailable: &str) -> Arc<crate::rollout::State> {
        let policy = crate::rollout::Policy::parse(&serde_json::json!({
            "revision":"business-1", "backends":[{"service":"stable:80","weight":10},{"service":"canary:80","weight":90}],
            "rollback":{"fallback":"stable:80","min_requests":100,"error_percent":50,"window_seconds":60},
            "metric_gates":["orders"],
            "metric_rollback":{"consecutive_failures":2,"failure_seconds":2,"unavailable":unavailable}
        }).to_string()).unwrap();
        crate::rollout::Rollouts::default().get(
            "ns/app",
            "uid",
            policy,
            BTreeMap::from([
                ("stable:80".into(), "stable".into()),
                ("canary:80".into(), "canary".into()),
            ]),
        )
    }
    fn observe(
        state: &crate::rollout::State,
        digest: &str,
        passed: Option<bool>,
        checked: Instant,
    ) -> bool {
        state.evaluate_metrics(
            "current",
            &BTreeMap::from([(
                "orders".into(),
                Observation {
                    digest: digest.into(),
                    passed,
                    checked,
                },
            )]),
        )
    }
    #[test]
    fn sustained_business_failure_resets_on_recovery_and_rolls_back_http_success() {
        let state = state("pause");
        let start = Instant::now() - Duration::from_secs(10);
        state.completed("canary", false, Duration::from_millis(1), 0);
        assert!(!observe(&state, "current", Some(false), start));
        assert!(!observe(&state, "current", Some(false), start));
        assert!(!observe(
            &state,
            "current",
            Some(true),
            start + Duration::from_secs(2)
        ));
        assert!(!observe(
            &state,
            "current",
            Some(false),
            start + Duration::from_secs(4)
        ));
        assert!(observe(
            &state,
            "current",
            Some(false),
            start + Duration::from_secs(6)
        ));
        assert_eq!(state.select(&Default::default()), "stable");
        assert!(!observe(
            &state,
            "current",
            Some(false),
            start + Duration::from_secs(8)
        ));
    }
    #[test]
    fn unavailable_provider_requires_explicit_rollback_policy() {
        let start = Instant::now() - Duration::from_secs(4);
        for mode in ["pause", "rollback"] {
            let state = state(mode);
            assert!(!observe(&state, "current", None, start));
            assert_eq!(
                observe(&state, "current", None, start + Duration::from_secs(3)),
                mode == "rollback"
            );
        }
    }
    #[test]
    fn stale_or_reconfigured_observations_cannot_trigger_rollback() {
        let state = state("rollback");
        let now = Instant::now();
        assert!(!observe(
            &state,
            "current",
            Some(false),
            now - Duration::from_secs(90)
        ));
        assert!(!observe(
            &state,
            "current",
            Some(false),
            now - Duration::from_secs(5)
        ));
        assert!(!observe(
            &state,
            "old-provider",
            Some(false),
            now - Duration::from_secs(3)
        ));
        assert!(!observe(&state, "current", Some(false), now));
        assert!(!state.rolled_back());
    }

    #[tokio::test]
    async fn inflight_metric_sample_from_old_controls_cannot_rollback_after_hot_reload() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::Notify;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let first_started = Arc::new(Notify::new());
        let release_first = Arc::new(Notify::new());
        let started_srv = first_started.clone();
        let release_srv = release_first.clone();
        let server = tokio::spawn(async move {
            let mut first = true;
            while let Ok((mut stream, _)) = listener.accept().await {
                let is_first = first;
                first = false;
                let started = started_srv.clone();
                let release = release_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    if is_first {
                        started.notify_one();
                        release.notified().await;
                    }
                    let body = r#"{"errors":1}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let shared = crate::runtime::Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![]));
        let policy = crate::rollout::Policy::parse(
            &serde_json::json!({
                "revision": "rev-1",
                "backends": [
                    {"service": "stable:80", "weight": 10},
                    {"service": "canary:80", "weight": 90}
                ],
                "rollback": {
                    "fallback": "stable:80",
                    "min_requests": 100,
                    "error_percent": 50,
                    "window_seconds": 60
                },
                "metric_gates": ["orders"],
                "metric_rollback": {
                    "consecutive_failures": 1,
                    "failure_seconds": 0,
                    "unavailable": "pause"
                }
            })
            .to_string(),
        )
        .unwrap();
        let rollout = shared.rollouts.get(
            "default/app",
            "uid-1",
            policy,
            BTreeMap::from([
                ("stable:80".into(), "stable".into()),
                ("canary:80".into(), "canary".into()),
            ]),
        );

        let make_controls = |digest: &str, max: f64| {
            Arc::new(crate::controls::State {
                credentials: Default::default(),
                tenant_policy: None,
                digest: digest.into(),
                metrics: Metrics {
                    gates: BTreeMap::from([(
                        "orders".into(),
                        Gate {
                            url: format!("http://{addr}/metric"),
                            pointer: "/errors".into(),
                            min: None,
                            max: Some(max),
                            bearer_token: None,
                            timeout_secs: None,
                            max_bytes: None,
                            ca_file: None,
                            custom_client: None,
                        },
                    )]),
                },
            })
        };

        // Old controls: max = 0.0 -> value 1 would trigger immediate rollback.
        shared
            .controls
            .active
            .store(make_controls("digest-old", 0.0));
        let (_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let poller = Poller(shared.clone());
        let poll_task = tokio::spawn(async move { poller.poll_once(&mut shutdown_rx).await });

        // Wait until the probe with old controls is in-flight, then hot-reload max = 2.0.
        first_started.notified().await;
        shared
            .controls
            .active
            .store(make_controls("digest-new", 2.0));
        assert!(!rollout.rolled_back());

        // Release the stale in-flight sample returning value 1: must NOT roll back under new config.
        release_first.notify_one();
        assert!(poll_task.await.unwrap());
        assert!(
            !rollout.rolled_back(),
            "stale in-flight metric sample from old controls triggered rollback after hot reload"
        );

        // Next poll with new controls (max = 2.0) evaluates value 1 as passing.
        let (_tx2, mut shutdown_rx2) = tokio::sync::watch::channel(false);
        let poller2 = Poller(shared.clone());
        assert!(poller2.poll_once(&mut shutdown_rx2).await);
        assert!(!rollout.rolled_back());
        let diag = diagnostic(&shared, ["orders"]);
        assert_eq!(diag["orders"]["passed"], true);
        server.abort();
    }

    #[tokio::test]
    async fn metric_gate_honors_custom_timeout_max_bytes_and_validates_ca_file() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("/large") {
                        format!(r#"{{"pad":"{}","val":42}}"#, "x".repeat(80 * 1024))
                    } else if req.contains("/slow") {
                        tokio::time::sleep(Duration::from_millis(2300)).await;
                        r#"{"val":42}"#.to_owned()
                    } else {
                        r#"{"val":42}"#.to_owned()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let (cert, _, _) = crate::certificates::test_self_signed("metrics-ca", &[], &[], 1);
        std::fs::write(&ca_path, cert.to_pem().unwrap()).unwrap();

        let cfg_path = dir.path().join("metrics.json");
        std::fs::write(
            &cfg_path,
            serde_json::json!({
                "gates": {
                    "legacy_default": {
                        "url": format!("http://{addr}/large"),
                        "pointer": "/val",
                        "max": 100.0
                    },
                    "large_allowed": {
                        "url": format!("http://{addr}/large"),
                        "pointer": "/val",
                        "max": 100.0,
                        "max_bytes": 131072
                    },
                    "slow_default": {
                        "url": format!("http://{addr}/slow"),
                        "pointer": "/val",
                        "max": 100.0
                    },
                    "slow_allowed": {
                        "url": format!("http://{addr}/slow"),
                        "pointer": "/val",
                        "max": 100.0,
                        "timeout_secs": 5
                    },
                    "with_ca": {
                        "url": "https://metrics.internal/query",
                        "pointer": "/val",
                        "max": 100.0,
                        "ca_file": "ca.pem"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let metrics = Metrics::load(Some(&cfg_path)).unwrap();
        assert!(metrics.gates["with_ca"].custom_client.is_some());

        crate::tls_policy::init_crypto_provider();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Default 64 KiB cap rejects 80 KiB payload; custom max_bytes accepts it.
        assert_eq!(metrics.evaluate("legacy_default", &client).await, None);
        assert_eq!(metrics.evaluate("large_allowed", &client).await, Some(true));
        // Default 2s timeout rejects 2.3s response; custom timeout_secs=5 accepts it.
        assert_eq!(metrics.evaluate("slow_default", &client).await, None);
        assert_eq!(metrics.evaluate("slow_allowed", &client).await, Some(true));

        // Invalid timeout_secs, max_bytes, or ca_file on http:// must fail load.
        for bad in [
            serde_json::json!({"gates": {"bad": {"url": format!("http://{addr}/ok"), "pointer": "/val", "max": 1.0, "timeout_secs": 0}}}),
            serde_json::json!({"gates": {"bad": {"url": format!("http://{addr}/ok"), "pointer": "/val", "max": 1.0, "timeout_secs": 61}}}),
            serde_json::json!({"gates": {"bad": {"url": format!("http://{addr}/ok"), "pointer": "/val", "max": 1.0, "max_bytes": 512}}}),
            serde_json::json!({"gates": {"bad": {"url": format!("http://{addr}/ok"), "pointer": "/val", "max": 1.0, "max_bytes": 8 * 1024 * 1024}}}),
            serde_json::json!({"gates": {"bad": {"url": format!("http://{addr}/ok"), "pointer": "/val", "max": 1.0, "ca_file": "ca.pem"}}}),
            serde_json::json!({"gates": {"bad": {"url": "https://metrics.internal/query", "pointer": "/val", "max": 1.0, "ca_file": "missing.pem"}}}),
        ] {
            let bad_path = dir.path().join("bad.json");
            std::fs::write(&bad_path, bad.to_string()).unwrap();
            assert!(
                Metrics::load(Some(&bad_path)).is_err(),
                "expected error for {bad}"
            );
        }
        srv.abort();
    }
}

const DEFAULT_TIMEOUT_SECS: u64 = 2;
const MAX_TIMEOUT_SECS: u64 = 60;
const DEFAULT_MAX_BYTES: usize = 64 * 1024;
const MIN_MAX_BYTES: usize = 1024;
const MAX_MAX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub url: String,
    pub pointer: String,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(skip)]
    custom_client: Option<reqwest::Client>,
}

fn build_ca_client(ca_path: &Path) -> Result<reqwest::Client> {
    let certs = crate::controls::load_ca_certs(ca_path, "metric gate")?;
    crate::tls_policy::init_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    for cert in certs {
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder.build()?)
}

fn is_forbidden_metric_gate_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(dom)) => {
            let low = dom.trim_end_matches('.').to_ascii_lowercase();
            matches!(
                low.as_str(),
                "metadata.google.internal" | "metadata.goog" | "instance-data"
            )
        }
        Some(url::Host::Ipv4(v4)) => {
            let o = v4.octets();
            v4.is_unspecified()
                || v4.is_link_local()
                || o == [169, 254, 169, 254]
                || o == [100, 100, 100, 200]
        }
        Some(url::Host::Ipv6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                let o = v4.octets();
                return v4.is_unspecified()
                    || v4.is_link_local()
                    || o == [169, 254, 169, 254]
                    || o == [100, 100, 100, 200];
            }
            let s = v6.segments();
            v6.is_unspecified()
                || (s[0] & 0xffc0) == 0xfe80
                || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
        None => true,
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub gates: BTreeMap<String, Gate>,
}
impl Metrics {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let mut metrics: Self =
            serde_json::from_slice(&crate::controls::read_bounded(path, 1024 * 1024)?)?;
        ensure!(
            metrics.gates.len() <= 128,
            "at most 128 external metric gates"
        );
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        for (name, gate) in &mut metrics.gates {
            ensure!(
                !name.is_empty() && name.len() <= 128,
                "invalid metric gate name"
            );
            let url = url::Url::parse(&gate.url)?;
            ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && !is_forbidden_metric_gate_host(&url)
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "metric gate requires HTTP(S) without URL credentials or cloud metadata host"
            );
            ensure!(
                gate.pointer.starts_with('/') && gate.pointer.len() <= 512,
                "metric gate requires a JSON pointer"
            );
            ensure!(
                gate.min.is_some() || gate.max.is_some(),
                "metric gate requires min or max"
            );
            ensure!(
                gate.min
                    .iter()
                    .chain(gate.max.iter())
                    .all(|v| v.is_finite())
                    && gate.min.zip(gate.max).is_none_or(|(min, max)| min <= max),
                "invalid metric threshold"
            );
            ensure!(
                gate.bearer_token
                    .as_ref()
                    .is_none_or(|t| t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic())),
                "invalid metric bearer token"
            );
            if let Some(secs) = gate.timeout_secs {
                ensure!(
                    (1..=MAX_TIMEOUT_SECS).contains(&secs),
                    "metric gate timeout_secs must be 1..={MAX_TIMEOUT_SECS}"
                );
            }
            if let Some(limit) = gate.max_bytes {
                ensure!(
                    (MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&limit),
                    "metric gate max_bytes must be {MIN_MAX_BYTES}..={MAX_MAX_BYTES}"
                );
            }
            if let Some(ca_path) = &gate.ca_file {
                ensure!(
                    url.scheme() == "https",
                    "metric gate ca_file requires an https:// endpoint"
                );
                ensure!(
                    !ca_path
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir)),
                    "metric gate ca_file must not contain parent directory traversal (`..`)"
                );
                let resolved = if ca_path.is_relative() {
                    base_dir.map_or_else(|| ca_path.clone(), |dir| dir.join(ca_path))
                } else {
                    ca_path.clone()
                };
                gate.custom_client = Some(build_ca_client(&resolved)?);
                gate.ca_file = Some(resolved);
            }
        }
        Ok(metrics)
    }
    pub async fn evaluate(&self, name: &str, client: &reqwest::Client) -> Option<bool> {
        let gate = self.gates.get(name)?;
        let timeout = std::time::Duration::from_secs(
            gate.timeout_secs
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        );
        let max_bytes = gate
            .max_bytes
            .unwrap_or(DEFAULT_MAX_BYTES)
            .clamp(MIN_MAX_BYTES, MAX_MAX_BYTES);
        let result = async {
            let owned_client;
            let http_client = if let Some(custom) = &gate.custom_client {
                custom
            } else if let Some(ca_path) = &gate.ca_file {
                owned_client = build_ca_client(ca_path)?;
                &owned_client
            } else {
                client
            };
            let mut request = http_client.get(&gate.url).timeout(timeout);
            if let Some(token) = &gate.bearer_token {
                request = request.bearer_auth(token);
            }
            let mut response = request.send().await?.error_for_status()?;
            ensure!(
                response.status().is_success(),
                "metric endpoint did not return success"
            );
            let mut bytes = vec![];
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    bytes.len() + chunk.len() <= max_bytes,
                    "metric response exceeds {} bytes",
                    max_bytes
                );
                bytes.extend_from_slice(&chunk);
            }
            let value: serde_json::Value = serde_json::from_slice(&bytes)?;
            let value = value
                .pointer(&gate.pointer)
                .and_then(|v| {
                    v.as_f64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .ok_or_else(|| anyhow::anyhow!("metric value missing"))?;
            ensure!(value.is_finite(), "metric value must be finite");
            Ok::<_, anyhow::Error>(
                gate.min.is_none_or(|min| value >= min) && gate.max.is_none_or(|max| value <= max),
            )
        }
        .await;
        match result {
            Ok(passed) => Some(passed),
            Err(error) => {
                log::warn!(
                    "rollout metric gate {name} ({}) evaluation failed: {error:#}",
                    gate.url
                );
                None
            }
        }
    }
}

pub struct Poller(pub std::sync::Arc<crate::runtime::Shared>);

pub fn diagnostic<'a>(
    shared: &crate::runtime::Shared,
    names: impl IntoIterator<Item = &'a str>,
) -> serde_json::Value {
    let controls = shared.controls.active.load();
    let results = shared
        .metric_results
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let fresh_secs = metric_gate_fresh_secs();
    serde_json::json!(names.into_iter().map(|name| {
        let result = results.get(name).filter(|r| r.digest == controls.digest);
        let age = result.map(|r| r.checked.elapsed().as_secs());
        let passed = result.is_some_and(|r| r.passed(&controls.digest));
        (name, serde_json::json!({"passed":passed,"available":result.is_some_and(|r|r.passed.is_some()),"checked_seconds_ago":age,"fresh":age.is_some_and(|age|age<=fresh_secs)}))
    }).collect::<BTreeMap<_, _>>())
}
impl Poller {
    pub(crate) async fn poll_once(&self, shutdown: &mut crate::runtime::ShutdownWatch) -> bool {
        use futures::{StreamExt, stream};
        let state = self.0.controls.active.load_full();
        let names: Vec<_> = state.metrics.gates.keys().cloned().collect();
        let mut checks = stream::iter(names.into_iter().map(|name| {
            let state = state.clone();
            let client = self.0.auth_client().clone();
            async move {
                let passed = state.metrics.evaluate(&name, &client).await;
                (name, passed, Instant::now())
            }
        }))
        .buffer_unordered(metric_gate_concurrency());
        let is_active = || self.0.controls.active.load().digest == state.digest;
        loop {
            let result =
                tokio::select! { _=shutdown.changed()=>return false, result=checks.next()=>result };
            let Some((name, passed, checked)) = result else {
                break;
            };
            if !is_active() {
                // Discard stale observations if controls reloaded while probes were in flight.
                return true;
            }
            // Commit each gate observation immediately and evaluate referencing rollouts
            // incrementally so one slow/timed-out gate cannot stall or expire fast gates.
            let results = self
                .0
                .metric_results
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut results = results;
            if !is_active() {
                return true;
            }
            results.insert(
                name.clone(),
                Observation {
                    digest: state.digest.clone(),
                    passed,
                    checked,
                },
            );
            for rollout in self.0.rollouts.active() {
                if !is_active() {
                    return true;
                }
                if !rollout.policy.metric_gates.iter().any(|g| g == &name) {
                    continue;
                }
                if rollout.evaluate_metrics_checked(&state.digest, &results, is_active) {
                    self.0.telemetry.rollbacks.inc();
                    log::warn!(
                        "external metric triggered rollback for {} revision {}",
                        rollout.owner,
                        rollout.policy.revision
                    );
                }
            }
        }
        if is_active() {
            let mut results = self
                .0
                .metric_results
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if is_active() {
                results.retain(|name, _| state.metrics.gates.contains_key(name));
            }
        }
        true
    }
}

#[async_trait::async_trait]
impl crate::runtime::BackgroundService for Poller {
    async fn start(&self, mut shutdown: crate::runtime::ShutdownWatch) {
        let mut tick =
            tokio::time::interval(std::time::Duration::from_secs(metric_gate_poll_secs()));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! { _=shutdown.changed()=>break, _=tick.tick()=>{} }
            if !self.poll_once(&mut shutdown).await {
                break;
            }
        }
    }
}
