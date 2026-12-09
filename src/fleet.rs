use crate::runtime::Shared;
use crate::runtime::ShutdownWatch;
use anyhow::{Context, Result, ensure};
use k8s_openapi::{
    api::{
        coordination::v1::{Lease, LeaseSpec},
        core::v1::{Pod, Service},
    },
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta, OwnerReference},
    chrono::Utc,
};
use kube::{
    Api, Client, ResourceExt,
    api::{ListParams, PostParams},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

const LABEL: &str = "rgnix.io/fleet";
const REPORT: &str = "rgnix.io/publication";
const FRESH_SECONDS: i64 = 20;
const MAX_REPORTED_ROLLOUT_SAMPLES: usize = 1024;

#[derive(Default)]
pub(crate) struct State {
    pub enabled: bool,
    local: Mutex<Local>,
    view: Mutex<Value>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Local {
    desired_sha256: String,
    observed_sha256: String,
    attempt_at: i64,
    completed_at: i64,
    rejection: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Report {
    #[serde(default)]
    rollout_samples: BTreeMap<String, crate::rollout::Samples>,
    #[serde(default)]
    rollout_samples_truncated: usize,
    pod_uid: String,
    #[serde(flatten)]
    local: Local,
    active_sha256: String,
    controls_sha256: String,
    version: u64,
    ready: bool,
    #[serde(default)]
    publication_failed: bool,
    rejected: i64,
    published_at: i64,
}
impl State {
    #[cfg(test)]
    pub(crate) fn rollout_samples(
        &self,
        rollout: &crate::rollout::State,
        progress: &crate::rollout::Progress,
    ) -> Option<crate::rollout::Samples> {
        self.rollout_samples_matching(rollout, progress, None, None)
    }
    pub(crate) fn rollout_samples_for(
        &self,
        rollout: &crate::rollout::State,
        progress: &crate::rollout::Progress,
        active_sha256: &str,
        controls_sha256: &str,
    ) -> Option<crate::rollout::Samples> {
        self.rollout_samples_matching(
            rollout,
            progress,
            Some(active_sha256),
            Some(controls_sha256),
        )
    }
    fn rollout_samples_matching(
        &self,
        rollout: &crate::rollout::State,
        progress: &crate::rollout::Progress,
        expected_active_override: Option<&str>,
        expected_controls_override: Option<&str>,
    ) -> Option<crate::rollout::Samples> {
        let view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let age = Utc::now().timestamp() - view["observed_at"].as_i64()?;
        let freshness =
            (rollout.policy.rollback.as_ref()?.window_seconds as i64).min(FRESH_SECONDS);
        if !(0..=freshness).contains(&age) || !view["error"].is_null() {
            return None;
        }
        let peers = view["replicas"].as_array()?;
        if peers.is_empty() {
            return None;
        }
        let target = view.get("target").filter(|v| v.is_object());
        let expected_active = expected_active_override
            .or_else(|| target.and_then(|t| t["active_sha256"].as_str()))
            .or_else(|| peers[0]["report"]["active_sha256"].as_str())
            .filter(|s| !s.is_empty())?;
        let expected_controls = expected_controls_override
            .or_else(|| target.and_then(|t| t["controls_sha256"].as_str()))
            .or_else(|| peers[0]["report"]["controls_sha256"].as_str())?;
        let expected_desired = target
            .and_then(|t| t["desired_sha256"].as_str())
            .filter(|s| !s.is_empty());
        let key = rollout.sample_key_at(progress);
        let mut total = crate::rollout::Samples::default();
        for peer in peers {
            let heartbeat_age = peer["heartbeat_age_seconds"].as_i64()? + age;
            let report = &peer["report"];
            let publication_failed = match report.get("publication_failed").and_then(Value::as_bool)
            {
                Some(failed) => failed,
                None => report["rejection"]
                    .as_str()
                    .is_some_and(|r| r.contains("publication failed")),
            };
            let desired = report["desired_sha256"].as_str().unwrap_or_default();
            let observed = report["observed_sha256"].as_str().unwrap_or_default();
            if !(0..=freshness).contains(&heartbeat_age)
                || report["ready"] != true
                || publication_failed
                || !matches!(peer["state"].as_str(), Some("converged" | "rejected"))
                || report["active_sha256"].as_str() != Some(expected_active)
                || report["controls_sha256"].as_str() != Some(expected_controls)
                || (!desired.is_empty() && desired != observed)
                || expected_desired
                    .is_some_and(|expected| desired != expected || observed != expected)
            {
                return None;
            }
            let Some(sample_value) = report["rollout_samples"].get(&key) else {
                let truncated = report["rollout_samples_truncated"].as_u64().unwrap_or(0);
                if truncated > 0 {
                    log::warn!(
                        "staged rollout {} paused: peer {} truncated {} active rollout sample(s) above report capacity {}",
                        rollout.owner,
                        peer["pod"].as_str().unwrap_or("unknown"),
                        truncated,
                        MAX_REPORTED_ROLLOUT_SAMPLES
                    );
                }
                return None;
            };
            let sample: crate::rollout::Samples =
                serde_json::from_value(sample_value.clone()).ok()?;
            total.count = total.count.checked_add(sample.count)?;
            total.errors = total.errors.checked_add(sample.errors)?;
            total.slow = total.slow.checked_add(sample.slow)?;
        }
        Some(total)
    }
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Default::default()
        }
    }
    pub fn begin(&self, digest: String) {
        if !self.enabled {
            return;
        }
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        if local.desired_sha256 != digest {
            local.attempt_at = Utc::now().timestamp();
        }
        local.desired_sha256 = digest;
    }
    pub fn complete(&self, rejection: Option<String>) {
        if !self.enabled {
            return;
        }
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        local.observed_sha256 = local.desired_sha256.clone();
        local.completed_at = Utc::now().timestamp();
        local.rejection = rejection.map(|value| value.chars().take(512).collect());
    }
    pub fn diagnostic(&self) -> Value {
        let mut value = self.view.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if value.is_null() {
            value = json!({"enabled":self.enabled,"converged":false,"replicas":[],"error":"no replica observation yet"});
        }
        let age = Utc::now().timestamp() - value["observed_at"].as_i64().unwrap_or(0);
        value["observation_age_seconds"] = json!(age.max(0));
        if !(0..=FRESH_SECONDS).contains(&age) {
            value["converged"] = json!(false);
        }
        value
    }
    pub fn summary(&self) -> Value {
        fn compact_report(report: &mut Value) {
            if let Some(obj) = report.as_object_mut()
                && let Some(samples) = obj.remove("rollout_samples")
            {
                let count = samples.as_object().map_or(0, |m| m.len());
                obj.insert("rollout_samples_count".into(), json!(count));
            }
        }
        let mut value = self.diagnostic();
        compact_report(&mut value["target"]);
        if let Some(replicas) = value["replicas"].as_array_mut() {
            for peer in replicas {
                compact_report(&mut peer["report"]);
            }
        }
        value
    }
    fn report(&self, shared: &Shared, pod_uid: String) -> Report {
        let snapshot = shared.snapshot.load();
        let mut candidates: Vec<(u8, String, crate::rollout::Samples)> = shared
            .rollouts
            .active()
            .iter()
            .filter_map(|state| {
                if state.policy.steps.is_empty() || state.rolled_back() {
                    return None;
                }
                let (key, samples, progress) = state.sample_report_with_progress();
                if progress.promoted {
                    return None;
                }
                // Report active unpaused rollouts awaiting advancement before paused ones.
                let priority = u8::from(progress.paused);
                Some((priority, key, samples))
            })
            .collect();
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let rollout_samples_truncated = candidates
            .len()
            .saturating_sub(MAX_REPORTED_ROLLOUT_SAMPLES);
        let rollout_samples = candidates
            .into_iter()
            .take(MAX_REPORTED_ROLLOUT_SAMPLES)
            .map(|(_, key, samples)| (key, samples))
            .collect();
        Report {
            rollout_samples,
            rollout_samples_truncated,
            pod_uid,
            local: self.local.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            active_sha256: snapshot.content_hash.clone(),
            controls_sha256: shared.controls.active.load().digest.clone(),
            version: snapshot.version,
            ready: snapshot.ready && shared.telemetry.is_ready() && !shared.publication_failed(),
            publication_failed: shared.publication_failed(),
            rejected: shared.telemetry.config_degraded.get(),
            published_at: shared.telemetry.config_updated.get() as i64,
        }
    }
}

pub(crate) fn source_digest<T: Serialize>(source: &T, controls: &str) -> Result<String> {
    let mut value = serde_json::to_value(source)?;
    fn clean(value: &mut Value) {
        match value {
            Value::Object(object) => {
                // API bookkeeping changes do not constitute a new desired configuration.
                if object.contains_key("metadata") {
                    object.remove("status");
                    if let Some(meta) = object.get_mut("metadata").and_then(Value::as_object_mut) {
                        for key in ["resourceVersion", "managedFields"] {
                            meta.remove(key);
                        }
                    }
                }
                for value in object.values_mut() {
                    clean(value);
                }
            }
            Value::Array(values) => {
                for value in values {
                    clean(value);
                }
            }
            _ => {}
        }
    }
    clean(&mut value);
    Ok(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&(value, controls))?)
    ))
}

pub(crate) fn start(
    shared: Arc<Shared>,
    client: Client,
    namespace: String,
    service: String,
    identity: String,
    group: String,
    mut shutdown: ShutdownWatch,
) {
    tokio::spawn(async move {
        let registry = &shared.telemetry.registry;
        let active = prometheus::register_int_gauge_with_registry!(
            "rgnix_fleet_reporting_active",
            "Replica reporting requested or required by staged rollouts",
            registry
        )
        .unwrap();
        let healthy = prometheus::IntGauge::new(
            "rgnix_fleet_observation_healthy",
            "Last replica observation and heartbeat succeeded",
        )
        .unwrap();
        let converged = prometheus::IntGauge::new(
            "rgnix_fleet_converged",
            "All discovered active Pods have fresh matching accepted configurations",
        )
        .unwrap();
        let observed = prometheus::IntGauge::new(
            "rgnix_fleet_observed_timestamp_seconds",
            "Last successful replica observation",
        )
        .unwrap();
        let errors = prometheus::IntCounter::new(
            "rgnix_fleet_errors_total",
            "Replica heartbeat or observation errors",
        )
        .unwrap();
        let replicas = prometheus::IntGaugeVec::new(
            prometheus::Opts::new(
                "rgnix_fleet_replicas",
                "Discovered active Pods by publication state",
            ),
            &["state"],
        )
        .unwrap();
        let truncated = prometheus::IntGauge::new(
            "rgnix_fleet_rollout_samples_truncated",
            "Active staged rollout sample entries dropped because replica report capacity was exceeded",
        )
        .unwrap();
        for metric in [
            Box::new(healthy.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(converged.clone()),
            Box::new(observed.clone()),
            Box::new(errors.clone()),
            Box::new(replicas.clone()),
            Box::new(truncated.clone()),
        ] {
            if let Err(error) = registry.register(metric) {
                log::error!("fleet metrics: {error}");
                return;
            }
        }
        let scope = format!(
            "{:x}",
            Sha256::digest(format!("{namespace}/{service}/{group}"))
        )[..32]
            .to_owned();
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! { _=shutdown.changed()=>break, _=ticker.tick()=>{} }
            if !shared.fleet.enabled
                && !shared
                    .rollouts
                    .active()
                    .iter()
                    .any(|s| !s.policy.steps.is_empty())
            {
                active.set(0);
                continue;
            }
            active.set(1);
            let result = tokio::time::timeout(
                Duration::from_secs(8),
                observe(&shared, &client, &namespace, &service, &identity, &scope),
            )
            .await;
            match result {
                Ok(Ok(value)) => {
                    healthy.set(1);
                    converged.set(i64::from(value["converged"] == true));
                    observed.set(Utc::now().timestamp());
                    truncated.set(value["rollout_samples_truncated"].as_i64().unwrap_or(0));
                    for state in [
                        "converged",
                        "drifted",
                        "rejected",
                        "reconciling",
                        "unready",
                        "stale",
                        "missing",
                    ] {
                        replicas.with_label_values(&[state]).set(
                            value["replicas"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter(|p| p["state"] == state)
                                .count() as i64,
                        );
                    }
                    *shared.fleet.view.lock().unwrap_or_else(|e| e.into_inner()) = value;
                }
                error => {
                    healthy.set(0);
                    converged.set(0);
                    errors.inc();
                    let message = match error {
                        Ok(Err(error)) => error.to_string(),
                        _ => "replica observation timed out".into(),
                    };
                    let mut value = shared.fleet.view.lock().unwrap_or_else(|e| e.into_inner());
                    if value.is_null() {
                        *value = json!({"enabled":true,"replicas":[]});
                    }
                    value["converged"] = json!(false);
                    value["error"] = json!(message);
                }
            }
        }
        healthy.set(0);
        converged.set(0);
    });
}

async fn observe(
    shared: &Shared,
    client: &Client,
    namespace: &str,
    service: &str,
    identity: &str,
    scope: &str,
) -> Result<Value> {
    let service = Api::<Service>::namespaced(client.clone(), namespace)
        .get(service)
        .await?;
    let selector = service
        .spec
        .and_then(|s| s.selector)
        .filter(|s| !s.is_empty())
        .context("publish Service must select controller Pods for replica reporting")?;
    let selector = selector
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let pods = Api::<Pod>::namespaced(client.clone(), namespace)
        .list(&ListParams::default().labels(&selector).limit(257))
        .await?;
    ensure!(
        pods.items.len() <= 256 && pods.metadata.continue_.as_deref().is_none_or(str::is_empty),
        "replica reporting supports at most 256 selected Pods"
    );
    let own = pods
        .items
        .iter()
        .find(|p| p.name_any() == identity)
        .context("controller identity is not a Pod selected by the publish Service")?;
    let uid = own.uid().context("controller Pod has no UID")?;
    let report = shared.fleet.report(shared, uid.clone());
    if report.rollout_samples_truncated > 0 {
        log::warn!(
            "fleet rollout sample capacity exceeded: truncated {} active staged rollout(s) above limit {}",
            report.rollout_samples_truncated,
            MAX_REPORTED_ROLLOUT_SAMPLES
        );
    }
    let report_json = serde_json::to_string(&report)?;
    ensure!(
        report_json.len() <= 192 * 1024,
        "replica report exceeds 192 KiB; staged rollout paused"
    );
    let api = Api::<Lease>::namespaced(client.clone(), namespace);
    let name = format!(
        "rgnix-replica-{}",
        &format!("{:x}", Sha256::digest(format!("{scope}/{uid}")))[..32]
    );
    let previous = api.get_opt(&name).await?;
    ensure!(
        previous.as_ref().is_none_or(|l| l
            .spec
            .as_ref()
            .and_then(|s| s.holder_identity.as_deref())
            == Some(&uid)),
        "replica Lease is owned by another identity"
    );
    let lease = Lease {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            resource_version: previous.as_ref().and_then(ResourceExt::resource_version),
            labels: Some(BTreeMap::from([(LABEL.into(), scope.into())])),
            annotations: Some(BTreeMap::from([(REPORT.into(), report_json)])),
            owner_references: Some(vec![OwnerReference {
                api_version: "v1".into(),
                kind: "Pod".into(),
                name: identity.into(),
                uid,
                controller: None,
                block_owner_deletion: None,
            }]),
            ..Default::default()
        },
        spec: Some(LeaseSpec {
            holder_identity: Some(report.pod_uid.clone()),
            renew_time: Some(MicroTime(Utc::now())),
            lease_duration_seconds: Some(FRESH_SECONDS as i32),
            ..Default::default()
        }),
    };
    if previous.is_some() {
        api.replace(&name, &PostParams::default(), &lease).await?;
    } else {
        api.create(&PostParams::default(), &lease).await?;
    }
    let leases = api
        .list(
            &ListParams::default()
                .labels(&format!("{LABEL}={scope}"))
                .limit(1025),
        )
        .await?;
    ensure!(
        leases.items.len() <= 1024
            && leases
                .metadata
                .continue_
                .as_deref()
                .is_none_or(str::is_empty),
        "too many retained replica Leases"
    );
    let now = Utc::now().timestamp();
    let peers: Vec<_> = pods.items.iter().filter(|p| p.metadata.deletion_timestamp.is_none()
        && !p.status.as_ref().and_then(|s| s.phase.as_deref()).is_some_and(|v| v == "Failed" || v == "Succeeded"))
        .map(|pod| {
            let peer = leases.items.iter().find_map(|lease| {
                let spec = lease.spec.as_ref()?;
                if spec.holder_identity.as_deref() != pod.metadata.uid.as_deref() { return None; }
                let text = lease.annotations().get(REPORT)?;
                if text.len() > 192 * 1024 { return None; }
                let peer: Report = serde_json::from_str(text).ok()?;
                if Some(&peer.pod_uid) != pod.metadata.uid.as_ref() { return None; }
                Some((peer, now - spec.renew_time.as_ref()?.0.timestamp()))
            });
            let ready = pod.status.as_ref().and_then(|s| s.conditions.as_ref()).is_some_and(|cs| cs.iter().any(|c| c.type_ == "Ready" && c.status == "True"));
            let state = match &peer {
                None => "missing",
                Some((_, age)) if !(0..=FRESH_SECONDS).contains(age) => "stale",
                Some((p, _)) if !ready || !p.ready => "unready",
                Some((p, _)) if p.rejected > 0 => "rejected",
                Some((p, _)) if p.local.desired_sha256.is_empty() || p.local.desired_sha256 != p.local.observed_sha256 => "reconciling",
                Some((p, _)) if p.active_sha256 != report.active_sha256 || p.controls_sha256 != report.controls_sha256 || p.local.desired_sha256 != report.local.desired_sha256 => "drifted",
                Some(_) => "converged",
            };
            json!({"pod":pod.name_any(),"uid":pod.uid(),"node":pod.spec.as_ref().and_then(|s|s.node_name.as_deref()),"state":state,"heartbeat_age_seconds":peer.as_ref().map(|(_, age)| *age),"report":peer.map(|(p,_)|p)})
        }).collect();
    let rollout_samples_truncated = peers
        .iter()
        .filter_map(|p| p["report"]["rollout_samples_truncated"].as_u64())
        .fold(report.rollout_samples_truncated as u64, u64::max);
    Ok(
        json!({"enabled":true,"observed_at":now,"target":report,"converged":!peers.is_empty() && peers.iter().all(|p| p["state"] == "converged"),"rollout_samples_truncated":rollout_samples_truncated,"replicas":peers}),
    )
}

#[derive(clap::Args)]
pub struct WaitOptions {
    #[arg(long)]
    pub admin_url: String,
    #[arg(long)]
    pub token_file: std::path::PathBuf,
    #[arg(long)]
    pub expected_sha256: String,
    #[arg(long, default_value_t = 2)]
    pub replicas: usize,
    #[arg(long, default_value_t = 60)]
    pub timeout_seconds: u64,
    /// Optional PEM CA bundle for HTTPS admin-url endpoints (added to system roots).
    #[arg(long)]
    pub ca_file: Option<std::path::PathBuf>,
}
impl WaitOptions {
    pub fn run(self) -> Result<()> {
        ensure!(
            self.expected_sha256.len() == 64
                && self.expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected-sha256 requires 64 hexadecimal digits"
        );
        ensure!(
            (1..=256).contains(&self.replicas) && (1..=3600).contains(&self.timeout_seconds),
            "replicas must be 1..256 and timeout-seconds 1..3600"
        );
        let mut url = url::Url::parse(&self.admin_url)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.username().is_empty()
                && url.password().is_none(),
            "admin-url requires HTTP(S) without credentials"
        );
        url.set_path("/v1/fleet");
        url.set_query(Some("summary=true"));
        url.set_fragment(None);
        let token = crate::controls::read_bounded(&self.token_file, 4098)?;
        let token = std::str::from_utf8(&token)?.trim();
        ensure!(
            (32..=4096).contains(&token.len()),
            "invalid admin token length"
        );
        crate::tls_policy::init_crypto_provider();
        let mut builder = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if let Some(ca_path) = &self.ca_file {
            let pem = crate::controls::read_bounded(ca_path, 1024 * 1024)
                .with_context(|| format!("read admin CA file {}", ca_path.display()))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .context("invalid admin CA certificate bundle")?;
            ensure!(!certs.is_empty(), "admin CA bundle has no certificates");
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(self.timeout_seconds);
        loop {
            let response = client.get(url.clone()).bearer_auth(token).send()?;
            ensure!(
                response.status().is_success(),
                "replica status returned HTTP {}",
                response.status()
            );
            use std::io::Read;
            let mut data = vec![];
            response.take(1024 * 1024 + 1).read_to_end(&mut data)?;
            ensure!(data.len() <= 1024 * 1024, "replica response exceeds 1 MiB");
            let value: Value = serde_json::from_slice(&data)?;
            if value["converged"] == true
                && value["target"]["active_sha256"] == self.expected_sha256.to_ascii_lowercase()
                && value["replicas"]
                    .as_array()
                    .is_some_and(|p| p.len() >= self.replicas)
            {
                println!("{}", serde_json::to_string_pretty(&value)?);
                return Ok(());
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "publication did not converge before timeout: {}",
                value
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        model::RuntimeSnapshot,
        rollout::{Policy, Progress},
    };

    fn staged_policy(revision: &str, min_requests: usize) -> Policy {
        Policy::parse(
            &serde_json::json!({
                "revision": revision,
                "backends": [
                    {"service": "stable", "weight": 90},
                    {"service": "canary", "weight": 10}
                ],
                "rollback": {
                    "fallback": "stable",
                    "min_requests": 10,
                    "error_percent": 50,
                    "window_seconds": 60
                },
                "steps": [
                    {
                        "weights": {"stable": 50, "canary": 50},
                        "duration_seconds": 0,
                        "min_requests": min_requests
                    }
                ]
            })
            .to_string(),
        )
        .unwrap()
    }

    fn backend_map() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("stable".into(), "svc-stable".into()),
            ("canary".into(), "svc-canary".into()),
        ])
    }

    #[test]
    fn failed_publication_replica_reports_unready_and_rejected_peers_cannot_promote() {
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        let leader = crate::runtime::Shared::for_test(snap.clone());
        leader.finish_publication(true);
        let failed = crate::runtime::Shared::for_test(snap);
        failed.finish_publication(true);

        let policy = staged_policy("rev-1", 1);
        let rollout = leader.rollouts.get_for(
            "HTTPRoute",
            "default/app",
            "uid-1",
            policy.clone(),
            backend_map(),
        );
        let failed_rollout =
            failed
                .rollouts
                .get_for("HTTPRoute", "default/app", "uid-1", policy, backend_map());
        let progress = Progress {
            revision: "rev-1".into(),
            policy_hash: rollout.policy_hash(),
            stage: 0,
            started_at: 100,
            ..Default::default()
        };
        let progress_json = serde_json::to_string(&progress).unwrap();
        rollout.sync_progress(Some(&progress_json)).unwrap();
        failed_rollout.sync_progress(Some(&progress_json)).unwrap();

        // Only the failing replica observed 1 sample before failing publication.
        assert!(!failed_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        failed.reject_controller_publication("Gateway", &anyhow::anyhow!("invalid config"));

        let leader_report = leader.fleet.report(&leader, "pod-leader".into());
        let failed_report = failed.fleet.report(&failed, "pod-failed".into());
        assert!(leader_report.ready);
        assert!(
            !failed_report.ready,
            "replica with failed publication must report ready=false"
        );

        let now = Utc::now().timestamp();
        // Even if a lagging peer report still has ready=true while classified as "rejected",
        // leader must exclude it and pause promotion.
        let mut forged_rejected = failed_report.clone();
        forged_rejected.ready = true;
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-failed",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": forged_rejected
                }
            ]
        });
        assert!(
            leader.fleet.rollout_samples(&rollout, &progress).is_none(),
            "rejected replica must not contribute rollout promotion samples"
        );

        // When classified as unready (using the actual failed_report), promotion is also paused.
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-failed",
                    "state": "unready",
                    "heartbeat_age_seconds": 0,
                    "report": failed_report
                }
            ]
        });
        assert!(leader.fleet.rollout_samples(&rollout, &progress).is_none());

        // Control: once both replicas are converged and ready, combined samples allow promotion.
        failed.finish_publication(true);
        let recovered_report = failed.fleet.report(&failed, "pod-failed".into());
        assert!(recovered_report.ready);
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-failed",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": recovered_report
                }
            ]
        });
        let combined = leader
            .fleet
            .rollout_samples(&rollout, &progress)
            .expect("converged replicas should aggregate rollout samples");
        assert_eq!(combined.count, 1);
        let next = rollout
            .next_progress(progress, 101, true, Some(combined))
            .expect("rollout should promote once all replicas are healthy");
        assert!(next.promoted);
    }

    #[test]
    fn rollout_sample_report_prioritizes_pending_over_promoted_and_reports_truncation() {
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        let shared = crate::runtime::Shared::for_test(snap);
        shared.finish_publication(true);

        // Keep 1,024 already-promoted staged rollouts alive.
        let mut retained = Vec::with_capacity(MAX_REPORTED_ROLLOUT_SAMPLES + 1);
        for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
            let policy = staged_policy(&format!("done-{i:04}"), 1);
            let state = shared.rollouts.get_for(
                "HTTPRoute",
                &format!("default/a-promoted-{i:04}"),
                &format!("uid-{i:04}"),
                policy,
                backend_map(),
            );
            let done = Progress {
                revision: format!("done-{i:04}"),
                policy_hash: state.policy_hash(),
                stage: 0,
                started_at: 10,
                promoted: true,
                ..Default::default()
            };
            state
                .sync_progress(Some(&serde_json::to_string(&done).unwrap()))
                .unwrap();
            retained.push(state);
        }

        // Add one new pending staged rollout sorted lexicographically after all promoted ones.
        let pending_policy = staged_policy("pending-new", 1);
        let pending = shared.rollouts.get_for(
            "HTTPRoute",
            "default/z-pending",
            "uid-z",
            pending_policy,
            backend_map(),
        );
        let pending_progress = Progress {
            revision: "pending-new".into(),
            policy_hash: pending.policy_hash(),
            stage: 0,
            started_at: 50,
            ..Default::default()
        };
        pending
            .sync_progress(Some(&serde_json::to_string(&pending_progress).unwrap()))
            .unwrap();
        assert!(!pending.completed("svc-canary", false, Duration::from_millis(5), 0));
        retained.push(pending.clone());

        let report = shared.fleet.report(&shared, "pod-1".into());
        assert_eq!(report.rollout_samples_truncated, 0);
        assert_eq!(report.rollout_samples.len(), 1);
        assert!(
            report.rollout_samples.contains_key(&pending.sample_key()),
            "pending rollout must not be starved by 1,024 promoted policies"
        );

        let now = Utc::now().timestamp();
        *shared.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "error": null,
            "replicas": [{
                "pod": "pod-1",
                "state": "converged",
                "heartbeat_age_seconds": 0,
                "report": report
            }]
        });
        let samples = shared
            .fleet
            .rollout_samples(&pending, &pending_progress)
            .expect("leader must receive pending rollout samples");
        assert_eq!(samples.count, 1);
        assert!(
            pending
                .next_progress(pending_progress, 51, true, Some(samples))
                .expect("pending rollout should promote")
                .promoted
        );

        // Now exceed capacity with 1,025 active unpaused rollouts plus 1 paused rollout:
        // active unpaused rollouts must take priority over paused ones, and truncation must be explicit.
        let paused_policy = staged_policy("paused-0", 1);
        let paused = shared.rollouts.get_for(
            "HTTPRoute",
            "default/0-paused",
            "uid-paused",
            paused_policy,
            backend_map(),
        );
        let paused_progress = Progress {
            revision: "paused-0".into(),
            policy_hash: paused.policy_hash(),
            stage: 0,
            started_at: 60,
            paused: true,
            ..Default::default()
        };
        paused
            .sync_progress(Some(&serde_json::to_string(&paused_progress).unwrap()))
            .unwrap();
        retained.push(paused.clone());

        for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
            let policy = staged_policy(&format!("active-{i:04}"), 1);
            let state = shared.rollouts.get_for(
                "HTTPRoute",
                &format!("default/m-active-{i:04}"),
                &format!("uid-act-{i:04}"),
                policy,
                backend_map(),
            );
            let active_progress = Progress {
                revision: format!("active-{i:04}"),
                policy_hash: state.policy_hash(),
                stage: 0,
                started_at: 70,
                ..Default::default()
            };
            state
                .sync_progress(Some(&serde_json::to_string(&active_progress).unwrap()))
                .unwrap();
            retained.push(state);
        }

        // Total active unpaused = 1,025 (pending + 1,024 new) + 1 paused = 1,026 -> 2 truncated.
        let overflow_report = shared.fleet.report(&shared, "pod-1".into());
        assert_eq!(
            overflow_report.rollout_samples.len(),
            MAX_REPORTED_ROLLOUT_SAMPLES
        );
        assert_eq!(overflow_report.rollout_samples_truncated, 2);
        assert!(
            !overflow_report
                .rollout_samples
                .contains_key(&paused.sample_key()),
            "paused rollout should yield budget to active unpaused rollouts"
        );
        drop(retained);
    }

    #[tokio::test]
    async fn fleet_summary_and_wait_succeed_when_full_fleet_exceeds_1_mib() {
        use crate::runtime::http::{Handler, Session as ServerSession};

        let expected_sha = "a".repeat(64);
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        let shared = crate::runtime::Shared::for_test(snap);
        shared.finish_publication(true);

        // Build 20 converged replicas, 19 of which each hold 700 rollout sample entries (> 1.3 MiB full JSON).
        let now = Utc::now().timestamp();
        let big_samples: BTreeMap<String, crate::rollout::Samples> = (0..700)
            .map(|i| {
                (
                    format!("{i:064x}"),
                    crate::rollout::Samples {
                        count: 10,
                        errors: 0,
                        slow: 0,
                    },
                )
            })
            .collect();
        let make_report = |uid: String, with_samples: bool| Report {
            rollout_samples: if with_samples {
                big_samples.clone()
            } else {
                BTreeMap::new()
            },
            rollout_samples_truncated: 0,
            pod_uid: uid,
            local: Local {
                desired_sha256: expected_sha.clone(),
                observed_sha256: expected_sha.clone(),
                attempt_at: now,
                completed_at: now,
                rejection: None,
            },
            active_sha256: expected_sha.clone(),
            controls_sha256: "b".repeat(64),
            version: 1,
            ready: true,
            publication_failed: false,
            rejected: 0,
            published_at: now,
        };
        let target_report = make_report("pod-0".into(), false);
        let replicas: Vec<_> = (0..20)
            .map(|i| {
                json!({
                    "pod": format!("rgnix-{i}"),
                    "uid": format!("uid-{i}"),
                    "node": format!("node-{}", i % 4),
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": make_report(format!("uid-{i}"), i > 0)
                })
            })
            .collect();
        *shared.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": target_report,
            "converged": true,
            "rollout_samples_truncated": 0,
            "replicas": replicas
        });

        let full_bytes = serde_json::to_vec(&shared.fleet.diagnostic()).unwrap();
        assert!(
            full_bytes.len() > 1024 * 1024,
            "full diagnostic must exceed 1 MiB to reproduce wait failure, got {} bytes",
            full_bytes.len()
        );
        let summary = shared.fleet.summary();
        let summary_bytes = serde_json::to_vec(&summary).unwrap();
        assert!(
            summary_bytes.len() < 64 * 1024,
            "summary response should stay compact, got {} bytes",
            summary_bytes.len()
        );
        assert_eq!(summary["converged"], true);
        assert_eq!(summary["target"]["active_sha256"], expected_sha);
        assert_eq!(summary["replicas"].as_array().unwrap().len(), 20);
        assert_eq!(
            summary["replicas"][1]["report"]["rollout_samples_count"],
            700
        );
        assert!(
            summary["replicas"][1]["report"]
                .get("rollout_samples")
                .is_none()
        );

        // End-to-end check: run real Admin handler + WaitOptions::run against local HTTP listener.
        let dir = tempfile::tempdir().unwrap();
        let token = "t".repeat(48);
        let token_path = dir.path().join("admin.token");
        std::fs::write(&token_path, &token).unwrap();
        let mut diag_opts = crate::diagnostics::Options {
            admin_token_file: Some(token_path.clone()),
            admin_read_token_file: None,
            admin_users_file: None,
            admin_audit_file: None,
            admin_tls_cert: None,
            admin_tls_key: None,
            history_dir: None,
            history_migrate_from: None,
            admission_listen: None,
            admission_tls_cert: None,
            admission_tls_key: None,
            admission_controller_user: None,
        };
        let old_controls = shared.controls.active.load_full();
        let creds = crate::diagnostics::auth::Credentials::load(&diag_opts).unwrap();
        shared
            .controls
            .active
            .store(Arc::new(crate::controls::State {
                credentials: creds,
                tenant_policy: None,
                digest: old_controls.digest.clone(),
                metrics: Default::default(),
            }));
        diag_opts.admin_token_file = None;

        let admin = Arc::new(crate::diagnostics::Admin {
            shared: shared.clone(),
            audit: shared.audit.clone(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            use hyper::service::service_fn;
            while let Ok((stream, _)) = listener.accept().await {
                let admin = admin.clone();
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let admin = admin.clone();
                        async move {
                            let mut session = ServerSession::from_request(req);
                            let resp = admin.response(&mut session).await;
                            let (parts, body) = resp.into_parts();
                            Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                parts,
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        let wait = WaitOptions {
            admin_url: format!("http://{addr}"),
            token_file: token_path,
            expected_sha256: expected_sha,
            replicas: 20,
            timeout_seconds: 5,
            ca_file: None,
        };
        tokio::task::spawn_blocking(move || wait.run())
            .await
            .unwrap()
            .expect("rgnix wait must succeed against >1 MiB full fleet via compact summary");
        srv.abort();
    }

    #[test]
    fn drifted_and_reconciling_replicas_cannot_promote_staged_rollout() {
        let mut target_snap = RuntimeSnapshot::empty(vec![]);
        target_snap.ready = true;
        target_snap.content_hash = "1".repeat(64);
        let leader = crate::runtime::Shared::for_test(target_snap);
        leader.finish_publication(true);

        let mut old_snap = RuntimeSnapshot::empty(vec![]);
        old_snap.ready = true;
        old_snap.content_hash = "2".repeat(64);
        let drifted = crate::runtime::Shared::for_test(old_snap);
        drifted.finish_publication(true);

        let policy = staged_policy("rev-drift", 4);
        let leader_rollout = leader.rollouts.get_for(
            "HTTPRoute",
            "default/app",
            "uid-drift",
            policy.clone(),
            backend_map(),
        );
        let drifted_rollout = drifted.rollouts.get_for(
            "HTTPRoute",
            "default/app",
            "uid-drift",
            policy,
            backend_map(),
        );
        let progress = Progress {
            revision: "rev-drift".into(),
            policy_hash: leader_rollout.policy_hash(),
            stage: 0,
            started_at: 100,
            ..Default::default()
        };
        let progress_json = serde_json::to_string(&progress).unwrap();
        leader_rollout.sync_progress(Some(&progress_json)).unwrap();
        drifted_rollout.sync_progress(Some(&progress_json)).unwrap();

        // Only the drifted replica served 4 candidate requests; leader served 0.
        for _ in 0..4 {
            assert!(!drifted_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        }

        let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
        leader_report.active_sha256 = "1".repeat(64);
        leader_report.controls_sha256 = "c".repeat(64);
        leader_report.local.desired_sha256 = "d".repeat(64);
        leader_report.local.observed_sha256 = "d".repeat(64);

        let mut drifted_report = drifted.fleet.report(&drifted, "pod-drifted".into());
        drifted_report.active_sha256 = "2".repeat(64);
        drifted_report.controls_sha256 = "c".repeat(64);
        drifted_report.local.desired_sha256 = "d".repeat(64);
        drifted_report.local.observed_sha256 = "d".repeat(64);

        let now = Utc::now().timestamp();
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": false,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-drifted",
                    "state": "drifted",
                    "heartbeat_age_seconds": 0,
                    "report": drifted_report
                }
            ]
        });
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &"1".repeat(64), &"c".repeat(64))
                .is_none(),
            "drifted replica samples must not approve staged rollout promotion"
        );

        // Even if peer state were mislabeled "converged", mismatched data-plane or control digest must block.
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": true,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-drifted",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": drifted_report
                }
            ]
        });
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &"1".repeat(64), &"c".repeat(64))
                .is_none(),
            "replica with different active_sha256 must be rejected"
        );

        // Reconciling replica must also pause promotion.
        let mut reconciling_report = drifted_report.clone();
        reconciling_report.active_sha256 = "1".repeat(64);
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": false,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-reconciling",
                    "state": "reconciling",
                    "heartbeat_age_seconds": 0,
                    "report": reconciling_report
                }
            ]
        });
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &"1".repeat(64), &"c".repeat(64))
                .is_none(),
            "reconciling replica must pause promotion"
        );

        // Control: once both replicas match target active_sha256 & controls_sha256 and are converged, promotion proceeds.
        let mut matched_report = drifted_report;
        matched_report.active_sha256 = "1".repeat(64);
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": true,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-drifted",
                    "state": "converged",
                    "heartbeat_age_seconds": 0,
                    "report": matched_report
                }
            ]
        });
        let combined = leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &"1".repeat(64), &"c".repeat(64))
            .expect("converged matching replicas should aggregate samples");
        assert_eq!(combined.count, 4);
        assert!(
            leader_rollout
                .next_progress(progress, 101, true, Some(combined))
                .expect("converged matching replicas should promote")
                .promoted
        );
    }

    #[test]
    fn unrelated_degraded_route_does_not_block_healthy_staged_rollout_while_publication_failure_still_blocks()
     {
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        snap.content_hash = "a".repeat(64);
        let leader = crate::runtime::Shared::for_test(snap.clone());
        leader.finish_publication(true);
        let follower = crate::runtime::Shared::for_test(snap);
        follower.finish_publication(true);

        // Simulate an unrelated degraded route (e.g. deleted JWT Secret on another HTTPRoute):
        // config_degraded > 0 causes fleet::observe to classify replicas as "rejected", yet
        // publication succeeded and both replicas serve identical ready snapshots.
        leader.telemetry.config_degraded.set(1);
        follower.telemetry.config_degraded.set(1);
        leader.fleet.begin("d".repeat(64));
        leader
            .fleet
            .complete(Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into()));
        follower.fleet.begin("d".repeat(64));
        follower
            .fleet
            .complete(Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into()));

        let policy = staged_policy("rev-multi-tenant", 4);
        let leader_rollout = leader.rollouts.get_for(
            "HTTPRoute",
            "qa/release",
            "uid-rel",
            policy.clone(),
            backend_map(),
        );
        let follower_rollout =
            follower
                .rollouts
                .get_for("HTTPRoute", "qa/release", "uid-rel", policy, backend_map());
        let progress = Progress {
            revision: "rev-multi-tenant".into(),
            policy_hash: leader_rollout.policy_hash(),
            stage: 0,
            started_at: 100,
            ..Default::default()
        };
        let progress_json = serde_json::to_string(&progress).unwrap();
        leader_rollout.sync_progress(Some(&progress_json)).unwrap();
        follower_rollout
            .sync_progress(Some(&progress_json))
            .unwrap();
        for _ in 0..4 {
            assert!(!follower_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        }

        let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
        leader_report.active_sha256 = "a".repeat(64);
        leader_report.controls_sha256 = "c".repeat(64);
        leader_report.local.desired_sha256 = "d".repeat(64);
        leader_report.local.observed_sha256 = "d".repeat(64);
        leader_report.local.rejection = Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
        let mut follower_report = follower.fleet.report(&follower, "pod-follower".into());
        follower_report.active_sha256 = "a".repeat(64);
        follower_report.controls_sha256 = "c".repeat(64);
        follower_report.local.desired_sha256 = "d".repeat(64);
        follower_report.local.observed_sha256 = "d".repeat(64);
        follower_report.local.rejection =
            Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
        assert!(leader_report.ready && !leader_report.publication_failed);
        assert!(follower_report.ready && !follower_report.publication_failed);

        let now = Utc::now().timestamp();
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": false,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-follower",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": follower_report
                }
            ]
        });
        let combined = leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &"a".repeat(64), &"c".repeat(64))
            .expect("unrelated degraded route must not starve healthy rollout");
        assert_eq!(combined.count, 4);
        assert!(
            leader_rollout
                .next_progress(progress.clone(), 101, true, Some(combined))
                .expect("healthy rollout should promote")
                .promoted
        );

        // Even in "rejected" state, a drifted active_sha256 on the follower must still block.
        let mut drifted_follower = follower_report.clone();
        drifted_follower.active_sha256 = "b".repeat(64);
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": false,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-follower",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": drifted_follower
                }
            ]
        });
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &"a".repeat(64), &"c".repeat(64),)
                .is_none(),
            "drifted replica in rejected state must still block promotion"
        );

        // And an actual controller publication failure on a peer must still block.
        let mut pub_failed_follower = follower_report;
        pub_failed_follower.publication_failed = true;
        *leader.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now,
            "target": leader_report,
            "converged": false,
            "error": null,
            "replicas": [
                {
                    "pod": "pod-leader",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": leader_report
                },
                {
                    "pod": "pod-follower",
                    "state": "rejected",
                    "heartbeat_age_seconds": 0,
                    "report": pub_failed_follower
                }
            ]
        });
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &"a".repeat(64), &"c".repeat(64),)
                .is_none(),
            "publication-failed replica must still block promotion"
        );
    }
}
