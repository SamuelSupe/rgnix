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
    api::{DeleteParams, ListParams, PostParams, Preconditions},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

const LABEL: &str = "rgnix.io/fleet";
const REPORT: &str = "rgnix.io/publication";
const FRESH_SECONDS: i64 = 20;
const MAX_FUTURE_SKEW_SECONDS: i64 = 5;
const MAX_REPORTED_ROLLOUT_SAMPLES: usize = 1024;
const POD_LIST_PAGE_SIZE: u32 = 256;
const MAX_ACTIVE_PODS: usize = 2048;
const LEASE_LIST_PAGE_SIZE: u32 = 512;
const MAX_RETAINED_LEASES: usize = 4096;
const LEASE_PRUNE_AFTER_SECONDS: i64 = FRESH_SECONDS * 3;
const MAX_LEASE_PRUNES_PER_TICK: usize = 64;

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
    pub(crate) fn from_view_for_test(view: Value) -> Self {
        Self {
            enabled: true,
            local: Mutex::new(Local::default()),
            view: Mutex::new(view),
        }
    }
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
        let age = Utc::now()
            .timestamp()
            .checked_sub(view["observed_at"].as_i64()?)?;
        let _ = rollout.policy.rollback.as_ref()?;
        // Fleet heartbeat liveness is bounded by the controller poll/Lease freshness
        // window (FRESH_SECONDS), decoupled from short error-rate rollback windows.
        let freshness = FRESH_SECONDS;
        if !(-MAX_FUTURE_SKEW_SECONDS..=freshness).contains(&age) || !view["error"].is_null() {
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
            let heartbeat_age = peer["heartbeat_age_seconds"].as_i64()?.checked_add(age)?;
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
            if !(-MAX_FUTURE_SKEW_SECONDS..=freshness).contains(&heartbeat_age)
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
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        if local.desired_sha256 != digest {
            local.attempt_at = Utc::now().timestamp();
        }
        local.desired_sha256 = digest;
    }
    pub fn complete(&self, rejection: Option<String>) {
        let mut local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        local.observed_sha256 = local.desired_sha256.clone();
        local.completed_at = Utc::now().timestamp();
        local.rejection = rejection.map(|value| value.chars().take(512).collect());
    }

    /// A previous observation can still say "converged" just after a new
    /// publication. Recheck the target and heartbeat at status write time.
    pub(crate) fn confirmed_replicas(&self, active: &str, controls: &str) -> usize {
        if !self.enabled {
            return 1; // Only the successful local publication is known.
        }
        let desired = self
            .local
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observed_sha256
            .clone();
        let view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now().timestamp();
        let Some(age) = view["observed_at"]
            .as_i64()
            .and_then(|t| now.checked_sub(t))
        else {
            return 0;
        };
        if desired.is_empty()
            || active.is_empty()
            || !view["error"].is_null()
            || !(-MAX_FUTURE_SKEW_SECONDS..=FRESH_SECONDS).contains(&age)
        {
            return 0;
        }
        let mut confirmed = std::collections::BTreeSet::new();
        for peer in view["replicas"].as_array().into_iter().flatten() {
            let report = &peer["report"];
            if let Some(uid) = peer["uid"].as_str().filter(|s| !s.is_empty())
                && peer["state"] == "converged"
                && peer["heartbeat_age_seconds"]
                    .as_i64()
                    .and_then(|v| v.checked_add(age))
                    .is_some_and(|v| (-MAX_FUTURE_SKEW_SECONDS..=FRESH_SECONDS).contains(&v))
                && report["pod_uid"] == uid
                && report["ready"] == true
                && report["publication_failed"] != true
                && report["desired_sha256"] == desired
                && report["observed_sha256"] == desired
                && report["active_sha256"] == active
                && report["controls_sha256"] == controls
            {
                confirmed.insert(uid);
            }
        }
        confirmed.len()
    }
    pub fn diagnostic(&self) -> Value {
        let mut value = self.view.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if value.is_null() {
            value = json!({"enabled":self.enabled,"converged":false,"replicas":[],"error":"no replica observation yet"});
        }
        let age = Utc::now().timestamp() - value["observed_at"].as_i64().unwrap_or(0);
        value["observation_age_seconds"] = json!(age.max(0));
        if !(-MAX_FUTURE_SKEW_SECONDS..=FRESH_SECONDS).contains(&age) {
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
    crate::model::sha256_json_stream(|out| {
        serde_json::to_writer(&mut *out, &(value, controls))?;
        Ok(())
    })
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
        let active = prometheus::IntGauge::new(
            "rgnix_fleet_reporting_active",
            "Replica reporting requested or required by staged rollouts",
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
            Box::new(active.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(healthy.clone()),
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
        let scope = crate::ingress::k8s::short_digest(&format!("{namespace}/{service}/{group}"));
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

fn replica_lease_name(scope: &str, uid: &str) -> String {
    format!(
        "rgnix-replica-{}",
        crate::ingress::k8s::short_digest(&format!("{scope}/{uid}"))
    )
}

async fn list_paginated<K>(
    api: &Api<K>,
    label_selector: &str,
    field_selector: Option<&str>,
    page_size: u32,
    max_items: usize,
    overflow_msg: &str,
) -> Result<Vec<K>>
where
    K: Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let mut items = Vec::new();
    let mut continue_token: Option<String> = None;
    loop {
        let mut params = ListParams::default()
            .labels(label_selector)
            .limit(page_size);
        if let Some(fields) = field_selector {
            params = params.fields(fields);
        }
        if let Some(token) = continue_token.take() {
            params = params.continue_token(&token);
        }
        let page = api.list(&params).await?;
        items.extend(page.items);
        ensure!(items.len() <= max_items, "{overflow_msg}");
        match page.metadata.continue_.filter(|t| !t.is_empty()) {
            Some(next) => continue_token = Some(next),
            None => return Ok(items),
        }
    }
}

fn expired_lease_candidates(
    leases: &[Lease],
    active_uids: &BTreeSet<&str>,
    own_lease_name: &str,
    now: i64,
) -> Vec<(String, Option<String>, Option<String>)> {
    leases
        .iter()
        .filter(|lease| {
            let lease_name = lease.name_any();
            lease_name != own_lease_name
                && lease_name.starts_with("rgnix-replica-")
                && !lease
                    .spec
                    .as_ref()
                    .and_then(|s| s.holder_identity.as_deref())
                    .is_some_and(|uid| active_uids.contains(uid))
                && lease
                    .spec
                    .as_ref()
                    .and_then(|s| s.renew_time.as_ref())
                    .is_none_or(|t| now.saturating_sub(t.0.timestamp()) > LEASE_PRUNE_AFTER_SECONDS)
        })
        .take(MAX_LEASE_PRUNES_PER_TICK)
        .map(|lease| (lease.name_any(), lease.resource_version(), lease.uid()))
        .collect()
}

async fn prune_expired_leases(
    api: &Api<Lease>,
    candidates: Vec<(String, Option<String>, Option<String>)>,
) {
    use futures::{StreamExt, stream};
    if candidates.is_empty() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async move {
        let mut deletes = stream::iter(candidates.into_iter().map(
            |(lease_name, resource_version, uid)| async move {
                let params = DeleteParams {
                    preconditions: Some(Preconditions {
                        resource_version,
                        uid,
                    }),
                    ..Default::default()
                };
                let res = api.delete(&lease_name, &params).await;
                (lease_name, res)
            },
        ))
        .buffer_unordered(8);
        while let Some((lease_name, result)) = deletes.next().await {
            match result {
                Ok(_) => {}
                Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409) => {}
                Err(kube::Error::Api(e)) if e.code == 403 => {
                    log::debug!("fleet expired Lease cleanup skipped (RBAC 403): {e}");
                    break;
                }
                Err(error) => log::warn!("fleet expired Lease cleanup {lease_name}: {error}"),
            }
        }
    })
    .await;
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
    let pod_api = Api::<Pod>::namespaced(client.clone(), namespace);
    let pod_items = list_paginated(
        &pod_api,
        &selector,
        Some("status.phase!=Failed,status.phase!=Succeeded"),
        POD_LIST_PAGE_SIZE,
        MAX_ACTIVE_PODS,
        &format!("replica reporting supports at most {MAX_ACTIVE_PODS} active selected Pods"),
    )
    .await?;
    let own = pod_items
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
    let name = replica_lease_name(scope, &uid);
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
    let lease_items = list_paginated(
        &api,
        &format!("{LABEL}={scope}"),
        None,
        LEASE_LIST_PAGE_SIZE,
        MAX_RETAINED_LEASES,
        "too many retained replica Leases",
    )
    .await?;
    let now = Utc::now().timestamp();
    let (peers, stale_leases) = {
        let active_pods: Vec<&Pod> = pod_items
            .iter()
            .filter(|p| {
                p.metadata.deletion_timestamp.is_none()
                    && !p
                        .status
                        .as_ref()
                        .and_then(|s| s.phase.as_deref())
                        .is_some_and(|v| v == "Failed" || v == "Succeeded")
            })
            .collect();
        let active_uids: BTreeSet<&str> = active_pods
            .iter()
            .filter_map(|p| p.metadata.uid.as_deref())
            .collect();
        let lease_by_name: std::collections::HashMap<String, &Lease> = lease_items
            .iter()
            .map(|lease| (lease.name_any(), lease))
            .collect();
        let peers: Vec<_> = active_pods
            .iter()
            .map(|pod| {
                let peer = pod.metadata.uid.as_deref().and_then(|uid| {
                    let lease = lease_by_name.get(&replica_lease_name(scope, uid))?;
                    let spec = lease.spec.as_ref()?;
                    if spec.holder_identity.as_deref() != Some(uid) {
                        return None;
                    }
                    let text = lease.annotations().get(REPORT)?;
                    if text.len() > 192 * 1024 { return None; }
                    let peer: Report = serde_json::from_str(text).ok()?;
                    if peer.pod_uid != uid { return None; }
                    Some((peer, now.checked_sub(spec.renew_time.as_ref()?.0.timestamp())?))
                });
                let ready = pod.status.as_ref().and_then(|s| s.conditions.as_ref()).is_some_and(|cs| cs.iter().any(|c| c.type_ == "Ready" && c.status == "True"));
                let state = match &peer {
                    None => "missing",
                    Some((_, age)) if !(-MAX_FUTURE_SKEW_SECONDS..=FRESH_SECONDS).contains(age) => "stale",
                    Some((p, _)) if !ready || !p.ready => "unready",
                    Some((p, _)) if p.rejected > 0 => "rejected",
                    Some((p, _)) if p.local.desired_sha256.is_empty() || p.local.desired_sha256 != p.local.observed_sha256 => "reconciling",
                    Some((p, _)) if p.active_sha256 != report.active_sha256 || p.controls_sha256 != report.controls_sha256 || p.local.desired_sha256 != report.local.desired_sha256 => "drifted",
                    Some(_) => "converged",
                };
                json!({"pod":pod.name_any(),"uid":pod.uid(),"node":pod.spec.as_ref().and_then(|s|s.node_name.as_deref()),"state":state,"heartbeat_age_seconds":peer.as_ref().map(|(_, age)| *age),"report":peer.map(|(p,_)|p)})
            }).collect();
        let stale_leases = expired_lease_candidates(&lease_items, &active_uids, &name, now);
        (peers, stale_leases)
    };
    // Bound best-effort expired Lease GC so stalled DELETEs never fail fleet convergence.
    prune_expired_leases(&api, stale_leases).await;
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
            (1..=MAX_ACTIVE_PODS).contains(&self.replicas)
                && (1..=3600).contains(&self.timeout_seconds),
            "replicas must be 1..={MAX_ACTIVE_PODS} and timeout-seconds 1..3600"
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
            for cert in crate::controls::load_ca_certs(ca_path, "admin")? {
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

    #[test]
    fn auto_activated_staged_rollout_records_local_digests_without_report_replicas_flag() {
        let shared = ready_shared(Some("a".repeat(64)));
        let fleet = State::new(false);
        fleet.begin("desired-sha".into());
        fleet.complete(None);
        let report = fleet.report(&shared, "pod-uid-1".into());
        assert_eq!(report.local.desired_sha256, "desired-sha");
        assert_eq!(report.local.observed_sha256, "desired-sha");
        assert_eq!(fleet.confirmed_replicas("active", "controls"), 1);
    }

    #[test]
    fn policy_replica_counts_require_distinct_fresh_matching_publications() {
        let peer = |uid: &str| {
            json!({
                "uid":uid, "state":"converged", "heartbeat_age_seconds":1,
                "report":{"pod_uid":uid, "ready":true, "active_sha256":"active",
                    "controls_sha256":"controls", "desired_sha256":"desired", "observed_sha256":"desired"}
            })
        };
        let mut expired = peer("expired");
        expired["heartbeat_age_seconds"] = json!(FRESH_SECONDS);
        let mut rejected = peer("rejected");
        rejected["state"] = json!("rejected");
        let mut drifted = peer("drifted");
        drifted["report"]["observed_sha256"] = json!("old");
        let mut recreated = peer("replacement");
        recreated["report"]["pod_uid"] = json!("former");
        let state = State::from_view_for_test(json!({
            "observed_at": Utc::now().timestamp() - 2,
            "replicas": [peer("a"), peer("a"), peer("b"), expired, rejected, drifted, recreated]
        }));
        state.begin("desired".into());
        state.complete(None);
        assert_eq!(state.confirmed_replicas("active", "controls"), 2);
        assert_eq!(state.confirmed_replicas("changed", "controls"), 0);
        assert_eq!(state.confirmed_replicas("active", "changed"), 0);
        state.begin("new".into());
        state.complete(None);
        assert_eq!(state.confirmed_replicas("active", "controls"), 0);
    }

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

    fn ready_shared(hash: Option<String>) -> Arc<Shared> {
        let mut snap = RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        if let Some(h) = hash {
            snap.content_hash = h;
        }
        let s = Shared::for_test(snap);
        s.finish_publication(true);
        s
    }

    fn set_view(
        shared: &Shared,
        target: Option<&Report>,
        converged: Option<bool>,
        peers: &[(&str, &str, &Report)],
    ) {
        let now = Utc::now().timestamp();
        let replicas: Vec<_> = peers
            .iter()
            .map(|(pod, state, report)| {
                json!({"pod": pod, "state": state, "heartbeat_age_seconds": 0, "report": report})
            })
            .collect();
        let mut view =
            json!({"enabled": true, "observed_at": now, "error": null, "replicas": replicas});
        if let Some(t) = target {
            view["target"] = json!(t);
        }
        if let Some(c) = converged {
            view["converged"] = json!(c);
        }
        *shared.fleet.view.lock().unwrap() = view;
    }

    fn stamp_report(report: &mut Report, active: &str, controls: &str, desired: &str) {
        report.active_sha256 = active.into();
        report.controls_sha256 = controls.into();
        report.local.desired_sha256 = desired.into();
        report.local.observed_sha256 = desired.into();
    }

    fn synced_rollout(
        shared: &Shared,
        owner: &str,
        uid: &str,
        policy: Policy,
    ) -> (Arc<crate::rollout::State>, Progress) {
        let state = shared
            .rollouts
            .get_for("HTTPRoute", owner, uid, policy.clone(), backend_map());
        let progress = Progress {
            revision: policy.revision,
            policy_hash: state.policy_hash(),
            stage: 0,
            started_at: 100,
            ..Default::default()
        };
        state
            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
            .unwrap();
        (state, progress)
    }

    #[test]
    fn failed_publication_replica_reports_unready_and_rejected_peers_cannot_promote() {
        let leader = ready_shared(None);
        let failed = ready_shared(None);
        let policy = staged_policy("rev-1", 1);
        let (rollout, progress) = synced_rollout(&leader, "default/app", "uid-1", policy.clone());
        let (failed_rollout, _) = synced_rollout(&failed, "default/app", "uid-1", policy);

        assert!(!failed_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        failed.reject_controller_publication("Gateway", &anyhow::anyhow!("invalid config"));

        let leader_report = leader.fleet.report(&leader, "pod-leader".into());
        let failed_report = failed.fleet.report(&failed, "pod-failed".into());
        assert!(leader_report.ready);
        assert!(
            !failed_report.ready,
            "replica with failed publication must report ready=false"
        );

        let mut forged_rejected = failed_report.clone();
        forged_rejected.ready = true;
        set_view(
            &leader,
            None,
            None,
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-failed", "rejected", &forged_rejected),
            ],
        );
        assert!(leader.fleet.rollout_samples(&rollout, &progress).is_none());

        set_view(
            &leader,
            None,
            None,
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-failed", "unready", &failed_report),
            ],
        );
        assert!(leader.fleet.rollout_samples(&rollout, &progress).is_none());

        failed.finish_publication(true);
        let recovered_report = failed.fleet.report(&failed, "pod-failed".into());
        assert!(recovered_report.ready);
        set_view(
            &leader,
            None,
            None,
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-failed", "converged", &recovered_report),
            ],
        );
        let combined = leader
            .fleet
            .rollout_samples(&rollout, &progress)
            .expect("converged replicas should aggregate rollout samples");
        assert_eq!(combined.count, 1);
        assert!(
            rollout
                .next_progress(progress, 101, true, Some(combined))
                .unwrap()
                .promoted
        );
    }

    #[test]
    fn rollout_sample_report_prioritizes_pending_over_promoted_and_reports_truncation() {
        let shared = ready_shared(None);
        let sync =
            |name: &str, uid: &str, rev: &str, started_at: i64, promoted: bool, paused: bool| {
                let state = shared.rollouts.get_for(
                    "HTTPRoute",
                    name,
                    uid,
                    staged_policy(rev, 1),
                    backend_map(),
                );
                let p = Progress {
                    revision: rev.into(),
                    policy_hash: state.policy_hash(),
                    stage: 0,
                    started_at,
                    promoted,
                    paused,
                    ..Default::default()
                };
                state
                    .sync_progress(Some(&serde_json::to_string(&p).unwrap()))
                    .unwrap();
                (state, p)
            };
        let mut retained = Vec::with_capacity(MAX_REPORTED_ROLLOUT_SAMPLES + 1);
        for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
            retained.push(
                sync(
                    &format!("default/a-promoted-{i:04}"),
                    &format!("uid-{i:04}"),
                    &format!("done-{i:04}"),
                    10,
                    true,
                    false,
                )
                .0,
            );
        }
        let (pending, pending_progress) = sync(
            "default/z-pending",
            "uid-z",
            "pending-new",
            50,
            false,
            false,
        );
        assert!(!pending.completed("svc-canary", false, Duration::from_millis(5), 0));
        retained.push(pending.clone());

        let report = shared.fleet.report(&shared, "pod-1".into());
        assert_eq!(report.rollout_samples_truncated, 0);
        assert_eq!(report.rollout_samples.len(), 1);
        assert!(report.rollout_samples.contains_key(&pending.sample_key()));

        set_view(&shared, None, None, &[("pod-1", "converged", &report)]);
        let samples = shared
            .fleet
            .rollout_samples(&pending, &pending_progress)
            .expect("leader must receive pending rollout samples");
        assert_eq!(samples.count, 1);
        assert!(
            pending
                .next_progress(pending_progress, 51, true, Some(samples))
                .unwrap()
                .promoted
        );

        let (paused, _) = sync(
            "default/0-paused",
            "uid-paused",
            "paused-0",
            60,
            false,
            true,
        );
        retained.push(paused.clone());
        for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
            retained.push(
                sync(
                    &format!("default/m-active-{i:04}"),
                    &format!("uid-act-{i:04}"),
                    &format!("active-{i:04}"),
                    70,
                    false,
                    false,
                )
                .0,
            );
        }
        let overflow_report = shared.fleet.report(&shared, "pod-1".into());
        assert_eq!(
            overflow_report.rollout_samples.len(),
            MAX_REPORTED_ROLLOUT_SAMPLES
        );
        assert_eq!(overflow_report.rollout_samples_truncated, 2);
        assert!(
            !overflow_report
                .rollout_samples
                .contains_key(&paused.sample_key())
        );
        drop(retained);
    }

    #[tokio::test]
    async fn fleet_summary_and_wait_succeed_when_full_fleet_exceeds_1_mib() {
        use crate::runtime::http::{Handler, Session as ServerSession};

        let expected_sha = "a".repeat(64);
        let shared = ready_shared(None);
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
        let replicas: Vec<_> = (0..20)
            .map(|i| json!({"pod": format!("rgnix-{i}"), "uid": format!("uid-{i}"), "node": format!("node-{}", i % 4), "state": "converged", "heartbeat_age_seconds": 0, "report": make_report(format!("uid-{i}"), i > 0)}))
            .collect();
        *shared.fleet.view.lock().unwrap() = json!({"enabled": true, "observed_at": now, "target": make_report("pod-0".into(), false), "converged": true, "rollout_samples_truncated": 0, "replicas": replicas});

        assert!(
            serde_json::to_vec(&shared.fleet.diagnostic())
                .unwrap()
                .len()
                > 1024 * 1024
        );
        let summary = shared.fleet.summary();
        assert!(serde_json::to_vec(&summary).unwrap().len() < 64 * 1024);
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

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("admin.token");
        std::fs::write(&token_path, "t".repeat(48)).unwrap();
        let diag_opts = crate::diagnostics::Options {
            admin_token_file: Some(token_path.clone()),
            ..Default::default()
        };
        let creds = crate::diagnostics::auth::Credentials::load(&diag_opts).unwrap();
        shared
            .controls
            .active
            .store(Arc::new(crate::controls::State {
                credentials: creds,
                tenant_policy: None,
                digest: shared.controls.active.load().digest.clone(),
                metrics: Default::default(),
            }));

        let admin = Arc::new(crate::diagnostics::Admin {
            shared: shared.clone(),
            audit: shared.audit.clone(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let admin = admin.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let admin = admin.clone();
                            async move {
                                let mut session = ServerSession::from_request(req);
                                let (parts, body) = admin.response(&mut session).await.into_parts();
                                Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                    parts,
                                    http_body_util::Full::new(bytes::Bytes::from(body)),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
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
        let (h1, h2, hc, hd) = (
            "1".repeat(64),
            "2".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
        );
        let leader = ready_shared(Some(h1.clone()));
        let drifted = ready_shared(Some(h2.clone()));
        let policy = staged_policy("rev-drift", 4);
        let (leader_rollout, progress) =
            synced_rollout(&leader, "default/app", "uid-drift", policy.clone());
        let (drifted_rollout, _) = synced_rollout(&drifted, "default/app", "uid-drift", policy);
        for _ in 0..4 {
            assert!(!drifted_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        }

        let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
        stamp_report(&mut leader_report, &h1, &hc, &hd);
        let mut drifted_report = drifted.fleet.report(&drifted, "pod-drifted".into());
        stamp_report(&mut drifted_report, &h2, &hc, &hd);

        set_view(
            &leader,
            Some(&leader_report),
            Some(false),
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-drifted", "drifted", &drifted_report),
            ],
        );
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
                .is_none()
        );

        set_view(
            &leader,
            Some(&leader_report),
            Some(true),
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-drifted", "converged", &drifted_report),
            ],
        );
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
                .is_none()
        );

        let mut reconciling_report = drifted_report.clone();
        reconciling_report.active_sha256 = h1.clone();
        set_view(
            &leader,
            Some(&leader_report),
            Some(false),
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-reconciling", "reconciling", &reconciling_report),
            ],
        );
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
                .is_none()
        );

        let mut matched_report = drifted_report;
        matched_report.active_sha256 = h1.clone();
        set_view(
            &leader,
            Some(&leader_report),
            Some(true),
            &[
                ("pod-leader", "converged", &leader_report),
                ("pod-drifted", "converged", &matched_report),
            ],
        );
        let combined = leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
            .unwrap();
        assert_eq!(combined.count, 4);
        assert!(
            leader_rollout
                .next_progress(progress, 101, true, Some(combined))
                .unwrap()
                .promoted
        );
    }

    #[test]
    fn unrelated_degraded_route_does_not_block_healthy_staged_rollout_while_publication_failure_still_blocks()
     {
        let (ha, hb, hc, hd) = (
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
        );
        let leader = ready_shared(Some(ha.clone()));
        let follower = ready_shared(Some(ha.clone()));
        for s in [&leader, &follower] {
            s.telemetry.config_degraded.set(1);
            s.fleet.begin(hd.clone());
            s.fleet
                .complete(Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into()));
        }
        let policy = staged_policy("rev-multi-tenant", 4);
        let (leader_rollout, progress) =
            synced_rollout(&leader, "qa/release", "uid-rel", policy.clone());
        let (follower_rollout, _) = synced_rollout(&follower, "qa/release", "uid-rel", policy);
        for _ in 0..4 {
            assert!(!follower_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        }

        let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
        stamp_report(&mut leader_report, &ha, &hc, &hd);
        leader_report.local.rejection = Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
        let mut follower_report = follower.fleet.report(&follower, "pod-follower".into());
        stamp_report(&mut follower_report, &ha, &hc, &hd);
        follower_report.local.rejection =
            Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
        assert!(leader_report.ready && !leader_report.publication_failed);
        assert!(follower_report.ready && !follower_report.publication_failed);

        set_view(
            &leader,
            Some(&leader_report),
            Some(false),
            &[
                ("pod-leader", "rejected", &leader_report),
                ("pod-follower", "rejected", &follower_report),
            ],
        );
        let combined = leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
            .expect("unrelated degraded route must not starve healthy rollout");
        assert_eq!(combined.count, 4);
        assert!(
            leader_rollout
                .next_progress(progress.clone(), 101, true, Some(combined))
                .unwrap()
                .promoted
        );

        let mut drifted_follower = follower_report.clone();
        drifted_follower.active_sha256 = hb;
        set_view(
            &leader,
            Some(&leader_report),
            Some(false),
            &[
                ("pod-leader", "rejected", &leader_report),
                ("pod-follower", "rejected", &drifted_follower),
            ],
        );
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
                .is_none()
        );

        let mut pub_failed_follower = follower_report;
        pub_failed_follower.publication_failed = true;
        set_view(
            &leader,
            Some(&leader_report),
            Some(false),
            &[
                ("pod-leader", "rejected", &leader_report),
                ("pod-follower", "rejected", &pub_failed_follower),
            ],
        );
        assert!(
            leader
                .fleet
                .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
                .is_none()
        );
    }

    #[test]
    fn short_rollback_window_and_backward_ntp_skew_do_not_stall_rollout_or_confirmations() {
        let ha = "a".repeat(64);
        let hc = "c".repeat(64);
        let hd = "d".repeat(64);
        let shared = ready_shared(Some(ha.clone()));
        let policy = Policy::parse(
            &json!({
                "revision": "rev-short-window",
                "backends": [
                    {"service": "stable", "weight": 90},
                    {"service": "canary", "weight": 10}
                ],
                "rollback": {
                    "fallback": "stable",
                    "min_requests": 2,
                    "error_percent": 50,
                    "window_seconds": 3
                },
                "steps": [{
                    "weights": {"stable": 50, "canary": 50},
                    "duration_seconds": 0,
                    "min_requests": 2
                }]
            })
            .to_string(),
        )
        .unwrap();
        let rollout = shared.rollouts.get_for(
            "HTTPRoute",
            "default/app",
            "uid-short",
            policy,
            backend_map(),
        );
        let progress = Progress {
            revision: "rev-short-window".into(),
            policy_hash: rollout.policy_hash(),
            stage: 0,
            started_at: 100,
            ..Default::default()
        };
        rollout
            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
            .unwrap();
        assert!(!rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
        assert!(!rollout.completed("svc-canary", false, Duration::from_millis(5), 0));

        shared.fleet.begin(hd.clone());
        shared.fleet.complete(None);
        let mut report = shared.fleet.report(&shared, "uid-pod-1".into());
        stamp_report(&mut report, &ha, &hc, &hd);

        // Heartbeat age of 8s exceeds short window_seconds (3s) but is within FRESH_SECONDS (20s),
        // and observed_at is 3s ahead due to backward NTP step (within MAX_FUTURE_SKEW_SECONDS = 5s).
        let now = Utc::now().timestamp();
        *shared.fleet.view.lock().unwrap() = json!({
            "enabled": true,
            "observed_at": now + 3,
            "converged": true,
            "error": null,
            "target": report,
            "replicas": [{
                "pod": "pod-1",
                "uid": "uid-pod-1",
                "state": "converged",
                "heartbeat_age_seconds": 8,
                "report": report,
            }]
        });

        let samples = shared
            .fleet
            .rollout_samples_for(&rollout, &progress, &ha, &hc)
            .expect(
                "short rollback.window_seconds and 3s backward NTP skew must not deadlock rollout",
            );
        assert_eq!(samples.count, 2);
        let state = State::from_view_for_test(shared.fleet.view.lock().unwrap().clone());
        state.begin(hd.clone());
        state.complete(None);
        assert_eq!(state.confirmed_replicas(&ha, &hc), 1);
        assert_eq!(state.diagnostic()["converged"], true);

        // Excessive future skew (> 5s) must still fail closed.
        state.view.lock().unwrap()["observed_at"] = json!(now + 10);
        assert_eq!(state.confirmed_replicas(&ha, &hc), 0);
        assert_eq!(state.diagnostic()["converged"], false);
        assert!(
            state
                .rollout_samples_for(&rollout, &progress, &ha, &hc)
                .is_none()
        );
    }

    #[tokio::test]
    async fn observe_filters_terminated_pods_paginates_active_pods_and_prunes_expired_leases() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let shared = ready_shared(Some("a".repeat(64)));
        shared.fleet.begin("d".repeat(64));
        shared.fleet.complete(None);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_pod_queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let deleted_leases = Arc::new(Mutex::new(Vec::<String>::new()));
        let queries_srv = seen_pod_queries.clone();
        let deletes_srv = deleted_leases.clone();
        let scope = crate::ingress::k8s::short_digest("edge/rgnix/gateway:edge/edge");
        let own_uid = "uid-pod-0";
        let own_lease_name = replica_lease_name(&scope, own_uid);
        let expired_lease_name = "rgnix-replica-deadbeefdeadbeefdeadbeefdeadbeef".to_owned();
        let own_lease_srv = own_lease_name.clone();
        let expired_lease_srv = expired_lease_name.clone();
        let scope_srv = scope.clone();

        let srv = tokio::spawn(async move {
            let now = Utc::now();
            let expired_time = (now - k8s_openapi::chrono::TimeDelta::seconds(300))
                .to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Micros, true);
            let fresh_time = now.to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Micros, true);
            let mut created_report: Option<String> = None;

            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&buf[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                expected_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + expected_len.unwrap_or(0)
                    {
                        break;
                    }
                }
                let raw_req = String::from_utf8_lossy(&buf);
                let first_line = raw_req.lines().next().unwrap_or_default().to_owned();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let body_bytes = header_end.map(|e| &buf[e..]).unwrap_or(&[]);

                let (status, resp_body) = if method == "GET"
                    && target.starts_with("/api/v1/namespaces/edge/services/rgnix")
                {
                    (
                        "200 OK",
                        json!({
                            "apiVersion": "v1",
                            "kind": "Service",
                            "metadata": {"name": "rgnix", "namespace": "edge"},
                            "spec": {"selector": {"app": "rgnix"}}
                        })
                        .to_string(),
                    )
                } else if method == "GET" && target.starts_with("/api/v1/namespaces/edge/pods") {
                    queries_srv.lock().unwrap().push(target.to_owned());
                    let make_pod = |i: usize| {
                        json!({
                            "metadata": {"name": format!("pod-{i}"), "namespace": "edge", "uid": format!("uid-pod-{i}")},
                            "spec": {"nodeName": "node-1"},
                            "status": {
                                "phase": "Running",
                                "conditions": [{"type": "Ready", "status": "True"}]
                            }
                        })
                    };
                    if target.contains("continue=page2") {
                        let items: Vec<_> = (256..260).map(make_pod).collect();
                        (
                            "200 OK",
                            json!({"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": items})
                                .to_string(),
                        )
                    } else {
                        let items: Vec<_> = (0..256).map(make_pod).collect();
                        (
                            "200 OK",
                            json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"continue": "page2"}, "items": items})
                                .to_string(),
                        )
                    }
                } else if method == "GET" && target.contains(&format!("/leases/{own_lease_srv}")) {
                    (
                        "404 Not Found",
                        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404}).to_string(),
                    )
                } else if method == "POST"
                    && target.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases")
                {
                    let lease_val: Value = serde_json::from_slice(body_bytes).unwrap();
                    created_report = lease_val["metadata"]["annotations"][REPORT]
                        .as_str()
                        .map(str::to_owned);
                    ("201 Created", lease_val.to_string())
                } else if method == "GET"
                    && target.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases")
                {
                    (
                        "200 OK",
                        json!({
                            "apiVersion": "coordination.k8s.io/v1",
                            "kind": "LeaseList",
                            "metadata": {},
                            "items": [
                                {
                                    "metadata": {
                                        "name": own_lease_srv,
                                        "namespace": "edge",
                                        "uid": "lease-own",
                                        "resourceVersion": "10",
                                        "labels": {LABEL: scope_srv},
                                        "annotations": {REPORT: created_report.clone().unwrap_or_default()}
                                    },
                                    "spec": {
                                        "holderIdentity": own_uid,
                                        "renewTime": fresh_time,
                                        "leaseDurationSeconds": 20
                                    }
                                },
                                {
                                    "metadata": {
                                        "name": expired_lease_srv,
                                        "namespace": "edge",
                                        "uid": "lease-expired",
                                        "resourceVersion": "11",
                                        "labels": {LABEL: scope_srv}
                                    },
                                    "spec": {
                                        "holderIdentity": "uid-gone-pod",
                                        "renewTime": expired_time,
                                        "leaseDurationSeconds": 20
                                    }
                                }
                            ]
                        })
                        .to_string(),
                    )
                } else if method == "DELETE" && target.contains("/leases/") {
                    let name = target
                        .split("/leases/")
                        .nth(1)
                        .unwrap_or("")
                        .split('?')
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    deletes_srv.lock().unwrap().push(name);
                    (
                        "200 OK",
                        json!({"kind": "Status", "apiVersion": "v1", "status": "Success"})
                            .to_string(),
                    )
                } else {
                    (
                        "404 Not Found",
                        json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404}).to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = kube::Client::try_from(config).unwrap();
        let observed = observe(&shared, &client, "edge", "rgnix", "pod-0", &scope)
            .await
            .expect("observe should paginate >256 active pods and succeed");
        assert_eq!(observed["replicas"].as_array().unwrap().len(), 260);
        let queries = seen_pod_queries.lock().unwrap();
        assert_eq!(
            queries.len(),
            2,
            "expected 2 paginated Pod list pages: {queries:?}"
        );
        assert!(
            queries.iter().all(|q| q.contains("fieldSelector=")
                && q.contains("Failed")
                && q.contains("Succeeded")),
            "expected phase fieldSelector on every Pod list call: {queries:?}"
        );
        assert_eq!(
            *deleted_leases.lock().unwrap(),
            vec![expired_lease_name],
            "expected expired orphan Lease to be pruned"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn prune_expired_leases_bounds_stalled_delete_without_failing_caller() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Server intentionally stalls every Lease DELETE for 15s (exceeding the 2s prune cap).
        let srv = tokio::spawn(async move {
            while let Ok((_stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                });
            }
        });
        let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = kube::Client::try_from(config).unwrap();
        let api: Api<Lease> = Api::namespaced(client, "edge");
        let stale = Lease {
            metadata: ObjectMeta {
                name: Some("rgnix-replica-deadbeef".into()),
                namespace: Some("edge".into()),
                ..Default::default()
            },
            spec: Some(LeaseSpec {
                holder_identity: Some("gone-uid".into()),
                renew_time: Some(MicroTime(
                    Utc::now() - k8s_openapi::chrono::TimeDelta::seconds(300),
                )),
                lease_duration_seconds: Some(20),
                ..Default::default()
            }),
        };
        let candidates = expired_lease_candidates(
            &[stale],
            &BTreeSet::new(),
            "rgnix-replica-own",
            Utc::now().timestamp(),
        );
        assert_eq!(candidates.len(), 1);
        let started = std::time::Instant::now();
        prune_expired_leases(&api, candidates).await;
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "stalled Lease DELETE must be bounded by timeout, took {:?}",
            started.elapsed()
        );
        srv.abort();
    }
}
