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
const DEFAULT_FRESH_SECONDS: i64 = 20;
#[cfg(test)]
const FRESH_SECONDS: i64 = DEFAULT_FRESH_SECONDS;
const DEFAULT_MAX_FUTURE_SKEW_SECONDS: i64 = 5;
const MAX_REPORTED_ROLLOUT_SAMPLES: usize = 1024;
const POD_LIST_PAGE_SIZE: u32 = 256;
const MAX_ACTIVE_PODS: usize = 2048;
const LEASE_LIST_PAGE_SIZE: u32 = 512;
const MAX_RETAINED_LEASES: usize = 4096;
const MAX_LEASE_PRUNES_PER_TICK: usize = 64;

fn fleet_fresh_seconds() -> i64 {
    crate::runtime::env_parse_clamped("RGNIX_FLEET_FRESH_SECS", DEFAULT_FRESH_SECONDS, 5, 300)
}

fn fleet_max_skew_seconds() -> i64 {
    crate::runtime::env_parse_clamped(
        "RGNIX_FLEET_MAX_SKEW_SECS",
        DEFAULT_MAX_FUTURE_SKEW_SECONDS,
        1,
        60,
    )
}

fn fleet_poll_interval() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_FLEET_POLL_SECS",
        5u64,
        1,
        60,
    ))
}

fn fleet_observe_timeout() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_FLEET_TIMEOUT_SECS",
        8u64,
        2,
        120,
    ))
}

fn fleet_lease_prune_after_seconds() -> i64 {
    fleet_fresh_seconds().saturating_mul(3)
}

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
        let freshness = fleet_fresh_seconds();
        let max_skew = fleet_max_skew_seconds();
        if !(-max_skew..=freshness).contains(&age) || !view["error"].is_null() {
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
            if !(-max_skew..=freshness).contains(&heartbeat_age)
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
            if sample.errors > sample.count || sample.slow > sample.count {
                return None;
            }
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
        let fresh = fleet_fresh_seconds();
        let max_skew = fleet_max_skew_seconds();
        if desired.is_empty()
            || active.is_empty()
            || !view["error"].is_null()
            || !(-max_skew..=fresh).contains(&age)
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
                    .is_some_and(|v| (-max_skew..=fresh).contains(&v))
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
        let age = Utc::now()
            .timestamp()
            .saturating_sub(value["observed_at"].as_i64().unwrap_or(0));
        value["observation_age_seconds"] = json!(age.max(0));
        if !(-fleet_max_skew_seconds()..=fleet_fresh_seconds()).contains(&age) {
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

fn write_cleaned_value(value: &Value, out: &mut impl std::io::Write) -> Result<()> {
    match value {
        Value::Object(object) => {
            let has_metadata = object.contains_key("metadata");
            out.write_all(b"{")?;
            let mut first = true;
            for (k, v) in object {
                if has_metadata && k == "status" {
                    continue;
                }
                if !first {
                    out.write_all(b",")?;
                }
                first = false;
                serde_json::to_writer(&mut *out, k)?;
                out.write_all(b":")?;
                if has_metadata
                    && k == "metadata"
                    && let Value::Object(meta) = v
                {
                    write_cleaned_metadata(meta, out)?;
                } else {
                    write_cleaned_value(v, out)?;
                }
            }
            out.write_all(b"}")?;
            Ok(())
        }
        Value::Array(values) => {
            out.write_all(b"[")?;
            for (i, v) in values.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")?;
                }
                write_cleaned_value(v, out)?;
            }
            out.write_all(b"]")?;
            Ok(())
        }
        _ => {
            serde_json::to_writer(&mut *out, value)?;
            Ok(())
        }
    }
}

fn write_cleaned_metadata(
    meta: &serde_json::Map<String, Value>,
    out: &mut impl std::io::Write,
) -> Result<()> {
    out.write_all(b"{")?;
    let mut first = true;
    for (k, v) in meta {
        if matches!(k.as_str(), "resourceVersion" | "managedFields") {
            continue;
        }
        if !first {
            out.write_all(b",")?;
        }
        first = false;
        serde_json::to_writer(&mut *out, k)?;
        out.write_all(b":")?;
        write_cleaned_value(v, out)?;
    }
    out.write_all(b"}")?;
    Ok(())
}

/// Streams a `kube::core::DynamicObject` directly into `out` in canonical cleaned JSON order
/// without cloning `object.data` (producing bit-for-bit identical output to `to_value + clean`).
fn write_cleaned_dynamic_object(
    object: &kube::core::DynamicObject,
    out: &mut impl std::io::Write,
) -> Result<()> {
    let meta = serde_json::to_value(&object.metadata)?;
    enum Field<'a> {
        Str(&'a str),
        Meta(&'a Value),
        Val(&'a Value),
    }
    let mut fields: BTreeMap<&str, Field<'_>> = BTreeMap::new();
    if let Some(types) = &object.types {
        fields.insert("apiVersion", Field::Str(&types.api_version));
        fields.insert("kind", Field::Str(&types.kind));
    }
    fields.insert("metadata", Field::Meta(&meta));
    if let Value::Object(map) = &object.data {
        for (k, v) in map {
            if k == "status" {
                continue;
            }
            if k == "metadata" {
                fields.insert(k.as_str(), Field::Meta(v));
            } else {
                fields.insert(k.as_str(), Field::Val(v));
            }
        }
    }
    out.write_all(b"{")?;
    let mut first = true;
    for (k, field) in fields {
        if !first {
            out.write_all(b",")?;
        }
        first = false;
        serde_json::to_writer(&mut *out, k)?;
        out.write_all(b":")?;
        match field {
            Field::Str(s) => serde_json::to_writer(&mut *out, s)?,
            Field::Meta(Value::Object(m)) => write_cleaned_metadata(m, out)?,
            Field::Meta(other) => write_cleaned_value(other, out)?,
            Field::Val(v) => write_cleaned_value(v, out)?,
        }
    }
    out.write_all(b"}")?;
    Ok(())
}

pub(crate) fn source_digest<T: Serialize>(source: &T, controls: &str) -> Result<String> {
    let value = serde_json::to_value(source)?;
    crate::model::sha256_json_stream(|out| {
        use std::io::Write;
        out.write_all(b"[")?;
        write_cleaned_value(&value, out)?;
        out.write_all(b",")?;
        serde_json::to_writer(&mut *out, controls)?;
        out.write_all(b"]")?;
        Ok(())
    })
}

/// Zero-cluster-DOM streaming digest for Gateway `Resources`, bit-for-bit identical to
/// `source_digest(&resources, controls)` while keeping peak allocation O(1 object).
pub(crate) fn source_digest_gateway(
    resources: &crate::gateway::controller::Resources,
    controls: &str,
) -> Result<String> {
    crate::model::sha256_json_stream(|out| {
        use std::io::Write;
        out.write_all(b"[{")?;
        for (idx, (kind, items)) in resources.into_iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")?;
            }
            serde_json::to_writer(&mut *out, kind)?;
            out.write_all(b":[")?;
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")?;
                }
                write_cleaned_dynamic_object(item, out)?;
            }
            out.write_all(b"]")?;
        }
        out.write_all(b"},")?;
        serde_json::to_writer(&mut *out, controls)?;
        out.write_all(b"]")?;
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
        let mut ticker = tokio::time::interval(fleet_poll_interval());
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
                fleet_observe_timeout(),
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
                    .is_none_or(|t| {
                        now.saturating_sub(t.0.timestamp()) > fleet_lease_prune_after_seconds()
                    })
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
            lease_duration_seconds: Some(fleet_fresh_seconds() as i32),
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
                let fresh = fleet_fresh_seconds();
                let max_skew = fleet_max_skew_seconds();
                let state = match &peer {
                    None => "missing",
                    Some((_, age)) if !(-max_skew..=fresh).contains(age) => "stale",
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
    pub fn wait_value(self) -> Result<Value> {
        ensure!(
            self.expected_sha256.len() == 64
                && self.expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "expected-sha256 requires 64 hexadecimal digits"
        );
        ensure!(
            (1..=MAX_ACTIVE_PODS).contains(&self.replicas)
                && (1..=3600).contains(&self.timeout_seconds),
            "replicas must be 1..={MAX_ACTIVE_PODS} and timeout-seconds 1..=3600"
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
        let token_bytes = crate::controls::read_bounded(&self.token_file, 4098)?;
        let token = std::str::from_utf8(&token_bytes)?.trim().to_owned();
        ensure!(
            (32..=4096).contains(&token.len()),
            "invalid admin token length"
        );
        let ca_file = self.ca_file.clone();
        let expected_sha256 = self.expected_sha256.to_ascii_lowercase();
        let replicas = self.replicas;
        let timeout_seconds = self.timeout_seconds;
        let exec = move || -> Result<Value> {
            crate::tls_policy::init_crypto_provider();
            let req_timeout = Duration::from_secs(crate::runtime::env_parse_clamped(
                "RGNIX_FLEET_WAIT_TIMEOUT_SECS",
                5u64,
                1,
                120,
            ));
            let max_bytes = crate::runtime::env_parse_clamped(
                "RGNIX_FLEET_WAIT_MAX_BYTES",
                4usize * 1024 * 1024,
                64 * 1024,
                32 * 1024 * 1024,
            );
            let poll_ms =
                crate::runtime::env_parse_clamped("RGNIX_FLEET_WAIT_POLL_MS", 500u64, 50, 10_000);
            let mut builder = crate::http_client::blocking::Client::builder()
                .no_proxy()
                .redirect(crate::http_client::redirect::Policy::none())
                .timeout(req_timeout);
            if let Some(ca_path) = &ca_file {
                for cert in crate::controls::load_ca_certs(ca_path, "admin")? {
                    builder = builder.add_root_certificate(cert);
                }
            }
            let client = builder.build()?;
            let deadline = std::time::Instant::now()
                .checked_add(Duration::from_secs(timeout_seconds))
                .ok_or_else(|| anyhow::anyhow!("wait timeout overflow"))?;
            loop {
                let response = client.get(url.clone()).bearer_auth(&token).send()?;
                ensure!(
                    response.status().is_success(),
                    "replica status returned HTTP {}",
                    response.status()
                );
                use std::io::Read;
                let mut data = vec![];
                response.take(max_bytes as u64 + 1).read_to_end(&mut data)?;
                ensure!(
                    data.len() <= max_bytes,
                    "replica response exceeds {} bytes",
                    max_bytes
                );
                let value: Value = serde_json::from_slice(&data)?;
                if value["converged"] == true
                    && value["target"]["active_sha256"] == expected_sha256
                    && value["replicas"]
                        .as_array()
                        .is_some_and(|p| p.len() >= replicas)
                {
                    return Ok(value);
                }
                ensure!(
                    std::time::Instant::now() < deadline,
                    "publication did not converge before timeout: {}",
                    value
                );
                std::thread::sleep(Duration::from_millis(poll_ms));
            }
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|s| {
                s.spawn(exec)
                    .join()
                    .map_err(|_| anyhow::anyhow!("fleet wait thread panicked"))?
            })
        } else {
            exec()
        }
    }

    pub fn run(self) -> Result<()> {
        let value = self.wait_value()?;
        println!("{}", serde_json::to_string_pretty(&value)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
