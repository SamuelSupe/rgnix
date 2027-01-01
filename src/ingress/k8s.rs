//! Shared Kubernetes controller primitives for Ingress and Gateway modes:
//! checkpoint ConfigMap CAS/pruning, Lease leader election, and preflight response framing.

use crate::{model::RuntimeSnapshot, runtime::Shared, telemetry::Telemetry};
use anyhow::{Context, Result, ensure};
use k8s_openapi::{
    ByteString,
    api::{
        coordination::v1::{Lease, LeaseSpec},
        core::v1::ConfigMap,
    },
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    chrono::{TimeDelta, Utc},
};
use kube::{
    Api, Client, ResourceExt,
    api::{DeleteParams, ListParams, PostParams, Preconditions},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

pub(crate) const CHECKPOINT_DATA: &str = "accepted.json";
pub(crate) const CHECKPOINT_BINARY_DATA: &str = "accepted.json.gz";
pub(crate) const CHECKPOINT_WASM_GZ: &str = "plugin.wasm.gz";
pub(crate) const CHECKPOINT_WASM_RAW: &str = "plugin.wasm";
/// Safe raw payload ceiling for checkpoint ConfigMaps (leaving headroom under K8s 1 MiB limit).
pub(crate) const CHECKPOINT_MAX_BYTES: usize = 960 * 1024;
pub(crate) const CHECKPOINT_MAX_DECOMPRESSED_JSON_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const CHECKPOINT_MAX_DECOMPRESSED_WASM_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn k8s_api_timeout() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_K8S_API_TIMEOUT_SECS",
        5u64,
        1,
        120,
    ))
}

pub(crate) fn lease_duration_secs() -> i32 {
    crate::runtime::env_parse_clamped("RGNIX_LEASE_DURATION_SECS", 30i32, 5, 300)
}

pub(crate) fn lease_renew_interval() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_LEASE_RENEW_SECS",
        10u64,
        1,
        120,
    ))
}

pub(crate) fn status_concurrency() -> usize {
    crate::runtime::env_parse_clamped("RGNIX_STATUS_CONCURRENCY", 8usize, 1, 64)
}

pub(crate) fn checkpoint_sync_period() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_CHECKPOINT_SYNC_SECS",
        15u64,
        2,
        600,
    ))
}

pub(crate) fn gzip_bytes(input: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(input)?;
    Ok(encoder.finish()?)
}

pub(crate) fn gunzip_bounded(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let decoder = flate2::read::GzDecoder::new(input);
    let mut out = Vec::new();
    decoder.take(limit as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= limit, "decompressed checkpoint exceeds limit");
    Ok(out)
}

pub(crate) fn encode_checkpoint_binary_data(
    metadata_json: &[u8],
    wasm_bytes: Option<&[u8]>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    out.insert(CHECKPOINT_BINARY_DATA.into(), gzip_bytes(metadata_json)?);
    if let Some(wasm) = wasm_bytes {
        let compressed = gzip_bytes(wasm)?;
        if compressed.len() < wasm.len() {
            out.insert(CHECKPOINT_WASM_GZ.into(), compressed);
        } else {
            out.insert(CHECKPOINT_WASM_RAW.into(), wasm.to_vec());
        }
    }
    let total: usize = out.values().map(Vec::len).sum();
    ensure!(
        total <= CHECKPOINT_MAX_BYTES,
        "checkpoint exceeds {} KiB compressed ConfigMap limit ({} bytes)",
        CHECKPOINT_MAX_BYTES / 1024,
        total
    );
    Ok(out)
}

pub(crate) fn encode_accepted_binary_data<T: Clone + serde::Serialize>(
    accepted: &T,
    format: crate::script::PluginFormat,
    source_b64: &str,
    clear_b64: impl FnOnce(&mut T),
) -> Result<BTreeMap<String, Vec<u8>>> {
    if format.is_wasm() && !source_b64.is_empty() {
        let wasm = crate::script::decode_base64(source_b64)?;
        let mut meta = accepted.clone();
        clear_b64(&mut meta);
        let meta_json = serde_json::to_vec(&meta)?;
        encode_checkpoint_binary_data(&meta_json, Some(&wasm))
    } else {
        let meta_json = serde_json::to_vec(accepted)?;
        encode_checkpoint_binary_data(&meta_json, None)
    }
}

fn decode_checkpoint_parts<T: serde::de::DeserializeOwned>(
    binary_total: usize,
    meta_gz: Option<&[u8]>,
    wasm_gz: Option<&[u8]>,
    wasm_raw: Option<&[u8]>,
    legacy_json: Option<&str>,
    attach_wasm: impl FnOnce(&mut T, Vec<u8>),
) -> Option<T> {
    if let Some(meta_gz) = meta_gz {
        if binary_total > 1024 * 1024 {
            return None;
        }
        let meta_bytes = gunzip_bounded(meta_gz, CHECKPOINT_MAX_DECOMPRESSED_JSON_BYTES).ok()?;
        let mut accepted: T = serde_json::from_slice(&meta_bytes).ok()?;
        if let Some(wasm_gz) = wasm_gz {
            let wasm = gunzip_bounded(wasm_gz, CHECKPOINT_MAX_DECOMPRESSED_WASM_BYTES).ok()?;
            attach_wasm(&mut accepted, wasm);
        } else if let Some(wasm_raw) = wasm_raw {
            if wasm_raw.len() > CHECKPOINT_MAX_DECOMPRESSED_WASM_BYTES {
                return None;
            }
            attach_wasm(&mut accepted, wasm_raw.to_vec());
        }
        return Some(accepted);
    }
    let raw = legacy_json?;
    if raw.len() > CHECKPOINT_MAX_BYTES {
        return None;
    }
    serde_json::from_str(raw).ok()
}

pub(crate) fn decode_checkpoint_from_configmap<T: serde::de::DeserializeOwned>(
    map: &ConfigMap,
    attach_wasm: impl FnOnce(&mut T, Vec<u8>),
) -> Option<T> {
    if let Some(bin) = map.binary_data.as_ref()
        && let Some(meta_gz) = bin.get(CHECKPOINT_BINARY_DATA)
    {
        let total: usize = bin.values().map(|v| v.0.len()).sum();
        return decode_checkpoint_parts(
            total,
            Some(&meta_gz.0),
            bin.get(CHECKPOINT_WASM_GZ).map(|v| v.0.as_slice()),
            bin.get(CHECKPOINT_WASM_RAW).map(|v| v.0.as_slice()),
            None,
            attach_wasm,
        );
    }
    decode_checkpoint_parts(
        0,
        None,
        None,
        None,
        map.data
            .as_ref()
            .and_then(|d| d.get(CHECKPOINT_DATA))
            .map(String::as_str),
        attach_wasm,
    )
}

pub(crate) fn decode_checkpoint_from_dynamic<T: serde::de::DeserializeOwned>(
    map: &kube::core::DynamicObject,
    attach_wasm: impl FnOnce(&mut T, Vec<u8>),
) -> Option<T> {
    if let Some(bin) = map.data.get("binaryData").and_then(Value::as_object)
        && let Some(meta_b64) = bin.get(CHECKPOINT_BINARY_DATA).and_then(Value::as_str)
    {
        // Reject oversized binaryData maps upfront before decoding or gunzipping any payload.
        let mut total = 0usize;
        for v in bin.values() {
            let encoded = v.as_str()?;
            total = total.saturating_add(encoded.len().div_ceil(4).saturating_mul(3));
            if total > 1024 * 1024 + 4096 {
                return None;
            }
        }
        let meta_gz = crate::script::decode_base64(meta_b64).ok()?;
        let wasm_gz = bin
            .get(CHECKPOINT_WASM_GZ)
            .and_then(Value::as_str)
            .map(crate::script::decode_base64)
            .transpose()
            .ok()?;
        let wasm_raw_decoded = bin
            .get(CHECKPOINT_WASM_RAW)
            .and_then(Value::as_str)
            .map(crate::script::decode_base64)
            .transpose()
            .ok()?;
        let mut exact_total = meta_gz
            .len()
            .saturating_add(wasm_gz.as_ref().map_or(0, Vec::len))
            .saturating_add(wasm_raw_decoded.as_ref().map_or(0, Vec::len));
        for (k, v) in bin {
            if !matches!(
                k.as_str(),
                CHECKPOINT_BINARY_DATA | CHECKPOINT_WASM_GZ | CHECKPOINT_WASM_RAW
            ) {
                let extra = crate::script::decode_base64(v.as_str()?).ok()?;
                exact_total = exact_total.saturating_add(extra.len());
            }
        }
        let wasm_raw = if wasm_gz.is_none() {
            wasm_raw_decoded
        } else {
            None
        };
        return decode_checkpoint_parts(
            exact_total,
            Some(&meta_gz),
            wasm_gz.as_deref(),
            wasm_raw.as_deref(),
            None,
            attach_wasm,
        );
    }
    decode_checkpoint_parts(
        0,
        None,
        None,
        None,
        map.data["data"][CHECKPOINT_DATA].as_str(),
        attach_wasm,
    )
}

#[derive(Clone)]
pub(crate) struct CheckpointScope {
    pub kind_label: &'static str,
    pub label_key: &'static str,
    pub label_value: String,
    pub name_prefix: &'static str,
}

pub(crate) struct CheckpointConfigMapOps<KFn, WFn, PFn> {
    pub key_for: KFn,
    pub write_one: WFn,
    pub prune_one: PFn,
}

struct KeyedSyncTiming {
    kind_label: &'static str,
    concurrency: usize,
    op_timeout: Duration,
    period: Duration,
}

struct KeyedSyncOps<LFn, KFn, WFn, PFn> {
    list_existing: LFn,
    key_for: KFn,
    write_one: WFn,
    prune_one: PFn,
}

enum InFlightOp<A> {
    Write(A),
    Prune,
}

struct KeyedSyncState<A, E> {
    in_flight: HashMap<String, InFlightOp<A>>,
    stale_after_flight: HashSet<String>,
    pending_writes: BTreeMap<String, (A, Option<E>)>,
    pending_prunes: BTreeMap<String, E>,
    failed_keys: HashSet<String>,
    list_healthy: bool,
    tasks: tokio::task::JoinSet<(String, &'static str, Result<()>)>,
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl<A, E> KeyedSyncState<A, E>
where
    A: Clone + PartialEq + Send + 'static,
    E: Send + 'static,
{
    fn new(concurrency: usize) -> Self {
        Self {
            in_flight: HashMap::new(),
            stale_after_flight: HashSet::new(),
            pending_writes: BTreeMap::new(),
            pending_prunes: BTreeMap::new(),
            failed_keys: HashSet::new(),
            list_healthy: true,
            tasks: tokio::task::JoinSet::new(),
            semaphore: Arc::new(tokio::sync::Semaphore::new(concurrency.max(1))),
        }
    }

    fn update_health(&self, shared: &Shared) {
        shared
            .telemetry
            .checkpoint_healthy
            .set(i64::from(self.list_healthy && self.failed_keys.is_empty()));
    }

    fn reconcile_snapshot<KFn>(
        &mut self,
        current: BTreeMap<String, A>,
        mut existing: BTreeMap<String, E>,
        key_for: &KFn,
        shared: &Shared,
    ) where
        KFn: Fn(&A) -> String,
    {
        self.list_healthy = true;
        self.pending_writes.clear();
        self.pending_prunes.clear();
        let mut desired_keys = HashSet::with_capacity(current.len());
        for accepted in current.into_values() {
            let key = key_for(&accepted);
            desired_keys.insert(key.clone());
            let previous = existing.remove(&key);
            match self.in_flight.get(&key) {
                Some(InFlightOp::Write(active)) if *active == accepted => {}
                Some(_) => {
                    self.stale_after_flight.insert(key);
                }
                None => {
                    self.pending_writes.insert(key, (accepted, previous));
                }
            }
        }
        for (key, map) in existing {
            match self.in_flight.get(&key) {
                Some(InFlightOp::Prune) => {}
                Some(_) => {
                    self.stale_after_flight.insert(key);
                }
                None => {
                    self.pending_prunes.insert(key, map);
                }
            }
        }
        for (key, op) in &self.in_flight {
            if matches!(op, InFlightOp::Write(_)) && !desired_keys.contains(key) {
                self.stale_after_flight.insert(key.clone());
            }
        }
        self.failed_keys.retain(|key| {
            desired_keys.contains(key)
                || self.pending_writes.contains_key(key)
                || self.pending_prunes.contains_key(key)
                || self.in_flight.contains_key(key)
        });
        self.update_health(shared);
    }

    fn drain_pending<WFn, WFut, PFn, PFut>(
        &mut self,
        op_timeout: Duration,
        write_one: &WFn,
        prune_one: &PFn,
    ) where
        WFn: Fn(A, Option<E>) -> WFut,
        WFut: std::future::Future<Output = Result<()>> + Send + 'static,
        PFn: Fn(E) -> PFut,
        PFut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        loop {
            if self.pending_writes.is_empty() && self.pending_prunes.is_empty() {
                break;
            }
            let Ok(permit) = self.semaphore.clone().try_acquire_owned() else {
                break;
            };
            // Prioritize writes before prunes, and healthy/new keys before previously failed keys
            // so stalled or persistently failing tenants cannot starve healthy publications.
            if let Some(key) = self
                .pending_writes
                .keys()
                .find(|k| !self.failed_keys.contains(*k))
                .or_else(|| self.pending_writes.keys().next())
                .cloned()
            {
                let (accepted, previous) = self.pending_writes.remove(&key).unwrap();
                if self.in_flight.contains_key(&key) {
                    drop(permit);
                    continue;
                }
                self.in_flight
                    .insert(key.clone(), InFlightOp::Write(accepted.clone()));
                let fut = write_one(accepted, previous);
                self.tasks.spawn(async move {
                    let _permit = permit;
                    let res = tokio::time::timeout(op_timeout, fut)
                        .await
                        .context("checkpoint write timed out")
                        .and_then(|r| r);
                    (key, "write", res)
                });
            } else if let Some(key) = self
                .pending_prunes
                .keys()
                .find(|k| !self.failed_keys.contains(*k))
                .or_else(|| self.pending_prunes.keys().next())
                .cloned()
            {
                let map = self.pending_prunes.remove(&key).unwrap();
                if self.in_flight.contains_key(&key) {
                    drop(permit);
                    continue;
                }
                self.in_flight.insert(key.clone(), InFlightOp::Prune);
                let fut = prune_one(map);
                self.tasks.spawn(async move {
                    let _permit = permit;
                    let res = tokio::time::timeout(op_timeout, fut)
                        .await
                        .context("checkpoint cleanup timed out")
                        .and_then(|r| r);
                    (key, "cleanup", res)
                });
            }
        }
    }
}

pub(crate) async fn run_checkpoint_configmap_sync<A, KFn, WFn, WFut, PFn, PFut>(
    api: Api<ConfigMap>,
    scope: CheckpointScope,
    desired: tokio::sync::watch::Receiver<BTreeMap<String, A>>,
    shared: Arc<Shared>,
    shutdown: crate::runtime::ShutdownWatch,
    ops: CheckpointConfigMapOps<KFn, WFn, PFn>,
) where
    A: Clone + PartialEq + Send + 'static,
    KFn: Fn(&A) -> String,
    WFn: Fn(A, Option<ConfigMap>) -> WFut,
    WFut: std::future::Future<Output = Result<()>> + Send + 'static,
    PFn: Fn(ConfigMap) -> PFut,
    PFut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let timing = KeyedSyncTiming {
        kind_label: scope.kind_label,
        concurrency: status_concurrency(),
        op_timeout: k8s_api_timeout(),
        period: checkpoint_sync_period(),
    };
    let label_selector = format!("{}={}", scope.label_key, scope.label_value);
    run_keyed_checkpoint_sync(
        timing,
        desired,
        shared,
        shutdown,
        KeyedSyncOps {
            list_existing: move || {
                let api = api.clone();
                let label_selector = label_selector.clone();
                let label_key = scope.label_key;
                let label_value = scope.label_value.clone();
                let name_prefix = scope.name_prefix;
                async move {
                    let existing = api
                        .list(&ListParams::default().labels(&label_selector))
                        .await?;
                    Ok(existing
                        .into_iter()
                        .filter(|map| {
                            map.labels().get(label_key).map(String::as_str)
                                == Some(label_value.as_str())
                                && map.name_any().starts_with(name_prefix)
                        })
                        .map(|map| (map.name_any(), map))
                        .collect())
                }
            },
            key_for: ops.key_for,
            write_one: ops.write_one,
            prune_one: ops.prune_one,
        },
    )
    .await;
}

async fn run_keyed_checkpoint_sync<A, E, LFn, LFut, KFn, WFn, WFut, PFn, PFut>(
    timing: KeyedSyncTiming,
    mut desired: tokio::sync::watch::Receiver<BTreeMap<String, A>>,
    shared: Arc<Shared>,
    mut shutdown: crate::runtime::ShutdownWatch,
    ops: KeyedSyncOps<LFn, KFn, WFn, PFn>,
) where
    A: Clone + PartialEq + Send + 'static,
    E: Send + 'static,
    LFn: Fn() -> LFut,
    LFut: std::future::Future<Output = Result<BTreeMap<String, E>>> + Send,
    KFn: Fn(&A) -> String,
    WFn: Fn(A, Option<E>) -> WFut,
    WFut: std::future::Future<Output = Result<()>> + Send + 'static,
    PFn: Fn(E) -> PFut,
    PFut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    // Wait for a complete initial reconciliation before persisting or pruning checkpoints
    // so an empty startup watch value can never prune valid recovery ConfigMaps.
    tokio::select! {
        _ = shutdown.changed() => return,
        r = desired.changed() => if r.is_err() { return; },
    }
    let mut tick =
        tokio::time::interval_at(tokio::time::Instant::now() + timing.period, timing.period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut state = KeyedSyncState::<A, E>::new(timing.concurrency);
    let mut sync_pending = true;
    loop {
        if sync_pending {
            sync_pending = false;
            let current = desired.borrow_and_update().clone();
            let listed = tokio::select! {
                _ = shutdown.changed() => break,
                r = tokio::time::timeout(timing.op_timeout, (ops.list_existing)()) => r,
            };
            match listed {
                Ok(Ok(existing)) => {
                    state.reconcile_snapshot(current, existing, &ops.key_for, &shared);
                    state.drain_pending(timing.op_timeout, &ops.write_one, &ops.prune_one);
                }
                Ok(Err(error)) => {
                    state.list_healthy = false;
                    shared.telemetry.checkpoint_healthy.set(0);
                    shared.telemetry.checkpoint_errors.inc();
                    log::warn!("{} checkpoint: {error:#}", timing.kind_label);
                }
                Err(_) => {
                    state.list_healthy = false;
                    shared.telemetry.checkpoint_healthy.set(0);
                    shared.telemetry.checkpoint_errors.inc();
                    log::warn!(
                        "{} checkpoint: listing {} checkpoints timed out",
                        timing.kind_label,
                        timing.kind_label
                    );
                }
            }
            if desired.has_changed().unwrap_or(false) {
                sync_pending = true;
                continue;
            }
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(joined) = state.tasks.join_next(), if !state.tasks.is_empty() => {
                match joined {
                    Ok((key, op_label, result)) => {
                        state.in_flight.remove(&key);
                        match result {
                            Ok(()) => {
                                state.failed_keys.remove(&key);
                            }
                            Err(error) => {
                                state.failed_keys.insert(key.clone());
                                shared.telemetry.checkpoint_errors.inc();
                                log::warn!(
                                    "{} checkpoint {op_label} {key}: {error:#}",
                                    timing.kind_label
                                );
                            }
                        }
                        state.update_health(&shared);
                        if state.stale_after_flight.remove(&key) {
                            sync_pending = true;
                        }
                        state.drain_pending(timing.op_timeout, &ops.write_one, &ops.prune_one);
                    }
                    Err(join_err) => {
                        shared.telemetry.checkpoint_healthy.set(0);
                        shared.telemetry.checkpoint_errors.inc();
                        log::warn!("{} checkpoint worker failed: {join_err}", timing.kind_label);
                    }
                }
            }
            r = desired.changed() => {
                if r.is_err() {
                    break;
                }
                sync_pending = true;
            }
            _ = tick.tick() => {
                sync_pending = true;
            }
        }
    }
    state.tasks.abort_all();
}

pub(crate) fn checkpoint_binary_data_matches(
    previous: Option<&ConfigMap>,
    desired: &BTreeMap<String, Vec<u8>>,
) -> bool {
    let Some(prev) = previous else {
        return false;
    };
    if prev.data.as_ref().is_some_and(|d| !d.is_empty()) {
        return false;
    }
    let Some(prev_bin) = prev.binary_data.as_ref() else {
        return false;
    };
    prev_bin.len() == desired.len()
        && desired
            .iter()
            .all(|(k, v)| prev_bin.get(k).is_some_and(|actual| actual.0 == *v))
}

pub(crate) async fn upsert_checkpoint_configmap(
    api: &Api<ConfigMap>,
    key: &str,
    namespace: Option<&str>,
    label_key: &str,
    label_value: &str,
    binary_data: BTreeMap<String, Vec<u8>>,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let replacing = previous.is_some();
    let mut map = previous.unwrap_or_default();
    map.metadata.name = Some(key.into());
    if let Some(ns) = namespace {
        map.metadata.namespace = Some(ns.into());
    }
    map.metadata.labels = Some(BTreeMap::from([(label_key.into(), label_value.into())]));
    // Clear any legacy uncompressed `data` entry when writing compressed `binaryData`.
    map.data = None;
    map.binary_data = Some(
        binary_data
            .into_iter()
            .map(|(k, v)| (k, ByteString(v)))
            .collect(),
    );
    let result = if replacing {
        api.replace(key, &PostParams::default(), &map).await
    } else {
        api.create(&PostParams::default(), &map).await
    };
    match result {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 409 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn read_plugin_parts(
    text: Option<&str>,
    bin_bytes: Option<&[u8]>,
    bin_b64: Option<&str>,
    key: &str,
) -> Result<(Vec<u8>, crate::script::PluginFormat)> {
    match (text, bin_bytes, bin_b64) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            anyhow::bail!("plugin key present in both data and binaryData")
        }
        (None, Some(bytes), _) => {
            ensure!(
                crate::script::has_wasm_magic(bytes),
                "ConfigMap binaryData plugin missing \\0asm magic"
            );
            Ok((bytes.to_vec(), crate::script::PluginFormat::Wasm))
        }
        (None, None, Some(encoded)) => {
            let bytes = crate::script::decode_base64(encoded)?;
            ensure!(
                crate::script::has_wasm_magic(&bytes),
                "ConfigMap binaryData plugin missing \\0asm magic"
            );
            Ok((bytes, crate::script::PluginFormat::Wasm))
        }
        (Some(source), None, None) => {
            ensure!(
                !key.ends_with(".wasm"),
                ".wasm plugin must be stored in ConfigMap.binaryData"
            );
            Ok((source.as_bytes().to_vec(), crate::script::PluginFormat::Rgl))
        }
        (None, None, None) => anyhow::bail!("plugin key missing"),
    }
}

pub(crate) fn valid_checkpoint_schema(
    schema: u8,
    format: crate::script::PluginFormat,
    source: &str,
    source_b64: &str,
    artifact_url: &str,
    artifact_sha256: &str,
) -> bool {
    match schema {
        1 => {
            format == crate::script::PluginFormat::Rgl
                && source_b64.is_empty()
                && artifact_url.is_empty()
                && artifact_sha256.is_empty()
        }
        2 => {
            if !artifact_url.is_empty() {
                format == crate::script::PluginFormat::Wasm
                    && !artifact_sha256.is_empty()
                    && source.is_empty()
                    && source_b64.is_empty()
            } else if format == crate::script::PluginFormat::Wasm {
                !source_b64.is_empty()
                    && source.is_empty()
                    && crate::script::decode_base64(source_b64).is_ok()
            } else {
                source_b64.is_empty() && artifact_sha256.is_empty()
            }
        }
        _ => false,
    }
}

pub(crate) fn decode_checkpoint_bytes(
    format: crate::script::PluginFormat,
    source: &str,
    source_b64: &str,
) -> Result<Vec<u8>> {
    if format.is_wasm() && !source_b64.is_empty() {
        crate::script::decode_base64(source_b64)
    } else {
        Ok(source.as_bytes().to_vec())
    }
}

pub(crate) fn configmap_matches_plugin(
    map: &ConfigMap,
    expected_uid: &str,
    key: &str,
    format: crate::script::PluginFormat,
    source: &str,
    source_b64: &str,
) -> bool {
    map.uid().as_deref() == Some(expected_uid)
        && if format.is_wasm() {
            map.binary_data
                .as_ref()
                .and_then(|d| d.get(key))
                .zip(decode_checkpoint_bytes(format, source, source_b64).ok())
                .is_some_and(|(actual, expected)| actual.0 == expected)
        } else {
            map.data
                .as_ref()
                .and_then(|d| d.get(key))
                .map(String::as_str)
                == Some(source)
        }
}

pub(crate) fn configmap_has_plugin_key(
    map: &ConfigMap,
    expected_uid: &str,
    key: &str,
    is_wasm: bool,
) -> bool {
    map.uid().as_deref() == Some(expected_uid)
        && if is_wasm {
            map.binary_data
                .as_ref()
                .is_some_and(|d| d.contains_key(key))
        } else {
            map.data.as_ref().is_some_and(|d| d.contains_key(key))
        }
}

pub(crate) fn short_digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))[..32].into()
}

pub(crate) async fn delete_configmap_guarded(
    api: &Api<ConfigMap>,
    key: &str,
    map: &ConfigMap,
) -> Result<()> {
    let params = DeleteParams {
        preconditions: Some(Preconditions {
            resource_version: map.resource_version(),
            uid: map.uid(),
        }),
        ..Default::default()
    };
    match api.delete(key, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(e)) if e.code == 404 || e.code == 409 => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub(crate) enum LeaseOutcome {
    Acquired(i64),
    Contended,
    Error(anyhow::Error),
    Timeout,
}

pub(crate) async fn claim_lease_raw(
    client: &Client,
    namespace: &str,
    name: &str,
    identity: &str,
    lease_duration_secs: i32,
    timeout: Duration,
) -> LeaseOutcome {
    let result = tokio::time::timeout(timeout, async {
        let api = Api::<Lease>::namespaced(client.clone(), namespace);
        let now = Utc::now();
        let current = api.get_opt(name).await?;
        if let Some(spec) = current.as_ref().and_then(|l| l.spec.as_ref())
            && spec.holder_identity.as_deref() != Some(identity)
            && spec.renew_time.as_ref().is_some_and(|t| {
                t.0 + TimeDelta::seconds(i64::from(
                    spec.lease_duration_seconds.unwrap_or(lease_duration_secs),
                )) > now
            })
        {
            return Ok(None);
        }
        let mut lease = current.clone().unwrap_or_else(|| Lease {
            metadata: ObjectMeta {
                name: Some(name.into()),
                ..Default::default()
            },
            ..Default::default()
        });
        lease.spec = Some(LeaseSpec {
            holder_identity: Some(identity.into()),
            lease_duration_seconds: Some(lease_duration_secs),
            renew_time: Some(MicroTime(now)),
            ..Default::default()
        });
        let res = if current.is_some() {
            api.replace(name, &PostParams::default(), &lease).await
        } else {
            api.create(&PostParams::default(), &lease).await
        };
        match res {
            Ok(_) => Ok(Some(now.timestamp() + i64::from(lease_duration_secs))),
            Err(kube::Error::Api(e)) if e.code == 409 => Ok(None),
            Err(e) => Err(anyhow::Error::from(e)),
        }
    })
    .await;
    match result {
        Ok(Ok(Some(until))) => LeaseOutcome::Acquired(until),
        Ok(Ok(None)) => LeaseOutcome::Contended,
        Ok(Err(e)) => LeaseOutcome::Error(e),
        Err(_) => LeaseOutcome::Timeout,
    }
}

pub(crate) async fn claim_lease(
    client: &Client,
    namespace: &str,
    name: &str,
    identity: &str,
    telemetry: &Telemetry,
    timeout: Duration,
) -> Result<bool> {
    let outcome = claim_lease_raw(
        client,
        namespace,
        name,
        identity,
        lease_duration_secs(),
        timeout,
    )
    .await;
    let label = match &outcome {
        LeaseOutcome::Acquired(_) => "acquired",
        LeaseOutcome::Contended => "contended",
        LeaseOutcome::Error(_) => "error",
        LeaseOutcome::Timeout => "timeout",
    };
    telemetry
        .controller
        .lease_results
        .with_label_values(&[label])
        .inc();
    match outcome {
        LeaseOutcome::Acquired(until) => {
            telemetry
                .controller
                .leader_until
                .store(until, Ordering::Relaxed);
            Ok(true)
        }
        LeaseOutcome::Contended => {
            telemetry
                .controller
                .leader_until
                .store(0, Ordering::Relaxed);
            Ok(false)
        }
        LeaseOutcome::Error(e) => {
            telemetry
                .controller
                .leader_until
                .store(0, Ordering::Relaxed);
            Err(e)
        }
        LeaseOutcome::Timeout => {
            telemetry
                .controller
                .leader_until
                .store(0, Ordering::Relaxed);
            anyhow::bail!("lease acquisition timed out after {timeout:?}")
        }
    }
}

pub(crate) fn preflight_result(
    shared: &Shared,
    active: &RuntimeSnapshot,
    controls_digest: &str,
    next: &RuntimeSnapshot,
    scope_ns: Option<String>,
    errors: Vec<Value>,
    warnings: Vec<Value>,
) -> Result<Value> {
    ensure!(
        active.version == shared.snapshot.load().version
            && controls_digest == shared.controls.active.load().digest,
        "configuration changed during preflight; retry"
    );
    let scope = crate::diagnostics::auth::Principal {
        name: "preflight".into(),
        role: crate::diagnostics::auth::Role::Reader,
        namespaces: scope_ns.map(|ns| BTreeSet::from([ns])),
    };
    Ok(json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "warnings": warnings,
        "base_version": active.version,
        "diff": crate::diagnostics::preflight::diff(&scope.view(active), &scope.view(next))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::Notify;

    #[tokio::test]
    async fn checkpoint_sync_waits_for_initial_reconciliation_before_running() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let (desired_tx, desired_rx) =
            tokio::sync::watch::channel(BTreeMap::<String, (String, u8)>::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();
        let task = tokio::spawn(run_keyed_checkpoint_sync(
            KeyedSyncTiming {
                kind_label: "Test",
                concurrency: 4,
                op_timeout: Duration::from_secs(5),
                period: Duration::from_secs(60),
            },
            desired_rx,
            shared,
            shutdown_rx,
            KeyedSyncOps {
                list_existing: move || {
                    let calls_cb = calls_cb.clone();
                    async move {
                        calls_cb.fetch_add(1, Ordering::SeqCst);
                        Ok(BTreeMap::<String, u8>::new())
                    }
                },
                key_for: |(key, _): &(String, u8)| key.clone(),
                write_one: |_accepted: (String, u8), _prev: Option<u8>| async { Ok(()) },
                prune_one: |_prev: u8| async { Ok(()) },
            },
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "checkpoint sync must not prune/persist before initial reconciliation completes"
        );
        desired_tx.send(BTreeMap::new()).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let _ = shutdown_tx.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_tenant_checkpoint_does_not_block_later_tenant_publication_or_cleanup() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let (desired_tx, desired_rx) =
            tokio::sync::watch::channel(BTreeMap::<String, (String, u8)>::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let store = Arc::new(Mutex::new(BTreeMap::<String, u8>::new()));
        let bad_started = Arc::new(Notify::new());
        let healthy_written = Arc::new(Notify::new());
        let healthy_pruned = Arc::new(Notify::new());

        let store_list = store.clone();
        let store_write = store.clone();
        let store_prune = store.clone();
        let bad_started_cb = bad_started.clone();
        let healthy_written_cb = healthy_written.clone();
        let healthy_pruned_cb = healthy_pruned.clone();
        let task = tokio::spawn(run_keyed_checkpoint_sync(
            KeyedSyncTiming {
                kind_label: "Test",
                concurrency: 4,
                op_timeout: Duration::from_secs(5),
                period: Duration::from_secs(60),
            },
            desired_rx,
            shared,
            shutdown_rx,
            KeyedSyncOps {
                list_existing: move || {
                    let store_list = store_list.clone();
                    async move { Ok(store_list.lock().unwrap().clone()) }
                },
                key_for: |(key, _): &(String, u8)| key.clone(),
                write_one: move |(key, ver): (String, u8), prev: Option<u8>| {
                    let store_write = store_write.clone();
                    let bad_started_cb = bad_started_cb.clone();
                    let healthy_written_cb = healthy_written_cb.clone();
                    async move {
                        if prev == Some(ver) {
                            return Ok(());
                        }
                        if key == "bad" {
                            bad_started_cb.notify_one();
                            // Stall longer than op_timeout (5s) to reproduce cross-batch HoL blocking.
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        store_write.lock().unwrap().insert(key.clone(), ver);
                        if key == "healthy" {
                            healthy_written_cb.notify_one();
                        }
                        Ok(())
                    }
                },
                prune_one: move |ver: u8| {
                    let store_prune = store_prune.clone();
                    let healthy_pruned_cb = healthy_pruned_cb.clone();
                    async move {
                        store_prune.lock().unwrap().retain(|_, v| *v != ver);
                        if ver == 2 {
                            healthy_pruned_cb.notify_one();
                        }
                        Ok(())
                    }
                },
            },
        ));

        // Batch 1: publish only the stalling tenant so its write is already in flight.
        desired_tx
            .send(BTreeMap::from([("bad".into(), ("bad".into(), 1u8))]))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), bad_started.notified())
            .await
            .expect("stalling tenant write should start promptly");

        // Batch 2 (simulating next 100ms debounce): add healthy tenant while bad is hung.
        desired_tx
            .send(BTreeMap::from([
                ("bad".into(), ("bad".into(), 1u8)),
                ("healthy".into(), ("healthy".into(), 2u8)),
            ]))
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), healthy_written.notified())
            .await
            .expect("healthy tenant must persist immediately without waiting for bad's 5s timeout");
        assert_eq!(store.lock().unwrap().get("healthy"), Some(&2));

        // Batch 3: delete both while bad is still hung; healthy checkpoint must prune immediately.
        desired_tx.send(BTreeMap::new()).unwrap();
        tokio::time::timeout(Duration::from_millis(500), healthy_pruned.notified())
            .await
            .expect("healthy tenant checkpoint must prune without waiting for bad's 5s timeout");
        assert!(!store.lock().unwrap().contains_key("healthy"));

        let _ = shutdown_tx.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn inflight_update_and_delete_resync_immediately_after_completion() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let (desired_tx, desired_rx) =
            tokio::sync::watch::channel(BTreeMap::<String, (String, u8)>::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let store = Arc::new(Mutex::new(BTreeMap::<String, u8>::new()));
        let v1_started = Arc::new(Notify::new());
        let v1_release = Arc::new(Notify::new());
        let v2_started = Arc::new(Notify::new());
        let v2_release = Arc::new(Notify::new());
        let pruned = Arc::new(Notify::new());

        let store_list = store.clone();
        let store_write = store.clone();
        let store_prune = store.clone();
        let v1_started_cb = v1_started.clone();
        let v1_release_cb = v1_release.clone();
        let v2_started_cb = v2_started.clone();
        let v2_release_cb = v2_release.clone();
        let pruned_cb = pruned.clone();
        let task = tokio::spawn(run_keyed_checkpoint_sync(
            KeyedSyncTiming {
                kind_label: "Test",
                concurrency: 4,
                op_timeout: Duration::from_secs(5),
                period: Duration::from_secs(60),
            },
            desired_rx,
            shared,
            shutdown_rx,
            KeyedSyncOps {
                list_existing: move || {
                    let store_list = store_list.clone();
                    async move { Ok(store_list.lock().unwrap().clone()) }
                },
                key_for: |(key, _): &(String, u8)| key.clone(),
                write_one: move |(key, ver): (String, u8), prev: Option<u8>| {
                    let store_write = store_write.clone();
                    let v1_started_cb = v1_started_cb.clone();
                    let v1_release_cb = v1_release_cb.clone();
                    let v2_started_cb = v2_started_cb.clone();
                    let v2_release_cb = v2_release_cb.clone();
                    async move {
                        if prev == Some(ver) {
                            return Ok(());
                        }
                        if ver == 1 {
                            v1_started_cb.notify_one();
                            v1_release_cb.notified().await;
                        } else if ver == 2 {
                            v2_started_cb.notify_one();
                            v2_release_cb.notified().await;
                        }
                        store_write.lock().unwrap().insert(key, ver);
                        Ok(())
                    }
                },
                prune_one: move |_ver: u8| {
                    let store_prune = store_prune.clone();
                    let pruned_cb = pruned_cb.clone();
                    async move {
                        store_prune.lock().unwrap().clear();
                        pruned_cb.notify_one();
                        Ok(())
                    }
                },
            },
        ));

        desired_tx
            .send(BTreeMap::from([("a".into(), ("a".into(), 1u8))]))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), v1_started.notified())
            .await
            .unwrap();

        // Update key "a" to v2 while v1 is still in flight.
        desired_tx
            .send(BTreeMap::from([("a".into(), ("a".into(), 2u8))]))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        v1_release.notify_one();

        tokio::time::timeout(Duration::from_millis(500), v2_started.notified())
            .await
            .expect("v2 write must start immediately once v1 completes");

        // Delete key "a" while v2 is still in flight; once v2 commits, it must be pruned immediately.
        desired_tx.send(BTreeMap::new()).unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        v2_release.notify_one();

        tokio::time::timeout(Duration::from_millis(500), pruned.notified())
            .await
            .expect("deleted checkpoint written while in-flight must prune immediately");
        assert!(store.lock().unwrap().is_empty());

        let _ = shutdown_tx.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn healthy_tenant_prioritized_over_failing_keys_and_health_recovers() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let (desired_tx, desired_rx) =
            tokio::sync::watch::channel(BTreeMap::<String, (String, u8)>::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let store = Arc::new(Mutex::new(BTreeMap::<String, u8>::new()));
        let order = Arc::new(Mutex::new(Vec::<String>::new()));
        let z_written = Arc::new(Notify::new());

        let store_list = store.clone();
        let store_write = store.clone();
        let order_write = order.clone();
        let z_written_cb = z_written.clone();
        let task = tokio::spawn(run_keyed_checkpoint_sync(
            KeyedSyncTiming {
                kind_label: "Test",
                concurrency: 1,
                op_timeout: Duration::from_secs(5),
                period: Duration::from_secs(60),
            },
            desired_rx,
            shared.clone(),
            shutdown_rx,
            KeyedSyncOps {
                list_existing: move || {
                    let store_list = store_list.clone();
                    async move { Ok(store_list.lock().unwrap().clone()) }
                },
                key_for: |(key, _): &(String, u8)| key.clone(),
                write_one: move |(key, ver): (String, u8), prev: Option<u8>| {
                    let store_write = store_write.clone();
                    let order_write = order_write.clone();
                    let z_written_cb = z_written_cb.clone();
                    async move {
                        if prev == Some(ver) {
                            return Ok(());
                        }
                        order_write.lock().unwrap().push(key.clone());
                        if key == "aaa-fail" {
                            anyhow::bail!("injected failure");
                        }
                        store_write.lock().unwrap().insert(key.clone(), ver);
                        if key == "zzz-healthy" {
                            z_written_cb.notify_one();
                        }
                        Ok(())
                    }
                },
                prune_one: |_prev: u8| async { Ok(()) },
            },
        ));

        // First fail "aaa-fail" so it is recorded in failed_keys and checkpoint_healthy becomes 0.
        desired_tx
            .send(BTreeMap::from([(
                "aaa-fail".into(),
                ("aaa-fail".into(), 1u8),
            )]))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(shared.telemetry.checkpoint_healthy.get(), 0);
        assert!(shared.telemetry.checkpoint_errors.get() >= 1);

        // Add lexicographically later "zzz-healthy"; under concurrency=1 it must run BEFORE retrying "aaa-fail".
        order.lock().unwrap().clear();
        desired_tx
            .send(BTreeMap::from([
                ("aaa-fail".into(), ("aaa-fail".into(), 1u8)),
                ("zzz-healthy".into(), ("zzz-healthy".into(), 2u8)),
            ]))
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), z_written.notified())
            .await
            .unwrap();
        assert_eq!(
            order.lock().unwrap().first().map(String::as_str),
            Some("zzz-healthy")
        );

        // Removing the failing tenant restores checkpoint_healthy to 1.
        desired_tx
            .send(BTreeMap::from([(
                "zzz-healthy".into(),
                ("zzz-healthy".into(), 2u8),
            )]))
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(shared.telemetry.checkpoint_healthy.get(), 1);

        let _ = shutdown_tx.send(true);
        task.await.unwrap();
    }

    #[test]
    fn dynamic_checkpoint_rejects_oversized_binary_data_and_zip_bombs() {
        let valid_meta = gzip_bytes(br#"{"ok":true}"#).unwrap();
        let bloated_extra = vec![b'z'; 1024 * 1024 + 16];
        let dyn_bloated: kube::core::DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "cp", "namespace": "edge"},
            "binaryData": {
                CHECKPOINT_BINARY_DATA: crate::script::encode_base64(&valid_meta),
                "extra.bin": crate::script::encode_base64(&bloated_extra)
            }
        }))
        .unwrap();
        assert!(
            decode_checkpoint_from_dynamic::<Value>(&dyn_bloated, |_, _| {}).is_none(),
            "dynamic binaryData exceeding 1 MiB across all keys must be rejected upfront"
        );

        let zip_bomb =
            gzip_bytes(&vec![b'0'; CHECKPOINT_MAX_DECOMPRESSED_JSON_BYTES + 128]).unwrap();
        assert!(zip_bomb.len() < 64 * 1024);
        let dyn_bomb: kube::core::DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "cp", "namespace": "edge"},
            "binaryData": {
                CHECKPOINT_BINARY_DATA: crate::script::encode_base64(&zip_bomb)
            }
        }))
        .unwrap();
        assert!(
            decode_checkpoint_from_dynamic::<Value>(&dyn_bomb, |_, _| {}).is_none(),
            "decompressed JSON exceeding anti-zip-bomb ceiling must be rejected"
        );
    }
}
