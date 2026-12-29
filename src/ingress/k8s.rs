//! Shared Kubernetes controller primitives for Ingress and Gateway modes:
//! checkpoint ConfigMap CAS/pruning, Lease leader election, and preflight response framing.

use crate::{model::RuntimeSnapshot, runtime::Shared, telemetry::Telemetry};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream};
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
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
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

pub(crate) struct CheckpointScope<'a> {
    pub kind_label: &'static str,
    pub label_key: &'a str,
    pub label_value: &'a str,
    pub name_prefix: &'a str,
}

pub(crate) async fn sync_checkpoint_configmaps<'a, A: 'a, KFn, WFn, WFut, PFn, PFut>(
    api: &Api<ConfigMap>,
    scope: &CheckpointScope<'_>,
    desired: &'a BTreeMap<String, A>,
    key_for: KFn,
    write_one: WFn,
    prune_one: PFn,
) -> Result<()>
where
    KFn: Fn(&A) -> String,
    WFn: Fn(&'a A, Option<ConfigMap>) -> WFut,
    WFut: std::future::Future<Output = Result<()>>,
    PFn: Fn(ConfigMap) -> PFut,
    PFut: std::future::Future<Output = Result<()>>,
{
    let CheckpointScope {
        kind_label,
        label_key,
        label_value,
        name_prefix,
    } = *scope;
    let timeout = k8s_api_timeout();
    let concurrency = status_concurrency();
    let existing = tokio::time::timeout(
        timeout,
        api.list(&ListParams::default().labels(&format!("{label_key}={label_value}"))),
    )
    .await
    .with_context(|| format!("listing {kind_label} checkpoints timed out"))??;
    let mut stale: BTreeMap<_, _> = existing
        .into_iter()
        .filter(|map| {
            map.labels().get(label_key).map(String::as_str) == Some(label_value)
                && map.name_any().starts_with(name_prefix)
        })
        .map(|map| (map.name_any(), map))
        .collect();
    let writes: Vec<_> = desired
        .values()
        .map(|accepted| {
            let key = key_for(accepted);
            let previous = stale.remove(&key);
            let fut = write_one(accepted, previous);
            async move {
                let res = tokio::time::timeout(timeout, fut)
                    .await
                    .context("checkpoint write timed out")
                    .and_then(|r| r);
                (key, res)
            }
        })
        .collect();
    let mut failures = 0usize;
    let mut writes = stream::iter(writes).buffer_unordered(concurrency);
    while let Some((key, result)) = writes.next().await {
        if let Err(error) = result {
            failures += 1;
            log::warn!("{kind_label} checkpoint write {key}: {error:#}");
        }
    }
    let mut deletes = stream::iter(stale.into_iter().map(|(key, map)| {
        let fut = prune_one(map);
        async move {
            let res = tokio::time::timeout(timeout, fut)
                .await
                .context("checkpoint cleanup timed out")
                .and_then(|r| r);
            (key, res)
        }
    }))
    .buffer_unordered(concurrency);
    while let Some((key, result)) = deletes.next().await {
        if let Err(error) = result {
            failures += 1;
            log::warn!("{kind_label} checkpoint cleanup {key}: {error:#}");
        }
    }
    ensure!(
        failures == 0,
        "{failures} {kind_label} checkpoint operations failed"
    );
    Ok(())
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

pub(crate) async fn run_checkpoint_sync<A, F>(
    kind_label: &'static str,
    mut desired: tokio::sync::watch::Receiver<BTreeMap<String, A>>,
    shared: std::sync::Arc<Shared>,
    mut shutdown: crate::runtime::ShutdownWatch,
    sync_fn: F,
) where
    A: Clone,
    F: Fn(
        BTreeMap<String, A>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>,
{
    // Wait for a complete initial reconciliation before persisting or pruning checkpoints
    // so an empty startup watch value can never prune valid recovery ConfigMaps.
    tokio::select! {
        _ = shutdown.changed() => return,
        r = desired.changed() => if r.is_err() { return; },
    }
    let period = checkpoint_sync_period();
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let current = desired.borrow_and_update().clone();
        let result = tokio::select! {
            _ = shutdown.changed() => break,
            r = sync_fn(current) => r,
        };
        shared
            .telemetry
            .checkpoint_healthy
            .set(i64::from(result.is_ok()));
        if let Err(error) = result {
            shared.telemetry.checkpoint_errors.inc();
            log::warn!("{kind_label} checkpoint: {error:#}");
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            r = desired.changed() => if r.is_err() { break; },
            _ = tick.tick() => {},
        }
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
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[tokio::test]
    async fn checkpoint_sync_waits_for_initial_reconciliation_before_running() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let (desired_tx, desired_rx) = tokio::sync::watch::channel(BTreeMap::<String, u8>::new());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = calls.clone();
        let task = tokio::spawn(run_checkpoint_sync(
            "Test",
            desired_rx,
            shared,
            shutdown_rx,
            move |_desired| {
                let calls_cb = calls_cb.clone();
                Box::pin(async move {
                    calls_cb.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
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
