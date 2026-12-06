//! Shared Kubernetes controller primitives for Ingress and Gateway modes:
//! checkpoint ConfigMap CAS/pruning, Lease leader election, and preflight response framing.

use crate::{model::RuntimeSnapshot, runtime::Shared, telemetry::Telemetry};
use anyhow::{Result, ensure};
use k8s_openapi::{
    api::{
        coordination::v1::{Lease, LeaseSpec},
        core::v1::ConfigMap,
    },
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    chrono::{TimeDelta, Utc},
};
use kube::{
    Api, Client, ResourceExt,
    api::{DeleteParams, PostParams, Preconditions},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::Ordering,
    time::Duration,
};

pub(crate) const CHECKPOINT_DATA: &str = "accepted.json";
pub(crate) const CHECKPOINT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const CHECKPOINT_CONCURRENCY: usize = 8;

pub(crate) fn short_digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))[..32].into()
}

pub(crate) async fn upsert_configmap(
    api: &Api<ConfigMap>,
    key: &str,
    namespace: Option<&str>,
    label_key: &str,
    label_value: &str,
    data: String,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let replacing = previous.is_some();
    let mut map = previous.unwrap_or_default();
    map.metadata.name = Some(key.into());
    if let Some(ns) = namespace {
        map.metadata.namespace = Some(ns.into());
    }
    map.metadata.labels = Some(BTreeMap::from([(label_key.into(), label_value.into())]));
    map.data = Some(BTreeMap::from([(CHECKPOINT_DATA.into(), data)]));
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

pub(crate) async fn claim_lease(
    client: &Client,
    namespace: &str,
    name: &str,
    identity: &str,
    telemetry: &Telemetry,
    timeout: Duration,
) -> Result<bool> {
    let result = tokio::time::timeout(timeout, async {
        let api = Api::<Lease>::namespaced(client.clone(), namespace);
        let now = Utc::now();
        let current = api.get_opt(name).await?;
        if let Some(spec) = current.as_ref().and_then(|l| l.spec.as_ref())
            && spec.holder_identity.as_deref() != Some(identity)
            && spec.renew_time.as_ref().is_some_and(|t| {
                t.0 + TimeDelta::seconds(i64::from(spec.lease_duration_seconds.unwrap_or(30))) > now
            })
        {
            return Ok(false);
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
            lease_duration_seconds: Some(30),
            renew_time: Some(MicroTime(now)),
            ..Default::default()
        });
        let res = if current.is_some() {
            api.replace(name, &PostParams::default(), &lease).await
        } else {
            api.create(&PostParams::default(), &lease).await
        };
        match res {
            Ok(_) => {
                telemetry
                    .controller
                    .leader_until
                    .store(now.timestamp() + 30, Ordering::Relaxed);
                Ok(true)
            }
            Err(kube::Error::Api(e)) if e.code == 409 => Ok(false),
            Err(e) => Err(e.into()),
        }
    })
    .await;
    let outcome = match &result {
        Ok(Ok(true)) => "acquired",
        Ok(Ok(false)) => "contended",
        Ok(Err(_)) => "error",
        Err(_) => "timeout",
    };
    telemetry
        .controller
        .lease_results
        .with_label_values(&[outcome])
        .inc();
    if outcome != "acquired" {
        telemetry
            .controller
            .leader_until
            .store(0, Ordering::Relaxed);
    }
    result?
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
