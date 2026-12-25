use super::{
    controller::{Options, Resources, resource},
    references::find,
    spec::RouteSpec,
};
use crate::{
    ingress::k8s::{
        CHECKPOINT_CONCURRENCY as CONCURRENCY, CHECKPOINT_DATA as DATA,
        CHECKPOINT_TIMEOUT as TIMEOUT, delete_configmap_guarded, short_digest, upsert_configmap,
    },
    runtime::Shared,
};
use anyhow::{Result, ensure};
use futures::{StreamExt, stream};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::{Api, Client, ResourceExt, api::ListParams, core::DynamicObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};

const LABEL: &str = "rgnix.io/gateway-checkpoint";
const MAX_BYTES: usize = 900 * 1024;

#[derive(PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Accepted {
    pub schema: u8,
    pub gateway_uid: String,
    pub namespace: String,
    pub name: String,
    pub kind: String,
    pub uid: String,
    pub reference: String,
    pub configmap_uid: String,
    pub source: String,
    #[serde(default)]
    pub format: crate::script::PluginFormat,
    #[serde(default)]
    pub source_b64: String,
    #[serde(default)]
    pub artifact_url: String,
    #[serde(default)]
    pub artifact_sha256: String,
    #[serde(default)]
    pub config_json: Option<String>,
    pub spec: RouteSpec,
    pub annotations: BTreeMap<String, String>,
}
impl Accepted {
    pub fn check_size(&self) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_BYTES,
            "Gateway checkpoint exceeds 900 KiB"
        );
        Ok(())
    }
}

pub(super) type Desired = BTreeMap<String, Arc<Accepted>>;

pub(super) fn notify(
    sender: &tokio::sync::watch::Sender<Desired>,
    desired: Desired,
    sent: &mut bool,
) {
    sender.send_if_modified(|current| {
        if *sent
            && current.len() == desired.len()
            && current
                .iter()
                .zip(&desired)
                .all(|((old_uid, old), (new_uid, new))| old_uid == new_uid && Arc::ptr_eq(old, new))
        {
            return false;
        }
        *current = desired;
        *sent = true;
        true
    });
}
impl Accepted {
    pub(crate) fn is_valid_schema(&self) -> bool {
        crate::ingress::k8s::valid_checkpoint_schema(
            self.schema,
            self.format,
            &self.source,
            &self.source_b64,
            &self.artifact_url,
            &self.artifact_sha256,
        )
    }
    pub(crate) fn decode_bytes(&self) -> Result<Vec<u8>> {
        crate::ingress::k8s::decode_checkpoint_bytes(self.format, &self.source, &self.source_b64)
    }
}
pub(crate) fn scope(options: &Options) -> String {
    short_digest(&format!("{}/{}", options.namespace, options.name))
}
pub(crate) fn name(options: &Options, uid: &str) -> String {
    format!(
        "rgnix-gw-{:x}",
        Sha256::digest(format!("{}/{uid}", scope(options)))
    )[..55]
        .into()
}
pub(crate) fn restore(
    resources: &Resources,
    options: &Options,
    object: &DynamicObject,
    kind: &str,
) -> Option<Accepted> {
    let uid = object.uid()?;
    let map = find(
        resources,
        "ConfigMap",
        &options.publish_namespace,
        &name(options, &uid),
    )?;
    if map.labels().get(LABEL) != Some(&scope(options)) {
        return None;
    }
    let raw = map.data["data"][DATA].as_str()?;
    if raw.len() > MAX_BYTES {
        return None;
    }
    let accepted: Accepted = serde_json::from_str(raw).ok()?;
    accepted.check_size().ok()?;
    let gateway = find(resources, "Gateway", &options.namespace, &options.name)?;
    (accepted.is_valid_schema()
        && accepted.uid == uid
        && accepted.kind == kind
        && accepted.namespace == object.namespace()?
        && accepted.name == object.name_any()
        && gateway.uid().as_deref() == Some(&accepted.gateway_uid))
    .then_some(accepted)
}
pub(super) fn annotations(object: &DynamicObject) -> BTreeMap<String, String> {
    let mut values = crate::ingress::policy::annotations(object.annotations());
    if let Some(script) = object.annotations().get("rgnix.io/script") {
        values.insert("rgnix.io/script".into(), script.clone());
    }
    values
}

async fn current(client: &Client, accepted: &Accepted) -> Result<Option<DynamicObject>> {
    ensure!(
        matches!(accepted.kind.as_str(), "HTTPRoute" | "GRPCRoute"),
        "invalid checkpoint kind"
    );
    Ok(Api::<DynamicObject>::namespaced_with(
        client.clone(),
        &accepted.namespace,
        &resource(&accepted.kind),
    )
    .get_opt(&accepted.name)
    .await?)
}
async fn write(
    client: &Client,
    options: &Options,
    accepted: &Accepted,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let data = serde_json::to_string(accepted)?;
    ensure!(
        data.len() <= MAX_BYTES,
        "Gateway checkpoint exceeds 900 KiB"
    );
    if previous.as_ref().and_then(|m| m.data.as_ref()?.get(DATA)) == Some(&data) {
        return Ok(());
    }
    let Some(route) = current(client, accepted).await? else {
        return Ok(());
    };
    if route.uid().as_deref() != Some(&accepted.uid)
        || serde_json::from_value::<RouteSpec>(route.data["spec"].clone())
            .ok()
            .as_ref()
            != Some(&accepted.spec)
        || annotations(&route) != accepted.annotations
    {
        return Ok(());
    }
    let gateway = Api::<DynamicObject>::namespaced_with(
        client.clone(),
        &options.namespace,
        &resource("Gateway"),
    )
    .get_opt(&options.name)
    .await?;
    if gateway.and_then(|g| g.uid()).as_deref() != Some(&accepted.gateway_uid) {
        return Ok(());
    }
    if !accepted.artifact_url.is_empty() {
        let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
        let key = name(options, &accepted.uid);
        return upsert_configmap(&api, &key, None, LABEL, &scope(options), data, previous).await;
    }
    let (source_name, key) = accepted
        .reference
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("invalid script reference"))?;
    let source = Api::<ConfigMap>::namespaced(client.clone(), &accepted.namespace)
        .get_opt(source_name)
        .await?;
    let matches_source = source.is_some_and(|s| {
        crate::ingress::k8s::configmap_matches_plugin(
            &s,
            &accepted.configmap_uid,
            key,
            accepted.format,
            &accepted.source,
            &accepted.source_b64,
        )
    });
    if !matches_source {
        return Ok(());
    }
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    let key = name(options, &accepted.uid);
    upsert_configmap(&api, &key, None, LABEL, &scope(options), data, previous).await
}
async fn prune(client: &Client, options: &Options, map: ConfigMap) -> Result<()> {
    if let Some(accepted) = map
        .data
        .as_ref()
        .and_then(|d| d.get(DATA))
        .and_then(|s| serde_json::from_str::<Accepted>(s).ok())
        && accepted.is_valid_schema()
        && let Some(route) = current(client, &accepted).await?
        && route.uid().as_deref() == Some(&accepted.uid)
        && route.data["spec"]["parentRefs"]
            .as_array()
            .is_some_and(|parents| {
                parents
                    .iter()
                    .any(|p| super::status::owns_parent(p, &route, options))
            })
        && Api::<DynamicObject>::namespaced_with(
            client.clone(),
            &options.namespace,
            &resource("Gateway"),
        )
        .get_opt(&options.name)
        .await?
        .and_then(|g| g.uid())
        .as_deref()
            == Some(&accepted.gateway_uid)
    {
        if !accepted.artifact_url.is_empty() {
            return Ok(());
        }
        let ann_matches = route.annotations().get("rgnix.io/script") == Some(&accepted.reference);
        if (ann_matches || route.annotations().get("rgnix.io/script").is_none())
            && let Some((source, key)) = accepted.reference.split_once('/')
            && let Some(source) = Api::<ConfigMap>::namespaced(client.clone(), &accepted.namespace)
                .get_opt(source)
                .await?
            && crate::ingress::k8s::configmap_has_plugin_key(
                &source,
                &accepted.configmap_uid,
                key,
                accepted.format.is_wasm(),
            )
        {
            // An older watch snapshot must not delete another replica's accepted source.
            return Ok(());
        }
    }
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    delete_configmap_guarded(&api, &map.name_any(), &map).await
}
async fn persist(client: &Client, options: &Options, desired: &Desired) -> Result<()> {
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    let maps = tokio::time::timeout(
        TIMEOUT,
        api.list(&ListParams::default().labels(&format!("{LABEL}={}", scope(options)))),
    )
    .await??;
    let mut stale: BTreeMap<_, _> = maps
        .into_iter()
        .filter(|m| m.name_any().starts_with("rgnix-gw-"))
        .map(|m| (m.name_any(), m))
        .collect();
    let writes: Vec<_> = desired
        .values()
        .map(|accepted| {
            let previous = stale.remove(&name(options, &accepted.uid));
            async move {
                tokio::time::timeout(TIMEOUT, write(client, options, accepted, previous)).await
            }
        })
        .collect();
    let mut failed = 0;
    let mut writes = stream::iter(writes).buffer_unordered(CONCURRENCY);
    while let Some(result) = writes.next().await {
        if !matches!(result, Ok(Ok(()))) {
            failed += 1;
            log::warn!("Gateway checkpoint write: {result:?}");
        }
    }
    let mut deletes = stream::iter(stale.into_values().map(|map| async move {
        tokio::time::timeout(TIMEOUT, prune(client, options, map)).await
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some(result) = deletes.next().await {
        if !matches!(result, Ok(Ok(()))) {
            failed += 1;
            log::warn!("Gateway checkpoint cleanup: {result:?}");
        }
    }
    ensure!(failed == 0, "{failed} Gateway checkpoint operations failed");
    Ok(())
}
pub(super) async fn run(
    client: Client,
    options: Options,
    desired: tokio::sync::watch::Receiver<Desired>,
    shared: Arc<Shared>,
    shutdown: crate::runtime::ShutdownWatch,
) {
    crate::ingress::k8s::run_checkpoint_sync("Gateway", desired, shared, shutdown, move |d| {
        let (client, options) = (client.clone(), options.clone());
        Box::pin(async move { persist(&client, &options, &d).await })
    })
    .await;
}
