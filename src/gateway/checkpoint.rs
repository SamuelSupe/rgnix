use super::{
    controller::{
        Options, Resources, SharedVersions, resource, resource_with_version, version_for,
    },
    references::find,
    spec::RouteSpec,
};
use crate::{
    ingress::k8s::{
        CHECKPOINT_CONCURRENCY as CONCURRENCY, CHECKPOINT_TIMEOUT as TIMEOUT,
        checkpoint_binary_data_matches, decode_checkpoint_from_configmap,
        decode_checkpoint_from_dynamic, delete_configmap_guarded, encode_checkpoint_binary_data,
        short_digest, upsert_checkpoint_configmap,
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

#[derive(Clone, PartialEq, Serialize, Deserialize)]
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
    pub(crate) fn encode_binary_data(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        if self.format.is_wasm() && !self.source_b64.is_empty() {
            let wasm = crate::script::decode_base64(&self.source_b64)?;
            let mut meta = self.clone();
            meta.source_b64.clear();
            let meta_json = serde_json::to_vec(&meta)?;
            encode_checkpoint_binary_data(&meta_json, Some(&wasm))
        } else {
            let meta_json = serde_json::to_vec(self)?;
            encode_checkpoint_binary_data(&meta_json, None)
        }
    }
    pub fn check_size(&self) -> Result<()> {
        self.encode_binary_data().map(|_| ())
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
    let accepted: Accepted = decode_checkpoint_from_dynamic(map, |a: &mut Accepted, wasm| {
        a.source_b64 = crate::script::encode_base64(&wasm);
    })?;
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

async fn current(
    client: &Client,
    accepted: &Accepted,
    versions: &SharedVersions,
) -> Result<Option<DynamicObject>> {
    ensure!(
        matches!(accepted.kind.as_str(), "HTTPRoute" | "GRPCRoute"),
        "invalid checkpoint kind"
    );
    let ar = resource_with_version(&accepted.kind, version_for(versions, &accepted.kind));
    Ok(
        Api::<DynamicObject>::namespaced_with(client.clone(), &accepted.namespace, &ar)
            .get_opt(&accepted.name)
            .await?,
    )
}
async fn write(
    client: &Client,
    options: &Options,
    versions: &SharedVersions,
    accepted: &Accepted,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let binary_data = accepted.encode_binary_data()?;
    if checkpoint_binary_data_matches(previous.as_ref(), &binary_data) {
        return Ok(());
    }
    let Some(route) = current(client, accepted, versions).await? else {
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
        return upsert_checkpoint_configmap(
            &api,
            &key,
            None,
            LABEL,
            &scope(options),
            binary_data,
            previous,
        )
        .await;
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
    upsert_checkpoint_configmap(
        &api,
        &key,
        None,
        LABEL,
        &scope(options),
        binary_data,
        previous,
    )
    .await
}
async fn prune(
    client: &Client,
    options: &Options,
    versions: &SharedVersions,
    map: ConfigMap,
) -> Result<()> {
    if let Some(accepted) = decode_checkpoint_from_configmap(&map, |a: &mut Accepted, wasm| {
        a.source_b64 = crate::script::encode_base64(&wasm);
    }) && accepted.is_valid_schema()
        && let Some(route) = current(client, &accepted, versions).await?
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
async fn persist(
    client: &Client,
    options: &Options,
    versions: &SharedVersions,
    desired: &Desired,
) -> Result<()> {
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
                tokio::time::timeout(
                    TIMEOUT,
                    write(client, options, versions, accepted, previous),
                )
                .await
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
        tokio::time::timeout(TIMEOUT, prune(client, options, versions, map)).await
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
    versions: SharedVersions,
    desired: tokio::sync::watch::Receiver<Desired>,
    shared: Arc<Shared>,
    shutdown: crate::runtime::ShutdownWatch,
) {
    crate::ingress::k8s::run_checkpoint_sync("Gateway", desired, shared, shutdown, move |d| {
        let (client, options, versions) = (client.clone(), options.clone(), versions.clone());
        Box::pin(async move { persist(&client, &options, &versions, &d).await })
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gateway_checkpoint_stores_1mib_wasm_compressed_and_restores_legacy_data() {
        let options = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec![],
            publish_namespace: "edge".into(),
            publish_service: "rgnix".into(),
            identity: "pod-0".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        while wasm.len() < 1024 * 1024 {
            wasm.extend_from_slice(b"gateway-wasm-module-chunk-0123456789abcdef");
        }
        wasm.truncate(1024 * 1024);
        let accepted = Accepted {
            schema: 2,
            gateway_uid: "gw-uid-1".into(),
            namespace: "app".into(),
            name: "api".into(),
            kind: "HTTPRoute".into(),
            uid: "rt-uid-1".into(),
            reference: "plugin-cm/router.wasm".into(),
            configmap_uid: "cm-uid-1".into(),
            source: String::new(),
            format: crate::script::PluginFormat::Wasm,
            source_b64: crate::script::encode_base64(&wasm),
            artifact_url: String::new(),
            artifact_sha256: String::new(),
            config_json: Some(r#"{"mode":"canary"}"#.into()),
            spec: RouteSpec {
                parent_refs: vec![],
                hostnames: vec![],
                rules: vec![],
            },
            annotations: BTreeMap::new(),
        };
        let encoded = accepted
            .encode_binary_data()
            .expect("1 MiB Wasm gateway checkpoint should fit compressed");
        let binary_data_json: serde_json::Map<String, serde_json::Value> = encoded
            .into_iter()
            .map(|(k, v)| (k, json!(crate::script::encode_base64(&v))))
            .collect();

        let mut resources = Resources::new();
        resources.insert(
            "Gateway".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-uid-1"}
                }))
                .unwrap(),
            )],
        );
        resources.insert(
            "ConfigMap".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": name(&options, &accepted.uid),
                        "namespace": options.publish_namespace,
                        "labels": {LABEL: scope(&options)}
                    },
                    "binaryData": binary_data_json
                }))
                .unwrap(),
            )],
        );
        let route: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "app", "uid": "rt-uid-1"}
        }))
        .unwrap();
        let restored = restore(&resources, &options, &route, "HTTPRoute")
            .expect("compressed Gateway checkpoint must restore");
        assert!(restored == accepted);
        assert_eq!(restored.decode_bytes().unwrap(), wasm);

        // Legacy `data["accepted.json"]` checkpoint must also restore cleanly.
        let legacy = Accepted {
            schema: 2,
            gateway_uid: "gw-uid-1".into(),
            namespace: "app".into(),
            name: "legacy".into(),
            kind: "HTTPRoute".into(),
            uid: "rt-uid-legacy".into(),
            reference: "plugin-cm/router.rgl".into(),
            configmap_uid: "cm-uid-2".into(),
            source: "function on_request() return route.pass() end".into(),
            format: crate::script::PluginFormat::Rgl,
            source_b64: String::new(),
            artifact_url: String::new(),
            artifact_sha256: String::new(),
            config_json: None,
            spec: RouteSpec {
                parent_refs: vec![],
                hostnames: vec![],
                rules: vec![],
            },
            annotations: BTreeMap::new(),
        };
        resources.push(
            "ConfigMap",
            Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": name(&options, &legacy.uid),
                        "namespace": options.publish_namespace,
                        "labels": {LABEL: scope(&options)}
                    },
                    "data": {crate::ingress::k8s::CHECKPOINT_DATA: serde_json::to_string(&legacy).unwrap()}
                }))
                .unwrap(),
            ),
        );
        let legacy_route: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "legacy", "namespace": "app", "uid": "rt-uid-legacy"}
        }))
        .unwrap();
        let restored_legacy = restore(&resources, &options, &legacy_route, "HTTPRoute")
            .expect("legacy Gateway checkpoint must restore");
        assert!(restored_legacy == legacy);
    }
}
