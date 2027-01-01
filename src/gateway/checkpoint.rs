use super::{
    controller::{
        Options, Resources, SharedVersions, resource, resource_with_version, version_for,
    },
    references::find,
    spec::RouteSpec,
};
use crate::{
    ingress::k8s::{
        CheckpointConfigMapOps, CheckpointScope, checkpoint_binary_data_matches,
        decode_checkpoint_from_configmap, decode_checkpoint_from_dynamic, delete_configmap_guarded,
        encode_accepted_binary_data, run_checkpoint_configmap_sync, short_digest,
        upsert_checkpoint_configmap,
    },
    runtime::Shared,
};
use anyhow::{Result, ensure};
use k8s_openapi::api::core::v1::ConfigMap;
use kube::{Api, Client, ResourceExt, core::DynamicObject};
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
        encode_accepted_binary_data(self, self.format, &self.source_b64, |m| {
            m.source_b64.clear()
        })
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
pub(super) async fn run(
    client: Client,
    options: Options,
    versions: SharedVersions,
    desired: tokio::sync::watch::Receiver<Desired>,
    shared: Arc<Shared>,
    shutdown: crate::runtime::ShutdownWatch,
) {
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    let label = scope(&options);
    let key_options = options.clone();
    let write_client = client.clone();
    let write_options = options.clone();
    let write_versions = versions.clone();
    let prune_client = client;
    let prune_options = options;
    let prune_versions = versions;
    run_checkpoint_configmap_sync(
        api,
        CheckpointScope {
            kind_label: "Gateway",
            label_key: LABEL,
            label_value: label,
            name_prefix: "rgnix-gw-",
        },
        desired,
        shared,
        shutdown,
        CheckpointConfigMapOps {
            key_for: move |accepted: &Arc<Accepted>| name(&key_options, &accepted.uid),
            write_one: move |accepted: Arc<Accepted>, previous: Option<ConfigMap>| {
                let client = write_client.clone();
                let options = write_options.clone();
                let versions = write_versions.clone();
                async move { write(&client, &options, &versions, &accepted, previous).await }
            },
            prune_one: move |map: ConfigMap| {
                let client = prune_client.clone();
                let options = prune_options.clone();
                let versions = prune_versions.clone();
                async move { prune(&client, &options, &versions, map).await }
            },
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::references::test_fixtures::obj;
    use serde_json::json;

    #[test]
    fn gateway_checkpoint_stores_1mib_wasm_compressed_and_restores_legacy_data() {
        let mut options = Options::for_test();
        options.namespaces.clear();
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        while wasm.len() < 1024 * 1024 {
            wasm.extend_from_slice(b"gateway-wasm-module-chunk-0123456789abcdef");
        }
        wasm.truncate(1024 * 1024);
        let base_accepted = |uid: &str, name: &str, reference: &str, cm_uid: &str| Accepted {
            schema: 2,
            gateway_uid: "gw-uid-1".into(),
            namespace: "app".into(),
            name: name.into(),
            kind: "HTTPRoute".into(),
            uid: uid.into(),
            reference: reference.into(),
            configmap_uid: cm_uid.into(),
            source: String::new(),
            format: crate::script::PluginFormat::Wasm,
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
        let mut accepted = base_accepted("rt-uid-1", "api", "plugin-cm/router.wasm", "cm-uid-1");
        accepted.source_b64 = crate::script::encode_base64(&wasm);
        accepted.config_json = Some(r#"{"mode":"canary"}"#.into());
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
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-uid-1"}
            }))],
        );
        resources.insert(
            "ConfigMap".into(),
            vec![obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": name(&options, &accepted.uid),
                    "namespace": options.publish_namespace,
                    "labels": {LABEL: scope(&options)}
                },
                "binaryData": binary_data_json
            }))],
        );
        let route_obj = |rname: &str, ruid: &str| {
            (*obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": rname, "namespace": "app", "uid": ruid}
            })))
            .clone()
        };
        let restored = restore(
            &resources,
            &options,
            &route_obj("api", "rt-uid-1"),
            "HTTPRoute",
        )
        .expect("compressed Gateway checkpoint must restore");
        assert!(restored == accepted);
        assert_eq!(restored.decode_bytes().unwrap(), wasm);

        // Legacy `data["accepted.json"]` checkpoint must also restore cleanly.
        let mut legacy = base_accepted(
            "rt-uid-legacy",
            "legacy",
            "plugin-cm/router.rgl",
            "cm-uid-2",
        );
        legacy.format = crate::script::PluginFormat::Rgl;
        legacy.source = "function on_request() return route.pass() end".into();
        resources.push(
            "ConfigMap",
            obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": name(&options, &legacy.uid),
                    "namespace": options.publish_namespace,
                    "labels": {LABEL: scope(&options)}
                },
                "data": {crate::ingress::k8s::CHECKPOINT_DATA: serde_json::to_string(&legacy).unwrap()}
            })),
        );
        let restored_legacy = restore(
            &resources,
            &options,
            &route_obj("legacy", "rt-uid-legacy"),
            "HTTPRoute",
        )
        .expect("legacy Gateway checkpoint must restore");
        assert!(restored_legacy == legacy);
    }
}
