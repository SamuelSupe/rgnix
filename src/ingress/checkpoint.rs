use super::{
    Options,
    k8s::{
        CheckpointConfigMapOps, CheckpointScope, checkpoint_binary_data_matches,
        configmap_has_plugin_key, decode_checkpoint_from_configmap, delete_configmap_guarded,
        encode_accepted_binary_data, run_checkpoint_configmap_sync, short_digest as digest,
        upsert_checkpoint_configmap,
    },
};
use crate::runtime::Shared;
use anyhow::Result;
use k8s_openapi::api::{
    core::v1::ConfigMap,
    networking::v1::{Ingress, IngressSpec},
};
use kube::{Api, Client, ResourceExt};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

const LABEL: &str = "rgnix.io/checkpoint-class";

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct Accepted {
    pub schema: u8,
    pub class: String,
    pub uid: String,
    pub namespace: String,
    pub name: String,
    pub reference: String,
    pub plugin_uid: String,
    pub source: String,
    #[serde(default)]
    pub format: crate::script::PluginFormat,
    #[serde(default)]
    pub source_b64: String,
    #[serde(default)]
    pub config_json: Option<String>,
    pub spec: IngressSpec,
    #[serde(default)]
    pub body_policy: crate::body::BodyPolicy,
    #[serde(default)]
    pub policy: BTreeMap<String, String>,
}
impl Accepted {
    pub(crate) fn is_valid_schema(&self) -> bool {
        super::k8s::valid_checkpoint_schema(
            self.schema,
            self.format,
            &self.source,
            &self.source_b64,
            "",
            "",
        )
    }
    pub(crate) fn decode_bytes(&self) -> Result<Vec<u8>> {
        super::k8s::decode_checkpoint_bytes(self.format, &self.source, &self.source_b64)
    }
    pub(crate) fn source_len(&self) -> usize {
        if self.format.is_wasm() && !self.source_b64.is_empty() {
            crate::script::decode_base64(&self.source_b64)
                .map(|b| b.len())
                .unwrap_or(usize::MAX)
        } else {
            self.source.len()
        }
    }
    pub(crate) fn encode_binary_data(&self) -> Result<BTreeMap<String, Vec<u8>>> {
        encode_accepted_binary_data(self, self.format, &self.source_b64, |m| {
            m.source_b64.clear()
        })
    }
    pub(crate) fn check_size(&self) -> Result<()> {
        self.encode_binary_data().map(|_| ())
    }
}

pub(crate) fn name(class: &str, uid: &str) -> String {
    format!("rgnix-state-{}", digest(&format!("{class}/{uid}")))
}

pub(crate) fn restore_indexed(
    maps_by_key: &std::collections::HashMap<(String, String), &std::sync::Arc<ConfigMap>>,
    options: &Options,
    uid: &str,
    plugin_uid: &str,
) -> Option<Accepted> {
    let expected = name(&options.class, uid);
    let class_digest = digest(&options.class);
    let map = maps_by_key
        .get(&(options.publish_namespace.clone(), expected))
        .copied()
        .filter(|map| map.labels().get(LABEL) == Some(&class_digest))?;
    let accepted: Accepted = decode_checkpoint_from_configmap(map, |a: &mut Accepted, wasm| {
        a.source_b64 = crate::script::encode_base64(&wasm);
    })?;
    (accepted.is_valid_schema()
        && accepted.body_policy.validate()
        && super::policy::parse(&accepted.policy).is_ok()
        && accepted.uid == uid
        && accepted.class == options.class
        && accepted.plugin_uid == plugin_uid)
        .then_some(accepted)
}

#[cfg(test)]
pub(crate) fn restore(
    resources: &super::Resources,
    options: &Options,
    uid: &str,
    plugin_uid: &str,
) -> Option<Accepted> {
    let maps_by_key: std::collections::HashMap<(String, String), &std::sync::Arc<ConfigMap>> =
        resources
            .maps
            .iter()
            .filter_map(|m| Some(((m.namespace()?, m.name_any()), m)))
            .collect();
    restore_indexed(&maps_by_key, options, uid, plugin_uid)
}

pub(super) async fn run(
    client: Client,
    options: Options,
    desired: tokio::sync::watch::Receiver<BTreeMap<String, Accepted>>,
    shared: Arc<Shared>,
    shutdown: crate::runtime::ShutdownWatch,
) {
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    let label = digest(&options.class);
    let key_class = options.class.clone();
    let write_client = client.clone();
    let write_api = api.clone();
    let write_options = options.clone();
    let write_label = label.clone();
    let prune_client = client;
    let prune_api = api.clone();
    run_checkpoint_configmap_sync(
        api,
        CheckpointScope {
            kind_label: "Ingress",
            label_key: LABEL,
            label_value: label,
            name_prefix: "rgnix-state-",
        },
        desired,
        shared,
        shutdown,
        CheckpointConfigMapOps {
            key_for: move |accepted: &Accepted| name(&key_class, &accepted.uid),
            write_one: move |accepted: Accepted, previous: Option<ConfigMap>| {
                let client = write_client.clone();
                let api = write_api.clone();
                let options = write_options.clone();
                let label = write_label.clone();
                async move { persist_one(&client, &api, &options, &label, &accepted, previous).await }
            },
            prune_one: move |map: ConfigMap| {
                let key = map.name_any();
                let client = prune_client.clone();
                let api = prune_api.clone();
                async move { prune_one(&client, &api, &key, map).await }
            },
        },
    )
    .await;
}

async fn persist_one(
    client: &Client,
    api: &Api<ConfigMap>,
    options: &Options,
    label: &str,
    accepted: &Accepted,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let binary_data = accepted.encode_binary_data()?;
    if checkpoint_binary_data_matches(previous.as_ref(), &binary_data) {
        return Ok(());
    }
    // Read the checkpoint before verifying its source; replace then uses resourceVersion CAS.
    // This prevents a lagging replica from overwriting a newer accepted configuration.
    let ingress = Api::<Ingress>::namespaced(client.clone(), &accepted.namespace)
        .get_opt(&accepted.name)
        .await?;
    let Some(ingress) = ingress else {
        return Ok(());
    };
    if ingress.uid().as_deref() != Some(&accepted.uid)
        || ingress.spec.as_ref() != Some(&accepted.spec)
        || ingress
            .annotations()
            .get("rgnix.io/script")
            .map(String::as_str)
            .unwrap_or("")
            != accepted.reference
        || super::policy::annotations(ingress.annotations()) != accepted.policy
        || crate::body::BodyPolicy::from_annotations(ingress.annotations()).ok()
            != Some(accepted.body_policy)
    {
        return Ok(());
    }
    if !accepted.reference.is_empty() {
        let Some((map_name, map_key)) = accepted.reference.split_once('/') else {
            return Ok(());
        };
        let source = Api::<ConfigMap>::namespaced(client.clone(), &accepted.namespace)
            .get_opt(map_name)
            .await?;
        if !source.is_some_and(|m| {
            super::k8s::configmap_matches_plugin(
                &m,
                &accepted.plugin_uid,
                map_key,
                accepted.format,
                &accepted.source,
                &accepted.source_b64,
            )
        }) {
            return Ok(());
        }
    }
    let key = name(&options.class, &accepted.uid);
    upsert_checkpoint_configmap(
        api,
        &key,
        Some(&options.publish_namespace),
        LABEL,
        label,
        binary_data,
        previous,
    )
    .await
}

async fn prune_one(client: &Client, api: &Api<ConfigMap>, key: &str, map: ConfigMap) -> Result<()> {
    if let Some(accepted) = decode_checkpoint_from_configmap(&map, |a: &mut Accepted, wasm| {
        a.source_b64 = crate::script::encode_base64(&wasm);
    }) && accepted.is_valid_schema()
        && let Some(ingress) = Api::<Ingress>::namespaced(client.clone(), &accepted.namespace)
            .get_opt(&accepted.name)
            .await?
        && ingress.uid().as_deref() == Some(&accepted.uid)
    {
        if accepted.plugin_uid == "builtin"
            && !super::policy::annotations(ingress.annotations()).is_empty()
        {
            return Ok(());
        }
        if let Some(reference) = ingress.annotations().get("rgnix.io/script")
            && let Some((map_name, map_key)) = reference.split_once('/')
            && let Some(source) = Api::<ConfigMap>::namespaced(client.clone(), &accepted.namespace)
                .get_opt(map_name)
                .await?
            && configmap_has_plugin_key(
                &source,
                &accepted.plugin_uid,
                map_key,
                accepted.format.is_wasm(),
            )
        {
            // This replica may not have observed the latest Ingress yet.
            return Ok(());
        }
    }
    delete_configmap_guarded(api, key, &map).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::{ByteString, apimachinery::pkg::apis::meta::v1::ObjectMeta};
    use std::sync::Arc;

    fn base_accepted(
        options: &Options,
        uid: &str,
        name: &str,
        reference: &str,
        plugin_uid: &str,
        format: crate::script::PluginFormat,
    ) -> Accepted {
        Accepted {
            schema: 2,
            class: options.class.clone(),
            uid: uid.into(),
            namespace: "app".into(),
            name: name.into(),
            reference: reference.into(),
            plugin_uid: plugin_uid.into(),
            source: String::new(),
            format,
            source_b64: String::new(),
            config_json: None,
            spec: IngressSpec::default(),
            body_policy: Default::default(),
            policy: BTreeMap::new(),
        }
    }

    fn restore_single(
        options: &Options,
        accepted: &Accepted,
        data: Option<BTreeMap<String, String>>,
        binary_data: Option<BTreeMap<String, ByteString>>,
    ) -> Option<Accepted> {
        let cm_name = name(&options.class, &accepted.uid);
        let cm = Arc::new(ConfigMap {
            metadata: ObjectMeta {
                name: Some(cm_name.clone()),
                namespace: Some(options.publish_namespace.clone()),
                labels: Some(BTreeMap::from([(LABEL.into(), digest(&options.class))])),
                ..Default::default()
            },
            data,
            binary_data,
            ..Default::default()
        });
        let index =
            std::collections::HashMap::from([((options.publish_namespace.clone(), cm_name), &cm)]);
        restore_indexed(&index, options, &accepted.uid, &accepted.plugin_uid)
    }

    #[test]
    fn compressed_binary_data_checkpoint_handles_1mib_wasm_and_restores_legacy_data() {
        let options = Options::for_test();
        // 1 MiB synthetic Wasm payload (previously expanded to 1.33 MiB base64 > 900 KiB cap).
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        while wasm.len() < 1024 * 1024 {
            wasm.extend_from_slice(b"wasm-section-payload-0123456789abcdef");
        }
        wasm.truncate(1024 * 1024);
        let mut accepted = base_accepted(
            &options,
            "ing-uid-1",
            "web",
            "plugin-cm/router.wasm",
            "cm-uid-1",
            crate::script::PluginFormat::Wasm,
        );
        accepted.source_b64 = crate::script::encode_base64(&wasm);
        let encoded = accepted
            .encode_binary_data()
            .expect("1 MiB Wasm should fit compressed");
        assert!(encoded.contains_key(super::super::k8s::CHECKPOINT_BINARY_DATA));
        assert!(encoded.contains_key(super::super::k8s::CHECKPOINT_WASM_GZ));

        let restored = restore_single(
            &options,
            &accepted,
            None,
            Some(
                encoded
                    .into_iter()
                    .map(|(k, v)| (k, ByteString(v)))
                    .collect(),
            ),
        )
        .expect("compressed binaryData checkpoint must restore");
        assert!(restored == accepted);
        assert_eq!(restored.decode_bytes().unwrap(), wasm);

        // Legacy uncompressed `data["accepted.json"]` checkpoint must remain readable.
        let mut legacy = base_accepted(
            &options,
            "ing-uid-legacy",
            "legacy",
            "plugin-cm/script.rgl",
            "cm-uid-legacy",
            crate::script::PluginFormat::Rgl,
        );
        legacy.source = "function on_request() return route.pass() end".into();
        let restored_legacy = restore_single(
            &options,
            &legacy,
            Some(BTreeMap::from([(
                super::super::k8s::CHECKPOINT_DATA.into(),
                serde_json::to_string(&legacy).unwrap(),
            )])),
            None,
        )
        .expect("legacy data checkpoint must remain readable");
        assert!(restored_legacy == legacy);

        // Truly incompressible >960 KiB payload fails `check_size()` cleanly (both preview & live).
        let mut rng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut incompressible = vec![0u8; 1000 * 1024];
        for b in &mut incompressible {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng & 0xff) as u8;
        }
        let mut oversized = accepted;
        oversized.source_b64 = crate::script::encode_base64(&incompressible);
        assert!(
            oversized.check_size().is_err(),
            "incompressible >960 KiB payload must fail check_size() upfront"
        );
    }
}
