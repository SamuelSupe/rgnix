use super::{
    Options, Resources,
    k8s::{
        CHECKPOINT_CONCURRENCY as CONCURRENCY, CHECKPOINT_DATA as DATA,
        CHECKPOINT_TIMEOUT as TIMEOUT, delete_configmap_guarded, short_digest as digest,
        upsert_configmap,
    },
};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream};
use k8s_openapi::api::{
    core::v1::ConfigMap,
    networking::v1::{Ingress, IngressSpec},
};
use kube::{Api, Client, ResourceExt, api::ListParams};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
        match self.schema {
            1 => self.format == crate::script::PluginFormat::Rgl && self.source_b64.is_empty(),
            2 => {
                if self.format.is_wasm() {
                    !self.source_b64.is_empty()
                        && self.source.is_empty()
                        && crate::script::decode_base64(&self.source_b64).is_ok()
                } else {
                    self.source_b64.is_empty()
                }
            }
            _ => false,
        }
    }
    pub(crate) fn decode_bytes(&self) -> Result<Vec<u8>> {
        if self.format.is_wasm() && !self.source_b64.is_empty() {
            crate::script::decode_base64(&self.source_b64)
        } else {
            Ok(self.source.as_bytes().to_vec())
        }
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
}

pub(crate) fn name(class: &str, uid: &str) -> String {
    format!("rgnix-state-{}", digest(&format!("{class}/{uid}")))
}

pub(crate) fn restore(
    resources: &Resources,
    options: &Options,
    uid: &str,
    plugin_uid: &str,
) -> Option<Accepted> {
    let expected = name(&options.class, uid);
    let class_digest = digest(&options.class);
    let map = resources.maps.iter().find(|map| {
        map.namespace().as_deref() == Some(&options.publish_namespace)
            && map.name_any() == expected
            && map.labels().get(LABEL) == Some(&class_digest)
    })?;
    let data = map.data.as_ref()?.get(DATA)?;
    if data.len() > 900 * 1024 {
        return None;
    }
    let accepted: Accepted = serde_json::from_str(data).ok()?;
    (accepted.is_valid_schema()
        && accepted.body_policy.validate()
        && super::policy::parse(&accepted.policy).is_ok()
        && accepted.uid == uid
        && accepted.class == options.class
        && accepted.plugin_uid == plugin_uid)
        .then_some(accepted)
}

pub(super) async fn persist(
    client: Client,
    options: &Options,
    desired: &BTreeMap<String, Accepted>,
) -> Result<()> {
    let api = Api::<ConfigMap>::namespaced(client.clone(), &options.publish_namespace);
    let label = digest(&options.class);
    let existing = tokio::time::timeout(
        TIMEOUT,
        api.list(&ListParams::default().labels(&format!("{LABEL}={label}"))),
    )
    .await
    .context("listing Ingress checkpoints timed out")??;
    let mut stale: BTreeMap<_, _> = existing
        .into_iter()
        .filter(|map| {
            map.labels().get(LABEL) == Some(&label) && map.name_any().starts_with("rgnix-state-")
        })
        .map(|map| (map.name_any(), map))
        .collect();
    let writes: Vec<_> = desired
        .values()
        .map(|accepted| {
            let key = name(&options.class, &accepted.uid);
            let previous = stale.remove(&key);
            let (client, api, label) = (&client, &api, &label);
            async move {
                let result = tokio::time::timeout(
                    TIMEOUT,
                    persist_one(client, api, options, label, accepted, previous),
                )
                .await
                .context("checkpoint write timed out")
                .and_then(|r| r);
                (key, result)
            }
        })
        .collect();
    let mut failures = 0;
    // A rejected or stalled tenant must not cancel the remaining writes or cleanup.
    let mut writes = stream::iter(writes).buffer_unordered(CONCURRENCY);
    while let Some((key, result)) = writes.next().await {
        if let Err(error) = result {
            failures += 1;
            log::warn!("Ingress checkpoint {key}: {error:#}");
        }
    }
    let mut deletes = stream::iter(stale.into_iter().map(|(key, map)| {
        let (client, api) = (&client, &api);
        async move {
            let result = tokio::time::timeout(TIMEOUT, prune_one(client, api, &key, map))
                .await
                .context("checkpoint cleanup timed out")
                .and_then(|r| r);
            (key, result)
        }
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some((key, result)) = deletes.next().await {
        if let Err(error) = result {
            failures += 1;
            log::warn!("Ingress checkpoint cleanup {key}: {error:#}");
        }
    }
    ensure!(
        failures == 0,
        "{failures} Ingress checkpoint operations failed"
    );
    Ok(())
}

async fn persist_one(
    client: &Client,
    api: &Api<ConfigMap>,
    options: &Options,
    label: &str,
    accepted: &Accepted,
    previous: Option<ConfigMap>,
) -> Result<()> {
    let data = serde_json::to_string(accepted)?;
    ensure!(
        data.len() <= 900 * 1024,
        "accepted Ingress checkpoint exceeds 900 KiB"
    );
    if previous
        .as_ref()
        .and_then(|m| m.data.as_ref())
        .and_then(|d| d.get(DATA))
        == Some(&data)
    {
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
            m.uid().as_deref() == Some(&accepted.plugin_uid)
                && if accepted.format.is_wasm() {
                    m.binary_data
                        .as_ref()
                        .and_then(|d| d.get(map_key))
                        .zip(accepted.decode_bytes().ok())
                        .is_some_and(|(actual, expected)| actual.0 == expected)
                } else {
                    m.data.as_ref().and_then(|d| d.get(map_key)) == Some(&accepted.source)
                }
        }) {
            return Ok(());
        }
    }
    let key = name(&options.class, &accepted.uid);
    upsert_configmap(
        api,
        &key,
        Some(&options.publish_namespace),
        LABEL,
        label,
        data,
        previous,
    )
    .await
}

async fn prune_one(client: &Client, api: &Api<ConfigMap>, key: &str, map: ConfigMap) -> Result<()> {
    if let Some(data) = map.data.as_ref().and_then(|d| d.get(DATA))
        && let Ok(accepted) = serde_json::from_str::<Accepted>(data)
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
            && source.uid().as_deref() == Some(&accepted.plugin_uid)
            && (source
                .data
                .as_ref()
                .is_some_and(|d| d.contains_key(map_key))
                || source
                    .binary_data
                    .as_ref()
                    .is_some_and(|d| d.contains_key(map_key)))
        {
            // This replica may not have observed the latest Ingress yet.
            return Ok(());
        }
    }
    delete_configmap_guarded(api, key, &map).await
}
