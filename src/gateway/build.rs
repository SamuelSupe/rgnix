use super::references::{
    allows, certificate, find, listener_route_kinds, objects, permitted, text,
};
use super::{
    CONTROLLER, GROUP,
    controller::{Options, Resources},
    routes::{self, Entry, ListenerRoutes, Routing},
    spec::{Reference, RouteSpec},
    status::{Update, condition},
};
use crate::{model::*, runtime::Shared, script::CompiledScript};
use anyhow::{Context, Result, ensure};
use k8s_openapi::api::{
    core::v1::{Secret, Service},
    discovery::v1::EndpointSlice,
    networking::v1::{IngressServiceBackend, ServiceBackendPort},
};
use kube::{ResourceExt, core::DynamicObject};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
};

type TypedEntries<T> = HashMap<usize, (Arc<DynamicObject>, Arc<T>)>;

#[derive(Clone, Default)]
struct TypedCache {
    services: TypedEntries<Service>,
    slices: TypedEntries<EndpointSlice>,
    secrets: TypedEntries<Secret>,
}

fn convert_cached<T: serde::de::DeserializeOwned>(
    items: &[Arc<DynamicObject>],
    prev: &TypedEntries<T>,
) -> (Vec<Arc<T>>, TypedEntries<T>) {
    let mut out = Vec::with_capacity(items.len());
    let mut next = HashMap::with_capacity(items.len());
    for obj in items {
        let key = Arc::as_ptr(obj) as usize;
        if let Some((cached_dyn, cached_typed)) = prev.get(&key)
            && Arc::ptr_eq(cached_dyn, obj)
        {
            out.push(cached_typed.clone());
            next.insert(key, (cached_dyn.clone(), cached_typed.clone()));
            continue;
        }
        if let Ok(value) = serde_json::to_value(obj)
            && let Ok(parsed) = serde_json::from_value::<T>(value)
        {
            let arc = Arc::new(parsed);
            out.push(arc.clone());
            next.insert(key, (obj.clone(), arc));
        }
    }
    (out, next)
}

#[derive(Clone, Default)]
pub(crate) struct History {
    scripts: BTreeMap<String, GoodScript>,
    pending_restores: BTreeSet<String>,
    pub(crate) strict: BTreeSet<String>,
    typed: TypedCache,
}
#[derive(Clone)]
struct GoodScript {
    reference: String,
    configmap_uid: String,
    format: crate::script::PluginFormat,
    artifact_url: String,
    artifact_sha256: String,
    spec: RouteSpec,
    script: Arc<CompiledScript>,
    source_bytes: usize,
    annotations: BTreeMap<String, String>,
    accepted: Arc<super::checkpoint::Accepted>,
}
impl GoodScript {
    fn source_still_valid(
        &self,
        resources: &Resources,
        ns: &str,
        object: &DynamicObject,
        policy_script: Option<&super::route_policy::ScriptSpec>,
    ) -> bool {
        if let Some(ps) = policy_script {
            if let Some(artifact) = &ps.artifact {
                return !self.artifact_url.is_empty()
                    && self.artifact_url == artifact.url
                    && crate::script::artifact::parse_sha256_hex(&artifact.sha256)
                        .is_ok_and(|(_, hex)| hex == self.artifact_sha256);
            }
            if let (Some(cm), Some(key)) = (&ps.config_map_ref, &ps.key) {
                let reference = format!("{cm}/{key}");
                return self.reference == reference
                    && find(resources, "ConfigMap", ns, cm).is_some_and(|map| {
                        map.uid().as_deref() == Some(&self.configmap_uid)
                            && (map.data["data"][key].is_string()
                                || map.data["binaryData"][key].is_string())
                    });
            }
            return false;
        }
        object.annotations().get("rgnix.io/script") == Some(&self.reference)
            && self.reference.split_once('/').is_some_and(|(name, key)| {
                find(resources, "ConfigMap", ns, name).is_some_and(|map| {
                    map.uid().as_deref() == Some(&self.configmap_uid)
                        && (map.data["data"][key].is_string()
                            || map.data["binaryData"][key].is_string())
                })
            })
    }
}
impl History {
    pub(super) fn checkpoints(&self) -> super::checkpoint::Desired {
        self.scripts
            .iter()
            .map(|(uid, script)| (uid.clone(), script.accepted.clone()))
            .collect()
    }
}
pub(crate) struct Built {
    pub snapshot: RuntimeSnapshot,
    pub updates: Vec<Update>,
}

fn conditions(
    object: &DynamicObject,
    accepted: bool,
    reason: &str,
    message: &str,
    resolved: bool,
    ref_reason: &str,
) -> Vec<Value> {
    vec![
        condition(object, "Accepted", accepted, reason, message),
        condition(
            object,
            "ResolvedRefs",
            resolved,
            ref_reason,
            if resolved {
                "References resolved"
            } else if ref_reason == "InvalidRouteKinds" {
                "Listener allows an unsupported route kind"
            } else {
                "A backend or certificate reference cannot be used"
            },
        ),
    ]
}

fn read_configmap_plugin(
    map: &DynamicObject,
    key: &str,
) -> Result<(Vec<u8>, crate::script::PluginFormat)> {
    crate::ingress::k8s::read_plugin_parts(
        map.data["data"].get(key).and_then(|v| v.as_str()),
        None,
        map.data["binaryData"].get(key).and_then(|v| v.as_str()),
        key,
    )
}

fn secret_data_field(secret: &DynamicObject, key: &str) -> Option<Vec<u8>> {
    let b64 = secret.data["data"].get(key)?.as_str()?;
    crate::script::decode_base64(b64).ok()
}

fn extract_pull_auth(
    resources: &Resources,
    ns: &str,
    secret_name: &str,
    artifact_url: &str,
) -> Result<crate::script::artifact::PullAuth> {
    let secret = find(resources, "Secret", ns, secret_name)
        .with_context(|| format!("artifact pullSecretRef {secret_name} missing"))?;
    if let Some(raw) = secret_data_field(secret, ".dockerconfigjson")
        .or_else(|| secret_data_field(secret, ".dockercfg"))
    {
        return crate::script::artifact::parse_dockerconfigjson(&raw, artifact_url);
    }
    if let Some(token) = secret_data_field(secret, "token") {
        let token = String::from_utf8(token).context("pull secret token must be UTF-8")?;
        return Ok(crate::script::artifact::PullAuth::Bearer(token));
    }
    if let (Some(u), Some(p)) = (
        secret_data_field(secret, "username"),
        secret_data_field(secret, "password"),
    ) {
        return Ok(crate::script::artifact::PullAuth::Basic {
            username: String::from_utf8(u).context("pull secret username must be UTF-8")?,
            password: String::from_utf8(p).context("pull secret password must be UTF-8")?,
        });
    }
    anyhow::bail!(
        "pullSecretRef {secret_name} must contain .dockerconfigjson, token, or username/password"
    )
}

fn extract_public_key_pem(resources: &Resources, ns: &str, name: &str) -> Result<Vec<u8>> {
    if let Some(secret) = find(resources, "Secret", ns, name) {
        for key in ["public.pem", "key.pem", "tls.crt"] {
            if let Some(bytes) = secret_data_field(secret, key) {
                return Ok(bytes);
            }
        }
        if let Some(obj) = secret.data["data"].as_object()
            && let Some((_, v)) = obj.iter().next()
            && let Some(b64) = v.as_str()
        {
            return crate::script::decode_base64(b64);
        }
        anyhow::bail!("signature publicKeyRef Secret {name} contains no key");
    }
    let cm = find(resources, "ConfigMap", ns, name)
        .with_context(|| format!("signature publicKeyRef {name} missing"))?;
    for key in ["public.pem", "key.pem", "tls.crt"] {
        if let Some(text) = cm.data["data"].get(key).and_then(|v| v.as_str()) {
            return Ok(text.as_bytes().to_vec());
        }
        if let Some(b64) = cm.data["binaryData"].get(key).and_then(|v| v.as_str()) {
            return crate::script::decode_base64(b64);
        }
    }
    if let Some(obj) = cm.data["data"].as_object()
        && let Some((_, v)) = obj.iter().next()
        && let Some(s) = v.as_str()
    {
        return Ok(s.as_bytes().to_vec());
    }
    anyhow::bail!("signature publicKeyRef ConfigMap {name} contains no key")
}

fn script(
    resources: &Resources,
    object: &DynamicObject,
    mut spec: RouteSpec,
    shared: &Shared,
    history: &mut History,
    quota: Option<&crate::tenancy::Quota>,
    owner: (&Options, &str, Option<&super::route_policy::ScriptSpec>),
) -> Result<(RouteSpec, Option<Arc<CompiledScript>>, bool)> {
    let uid = object.uid().unwrap_or_default();
    let ns = object.namespace().unwrap_or_default();
    let ann_ref = object.annotations().get("rgnix.io/script").cloned();
    ensure!(
        ann_ref.is_none() || owner.2.is_none(),
        "RoutePolicy script cannot be combined with rgnix.io/script annotation"
    );
    let gateway_uid = find(resources, "Gateway", &owner.0.namespace, &owner.0.name)
        .and_then(|g| g.uid())
        .unwrap_or_default();
    if let Some(policy_script) = owner.2
        && let Some(artifact) = &policy_script.artifact
    {
        ensure!(
            quota.is_none_or(|q| q.allow_scripts),
            "namespace scripts are disabled"
        );
        let (sha_bytes, sha_hex) = crate::script::artifact::parse_sha256_hex(&artifact.sha256)?;
        let max_bytes = quota.map_or(crate::script::artifact::MAX_ARTIFACT_BYTES, |q| {
            q.max_wasm_bytes
        });
        let pull_auth = artifact
            .pull_secret_ref
            .as_deref()
            .map(|name| extract_pull_auth(resources, &ns, name, &artifact.url))
            .transpose()?;
        let public_key_pem = artifact
            .signature
            .as_ref()
            .map(|sig| extract_public_key_pem(resources, &ns, &sig.public_key_ref))
            .transpose()?;
        let inline_signature_b64 = artifact
            .signature
            .as_ref()
            .and_then(|sig| sig.value.clone());
        let req = crate::script::artifact::ArtifactRequest {
            namespace: ns.clone(),
            url: artifact.url.clone(),
            sha256: sha_bytes,
            sha256_hex: sha_hex.clone(),
            max_bytes,
            pull_auth,
            public_key_pem,
            inline_signature_b64,
        };
        let reference = format!("artifact:{sha_hex}");
        if !history.strict.contains(&uid)
            && !history.scripts.contains_key(&uid)
            && let Some(accepted) = super::checkpoint::restore(resources, owner.0, object, owner.1)
            && accepted.artifact_url == artifact.url
            && accepted.artifact_sha256 == sha_hex
            && let Ok(cached_bytes) = shared.artifacts.fetch_or_get(
                req.clone(),
                &owner.0.artifact_policy,
                Some(&shared.compiler),
            )
        {
            match shared.compiler.for_tenant(
                &ns,
                &cached_bytes,
                crate::script::PluginFormat::Wasm,
                quota.map_or(60, |q| q.max_compilations_per_minute),
                !history.strict.is_empty(),
            ) {
                Ok(script) => {
                    history.scripts.insert(
                        uid.clone(),
                        GoodScript {
                            reference: accepted.reference.clone(),
                            configmap_uid: String::new(),
                            format: crate::script::PluginFormat::Wasm,
                            artifact_url: accepted.artifact_url.clone(),
                            artifact_sha256: accepted.artifact_sha256.clone(),
                            spec: accepted.spec.clone(),
                            script,
                            source_bytes: cached_bytes.len(),
                            annotations: accepted.annotations.clone(),
                            accepted: Arc::new(accepted),
                        },
                    );
                }
                Err(error) if error.is::<crate::script::PendingCompilation>() => {
                    history.pending_restores.insert(uid.clone());
                }
                Err(_) => {}
            }
        }
        let fetched = shared
            .artifacts
            .fetch_or_get(req, &owner.0.artifact_policy, Some(&shared.compiler))
            .and_then(|bytes| {
                let compiled = shared.compiler.for_tenant(
                    &ns,
                    &bytes,
                    crate::script::PluginFormat::Wasm,
                    quota.map_or(60, |q| q.max_compilations_per_minute),
                    !history.strict.is_empty(),
                )?;
                Ok((bytes.len(), compiled))
            });
        return match fetched {
            Ok((source_bytes, script)) => {
                history.pending_restores.remove(&uid);
                let accepted = super::checkpoint::Accepted {
                    schema: 2,
                    gateway_uid,
                    namespace: ns,
                    name: object.name_any(),
                    kind: owner.1.into(),
                    uid: uid.clone(),
                    reference: reference.clone(),
                    configmap_uid: String::new(),
                    source: String::new(),
                    format: crate::script::PluginFormat::Wasm,
                    source_b64: String::new(),
                    artifact_url: artifact.url.clone(),
                    artifact_sha256: sha_hex.clone(),
                    config_json: policy_script
                        .config
                        .as_ref()
                        .and_then(|c| serde_json::to_string(c).ok()),
                    spec: spec.clone(),
                    annotations: super::checkpoint::annotations(object),
                };
                let accepted = match history.scripts.get(&uid) {
                    Some(previous) if *previous.accepted == accepted => previous.accepted.clone(),
                    _ => {
                        accepted.check_size()?;
                        Arc::new(accepted)
                    }
                };
                history.scripts.insert(
                    uid,
                    GoodScript {
                        reference,
                        configmap_uid: String::new(),
                        format: crate::script::PluginFormat::Wasm,
                        artifact_url: artifact.url.clone(),
                        artifact_sha256: sha_hex,
                        spec: spec.clone(),
                        script: script.clone(),
                        source_bytes,
                        annotations: object.annotations().clone(),
                        accepted,
                    },
                );
                Ok((spec, Some(script), false))
            }
            Err(error) => {
                ensure!(
                    !history.strict.contains(&uid),
                    "plugin artifact resolution failed: {error:#}"
                );
                let previous = history
                    .scripts
                    .get(&uid)
                    .filter(|s| s.artifact_url == artifact.url && s.artifact_sha256 == sha_hex)
                    .with_context(|| format!("plugin artifact resolution failed: {error:#}"))?;
                ensure!(
                    quota.is_none_or(|q| previous.source_bytes <= q.max_wasm_bytes),
                    "retained script exceeds the current namespace quota"
                );
                spec = previous.spec.clone();
                Ok((spec, Some(previous.script.clone()), true))
            }
        };
    }

    let policy_ref = owner.2.and_then(|s| {
        Some(format!(
            "{}/{}",
            s.config_map_ref.as_deref()?,
            s.key.as_deref()?
        ))
    });
    let Some(reference) = ann_ref.or(policy_ref) else {
        history.scripts.remove(&uid);
        return Ok((spec, None, false));
    };
    ensure!(
        quota.is_none_or(|q| q.allow_scripts),
        "namespace scripts are disabled"
    );
    let (name, key) = reference
        .split_once('/')
        .context("script must be configmap/key")?;
    let map = find(resources, "ConfigMap", &ns, name).context("plugin ConfigMap missing")?;
    let (source_bytes, format) = read_configmap_plugin(map, key)?;
    let max_bytes = if format.is_wasm() {
        quota.map_or(1024 * 1024, |q| q.max_wasm_bytes)
    } else {
        quota.map_or(256 * 1024, |q| q.max_script_bytes)
    };
    ensure!(
        source_bytes.len() <= max_bytes,
        "script exceeds namespace size limit"
    );
    let map_uid = map.uid().unwrap_or_default();
    if !history.strict.contains(&uid)
        && !history.scripts.contains_key(&uid)
        && let Some(accepted) = super::checkpoint::restore(resources, owner.0, object, owner.1)
        && accepted.reference == reference
        && accepted.configmap_uid == map_uid
        && let Ok(accepted_bytes) = accepted.decode_bytes()
        && accepted_bytes.len() <= max_bytes
    {
        match shared.compiler.for_tenant(
            &ns,
            &accepted_bytes,
            accepted.format,
            quota.map_or(60, |q| q.max_compilations_per_minute),
            !history.strict.is_empty(),
        ) {
            Ok(script) => {
                history.scripts.insert(
                    uid.clone(),
                    GoodScript {
                        reference: accepted.reference.clone(),
                        configmap_uid: accepted.configmap_uid.clone(),
                        format: accepted.format,
                        artifact_url: String::new(),
                        artifact_sha256: String::new(),
                        spec: accepted.spec.clone(),
                        script,
                        source_bytes: accepted_bytes.len(),
                        annotations: accepted.annotations.clone(),
                        accepted: Arc::new(accepted),
                    },
                );
            }
            Err(error) if error.is::<crate::script::PendingCompilation>() => {
                history.pending_restores.insert(uid.clone());
            }
            Err(_) => {}
        }
    }
    let static_check = if !format.is_wasm()
        && let Some(ps) = owner.2
    {
        let mut allowed = BTreeSet::new();
        for rule in &spec.rules {
            for b in &rule.backend_refs {
                if let Some(port) = b.port {
                    let b_ns = b.namespace.as_deref().unwrap_or(&ns);
                    allowed.insert(format!("{b_ns}/{}:{port}", b.name));
                    if b_ns == ns {
                        allowed.insert(format!("{}:{port}", b.name));
                    }
                }
            }
        }
        let capabilities = ps.capabilities.clone().unwrap_or_default();
        let opts = crate::script::CompileOptions {
            strict_null_check: ps.strict_null_check,
            allowed_backends: (!allowed.is_empty()).then_some(allowed),
            capabilities: Some(capabilities),
        };
        std::str::from_utf8(&source_bytes)
            .map_err(anyhow::Error::from)
            .and_then(|src| crate::script::compile_with_options(src, &opts).map(|_| ()))
    } else {
        Ok(())
    };
    let compiled_result = static_check.and_then(|()| {
        shared.compiler.for_tenant(
            &ns,
            &source_bytes,
            format,
            quota.map_or(60, |q| q.max_compilations_per_minute),
            !history.strict.is_empty(),
        )
    });
    match compiled_result {
        Ok(script) => {
            history.pending_restores.remove(&uid);
            let (source_text, source_b64) = if format.is_wasm() {
                (String::new(), crate::script::encode_base64(&source_bytes))
            } else {
                (String::from_utf8(source_bytes.clone())?, String::new())
            };
            let accepted = super::checkpoint::Accepted {
                schema: 2,
                gateway_uid,
                namespace: ns,
                name: object.name_any(),
                kind: owner.1.into(),
                uid: uid.clone(),
                reference: reference.clone(),
                configmap_uid: map_uid.clone(),
                source: source_text,
                format,
                source_b64,
                artifact_url: String::new(),
                artifact_sha256: String::new(),
                config_json: owner
                    .2
                    .and_then(|s| s.config.as_ref())
                    .and_then(|c| serde_json::to_string(c).ok()),
                spec: spec.clone(),
                annotations: super::checkpoint::annotations(object),
            };
            let accepted = match history.scripts.get(&uid) {
                Some(previous) if *previous.accepted == accepted => previous.accepted.clone(),
                _ => {
                    accepted.check_size()?;
                    Arc::new(accepted)
                }
            };
            history.scripts.insert(
                uid,
                GoodScript {
                    reference: reference.clone(),
                    configmap_uid: map_uid,
                    format,
                    artifact_url: String::new(),
                    artifact_sha256: String::new(),
                    spec: spec.clone(),
                    script: script.clone(),
                    source_bytes: source_bytes.len(),
                    annotations: object.annotations().clone(),
                    accepted,
                },
            );
            Ok((spec, Some(script), false))
        }
        Err(error) => {
            ensure!(
                !history.strict.contains(&uid),
                "plugin compilation failed: {error:#}"
            );
            let previous = history
                .scripts
                .get(&uid)
                .filter(|s| s.reference == reference && s.configmap_uid == map_uid)
                .with_context(|| format!("plugin compilation failed: {error:#}"))?;
            let prev_limit = if previous.format.is_wasm() {
                quota.map_or(1024 * 1024, |q| q.max_wasm_bytes)
            } else {
                quota.map_or(256 * 1024, |q| q.max_script_bytes)
            };
            ensure!(
                previous.source_bytes <= prev_limit,
                "retained script exceeds the current namespace quota"
            );
            spec = previous.spec.clone();
            Ok((spec, Some(previous.script.clone()), true))
        }
    }
}

fn settings(
    object: &DynamicObject,
    options: &Options,
    quota: Option<&crate::tenancy::Quota>,
    grpc: bool,
    resources: &crate::ingress::Resources,
    backends: &crate::ingress::BackendResources<'_>,
) -> Result<(Settings, crate::backend::Options, bool)> {
    let annotations = crate::ingress::policy::annotations(object.annotations());
    ensure!(
        !annotations.contains_key("rgnix.io/client-ca-secret")
            && !annotations.contains_key("rgnix.io/verify-client"),
        "frontend client certificate policy is not supported on Gateway routes"
    );
    let (mut settings, backend, tls) = crate::ingress::policy::parse(&annotations)?;
    let access = settings.identity.access.clone();
    settings.identity = options.identity_policy.clone();
    settings.identity.access = access;
    crate::ingress::policy::apply_resources(
        &mut settings,
        &annotations,
        resources,
        backends,
        &object.namespace().unwrap_or_default(),
    )?;
    if grpc {
        settings.upstream.protocol = crate::upstream::Protocol::Http2;
    }
    if let Some(quota) = quota {
        quota.constrain(&mut settings);
    }
    Ok((settings, backend, tls))
}

pub(super) fn parent_targets(parent: &Reference, route_ns: &str, options: &Options) -> bool {
    parent.group.as_deref().unwrap_or(GROUP) == GROUP
        && parent.kind.as_deref().unwrap_or("Gateway") == "Gateway"
        && parent.namespace.as_deref().unwrap_or(route_ns) == options.namespace
        && parent.name == options.name
}

/// Lexicographic ordering key isomorphic to `(ts.is_none(), ts.utc_nanos)` so
/// timestamped cluster routes strictly beat untimestamped drafts (CE-20) and
/// subsecond/timezone-offset timestamps compare in exact chronological order.
pub(crate) fn canonical_timestamp_order(
    ts: Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
) -> String {
    match ts {
        Some(t) => {
            const EPOCH_BIAS: i128 = 100_000_000_000;
            let secs = (i128::from(t.0.timestamp()) + EPOCH_BIAS).max(0) as u128;
            let nanos = t.0.timestamp_subsec_nanos();
            format!("0:{secs:020}.{nanos:09}")
        }
        None => "1".to_owned(),
    }
}

pub(crate) fn build(
    resources: &Resources,
    options: &Options,
    shared: &Shared,
    mut history: History,
) -> (Built, History) {
    history.pending_restores.clear();
    let mut snapshot = RuntimeSnapshot::empty(Listener::controller_bindings(
        &shared.snapshot.load().listeners,
    ));
    snapshot.ready = false;
    snapshot.gateway = Some(Routing::default());
    let mut updates = vec![];
    for class in objects(resources, "GatewayClass")
        .iter()
        .filter(|class| text(&class.data["spec"], "controllerName", "") == CONTROLLER)
    {
        let accepted = class.data["spec"]
            .get("parametersRef")
            .is_none_or(Value::is_null);
        let (reason, message) = if accepted {
            (
                "Accepted",
                "GatewayClass accepted for pre-provisioned Gateways",
            )
        } else {
            (
                "InvalidParameters",
                "GatewayClass parametersRef is unsupported",
            )
        };
        updates.push(Update::new(
            "GatewayClass",
            class,
            json!({
                "conditions": [condition(class, "Accepted", accepted, reason, message)]
            }),
        ));
    }
    let Some(gateway) = find(resources, "Gateway", &options.namespace, &options.name) else {
        history.scripts.clear();
        return (Built { snapshot, updates }, history);
    };
    let class_name = text(&gateway.data["spec"], "gatewayClassName", "");
    let class = find(resources, "GatewayClass", "", class_name);
    let owned = class.is_some_and(|c| text(&c.data["spec"], "controllerName", "") == CONTROLLER);
    if !owned {
        history.scripts.clear();
        return (Built { snapshot, updates }, history);
    }
    let class = class.unwrap();
    let class_valid = class.data["spec"]
        .get("parametersRef")
        .is_none_or(Value::is_null);
    let spec = &gateway.data["spec"];
    let experiments_disabled = gateway
        .annotations()
        .get("rgnix.io/experiments-disabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let gateway_tls_policy = crate::ingress::policy::parse_listener_tls_policy(
        &crate::ingress::policy::annotations(gateway.annotations()),
    );
    let gateway_valid = class_valid
        && gateway_tls_policy.is_ok()
        && spec.as_object().is_some_and(|s| {
            s.keys()
                .all(|k| ["gatewayClassName", "listeners"].contains(&k.as_str()))
        });
    if let Ok(Some(policy)) = gateway_tls_policy {
        for l in snapshot.listeners.iter_mut().filter(|l| l.tls) {
            l.tls_policy = policy.clone();
        }
    }
    let listeners = spec["listeners"].as_array().cloned().unwrap_or_default();
    let mut listener_statuses = vec![];
    let mut active = vec![];
    let mut seen = BTreeSet::new();
    for (index, listener) in listeners.iter().enumerate() {
        let name = text(listener, "name", "");
        let hostname = text(listener, "hostname", "");
        let protocol = text(listener, "protocol", "");
        let port = listener["port"].as_u64().unwrap_or(0);
        let (supported_kinds, invalid_route_kinds) = listener_route_kinds(listener);
        let address = snapshot
            .listeners
            .iter()
            .find(|l| {
                (protocol == "HTTP" && !l.tls && port == u64::from(options.http_port))
                    || (protocol == "HTTPS" && l.tls && port == u64::from(options.https_port))
            })
            .map(|l| l.address);
        let mut valid = gateway_valid
            && address.is_some()
            && (hostname.is_empty() || routes::valid_hostname(hostname));
        valid &= listener.as_object().is_some_and(|o| {
            o.keys().all(|k| {
                [
                    "name",
                    "hostname",
                    "port",
                    "protocol",
                    "tls",
                    "allowedRoutes",
                ]
                .contains(&k.as_str())
            })
        });
        let unique = seen.insert((port, hostname));
        valid &= unique;
        let mut reason = if valid {
            "Accepted"
        } else if !matches!(protocol, "HTTP" | "HTTPS") {
            "UnsupportedProtocol"
        } else if address.is_none() {
            "PortUnavailable"
        } else {
            "UnsupportedValue"
        };
        let mut message = if valid {
            "Listener accepted".into()
        } else {
            "Listener requires a unique hostname, HTTP/HTTPS and a configured external port; unsupported fields are rejected".into()
        };
        let mut resolved = true;
        let mut ref_reason = "ResolvedRefs";
        if valid
            && protocol == "HTTPS"
            && let Err(error) = certificate(
                resources,
                gateway,
                listener,
                &mut snapshot,
                address.unwrap(),
            )
        {
            resolved = false;
            valid = false;
            reason = "Invalid";
            message = format!("{error:#}");
            ref_reason = if message.contains("RefNotPermitted") {
                "RefNotPermitted"
            } else {
                "InvalidCertificateRef"
            };
        }
        if protocol == "HTTP" && listener.get("tls").is_some_and(|v| !v.is_null()) {
            valid = false;
            reason = "UnsupportedValue";
            message = "HTTP listener cannot configure TLS".into();
        }
        if resolved && invalid_route_kinds {
            resolved = false;
            ref_reason = "InvalidRouteKinds";
        }
        let mut conditions = conditions(gateway, valid, reason, &message, resolved, ref_reason);
        conditions.push(condition(
            gateway,
            "Programmed",
            valid,
            if valid { "Programmed" } else { "Invalid" },
            &message,
        ));
        let supported_kinds: Vec<_> = supported_kinds
            .into_iter()
            .map(|kind| json!({"group": GROUP, "kind": kind}))
            .collect();
        listener_statuses.push(json!({
            "name": name,
            "supportedKinds": supported_kinds,
            "attachedRoutes": 0,
            "conditions": conditions
        }));
        // Retain the hostname even when its TLS configuration is invalid, preventing fallback to a broader listener.
        // Never overwrite an earlier accepted listener with a duplicate invalid listener on the same (port, hostname).
        if unique && let Some(address) = address {
            let routing = snapshot.gateway.as_mut().unwrap();
            routing.listeners.push(ListenerRoutes {
                address,
                hostname: hostname.into(),
                entries: vec![],
            });
            active.push((index, routing.listeners.len() - 1, valid));
        }
    }
    let (services, next_services) =
        convert_cached(objects(resources, "Service"), &history.typed.services);
    let (slices, next_slices) =
        convert_cached(objects(resources, "EndpointSlice"), &history.typed.slices);
    let (secrets, next_secrets) =
        convert_cached(objects(resources, "Secret"), &history.typed.secrets);
    history.typed = TypedCache {
        services: next_services,
        slices: next_slices,
        secrets: next_secrets,
    };
    let dependencies = crate::ingress::Resources {
        ingresses: vec![],
        classes: vec![],
        services,
        slices,
        secrets,
        maps: vec![],
    };
    let backend_index =
        crate::ingress::BackendResources::new(&dependencies.services, &dependencies.slices)
            .with_secrets(&dependencies.secrets);
    let tls_policies = super::tls_policy::Policies::build(resources, options, &mut updates);
    let route_policies = super::route_policy::Policies::build(resources, options, &mut updates);
    let (peer_ips, budget_replicas) = ready_gateway_peers(
        &dependencies.slices,
        &options.publish_namespace,
        &options.publish_service,
    );
    shared.taint_gossip.update_k8s_peers(&peer_ips);
    let security_policies =
        super::security_policy::Policies::build(resources, options, &backend_index, &mut updates);
    let mut policy_observations = PolicyObservations::new();
    let controls = shared.controls.active.load_full();
    let tenants = controls.tenant_policy.as_ref();
    let domain_grants = tenants.and_then(|p| p.domains.as_ref());
    let empty_domain_owners = BTreeMap::<String, String>::new();
    let mut counts = BTreeMap::<String, (usize, usize, BTreeSet<String>)>::new();
    let mut domains = BTreeMap::new();
    let mut live_scripts = BTreeSet::new();
    let mut route_objects: Vec<_> = ["HTTPRoute", "GRPCRoute"]
        .into_iter()
        .flat_map(|kind| objects(resources, kind).iter().map(move |o| (kind, o)))
        .collect();
    // Timestamped cluster routes strictly sort ahead of untimestamped drafts (CE-20).
    route_objects.sort_by_key(|(_, o)| {
        (
            o.creation_timestamp().is_none(),
            o.creation_timestamp(),
            o.namespace(),
            o.name_any(),
        )
    });
    for (kind, object) in route_objects {
        let ns = object.namespace().unwrap_or_default();
        let parsed = serde_json::from_value::<RouteSpec>(object.data["spec"].clone());
        let raw_parents: Vec<Reference> = parsed
            .as_ref()
            .map(|s| s.parent_refs.clone())
            .unwrap_or_else(|_| {
                serde_json::from_value(object.data["spec"]["parentRefs"].clone())
                    .unwrap_or_default()
            });
        let parents: Vec<_> = raw_parents
            .into_iter()
            .filter(|p| parent_targets(p, &ns, options))
            .collect();
        if parents.is_empty() {
            if object.data["status"]["parents"]
                .as_array()
                .is_some_and(|parents| {
                    parents.iter().any(|p| {
                        p["controllerName"] == CONTROLLER
                            && super::status::owns_parent(&p["parentRef"], object, options)
                    })
                })
            {
                updates.push(Update::new(kind, object, json!({"parents":[]})));
            }
            continue;
        }
        let uid = object.uid().unwrap_or_default();
        live_scripts.insert(uid.clone());
        let previous_script = history.scripts.get(&uid).cloned();
        let quota = tenants.and_then(|p| p.quota(&ns));
        let effective_hosts_for = |target: &RouteSpec| -> Vec<String> {
            let route_hosts = if target.hostnames.is_empty() {
                vec![String::new()]
            } else {
                target.hostnames.clone()
            };
            let mut effective_hosts = BTreeSet::new();
            for parent in &parents {
                for (listener_index, _, _) in &active {
                    let listener = &listeners[*listener_index];
                    if parent
                        .section_name
                        .as_ref()
                        .is_some_and(|s| s != text(listener, "name", ""))
                        || parent
                            .port
                            .is_some_and(|p| Some(u64::from(p)) != listener["port"].as_u64())
                        || !allows(resources, listener, &options.namespace, &ns, kind)
                    {
                        continue;
                    }
                    for h in &route_hosts {
                        if let Some(host) = routes::intersect(text(listener, "hostname", ""), h) {
                            effective_hosts.insert(host);
                        }
                    }
                }
            }
            effective_hosts.into_iter().collect()
        };
        let quota_metrics_for = |target: &RouteSpec| -> (usize, BTreeSet<String>) {
            let backends: BTreeSet<_> = target
                .rules
                .iter()
                .flat_map(|r| r.all_backends())
                .map(|b| {
                    format!(
                        "{}/{}:{}",
                        b.namespace.as_deref().unwrap_or(&ns),
                        b.name,
                        b.port.unwrap_or(0)
                    )
                })
                .collect();
            let matches = target
                .rules
                .iter()
                .map(|r| r.matches.len().max(1))
                .sum::<usize>()
                * target.hostnames.len().max(1)
                * active.len().max(1);
            (matches, backends)
        };
        let within_quota = |target: &RouteSpec,
                            counts: &BTreeMap<String, (usize, usize, BTreeSet<String>)>|
         -> bool {
            quota.is_none_or(|q| {
                let count = counts.get(&ns);
                let c0 = count.map_or(0, |c| c.0);
                let c1 = count.map_or(0, |c| c.1);
                let c2 = count.map(|c| &c.2);
                let (matches, backends) = quota_metrics_for(target);
                let added_backends = backends
                    .iter()
                    .filter(|b| c2.is_none_or(|set| !set.contains(*b)))
                    .count();
                c0 < q.max_ingresses
                    && c1 + matches <= q.max_routes
                    && c2.map_or(0, BTreeSet::len) + added_backends <= q.max_backends
            })
        };
        let mut stale = false;
        let mut rejected_spec = None;
        let mut evict_retained_script = false;
        let prepared = (|| -> Result<_> {
            ensure!(
                options.namespaces.is_empty() || options.namespaces.contains(&ns),
                "namespace is outside watch scope"
            );
            ensure!(
                tenants.is_none() || quota.is_some(),
                "namespace denied by administrator policy"
            );
            let spec = parsed?;
            ensure!(
                spec.rules.len() <= 64
                    && spec.hostnames.len() <= 16
                    && spec.parent_refs.len() <= 16,
                "route specification exceeds limits"
            );
            ensure!(
                spec.rules
                    .iter()
                    .all(|r| r.matches.len() <= 8 && r.backend_refs.len() <= 16),
                "route rule matches or backendRefs exceed limits"
            );
            ensure!(
                spec.hostnames.iter().all(|h| routes::valid_hostname(h)),
                "invalid route hostname"
            );
            // Enforce explicit administrator domain grants on live spec (including multi-label
            // wildcards). Without explicit grants, Gateway `allowedRoutes` governs cross-namespace
            // attachment and multiple authorized namespaces may share a hostname on disjoint matches.
            if let Some(grants) = domain_grants {
                let hosts_vec = effective_hosts_for(&spec);
                if !hosts_vec.is_empty() {
                    crate::tenancy::domains::check_gateway(
                        &ns,
                        &hosts_vec,
                        Some(grants),
                        &empty_domain_owners,
                    )?;
                }
            }
            // Validate quota, path matchers, AND rule filters before arming fail-closed
            // `rejected_spec` so over-quota or malformed routes cannot inject entries or panic.
            let initial_within_quota = within_quota(&spec, &counts);
            let initial_rules_valid = spec.rules.iter().all(|rule| {
                rule.matches
                    .iter()
                    .cloned()
                    .chain(if rule.matches.is_empty() {
                        Some(Default::default())
                    } else {
                        None
                    })
                    .all(|m| {
                        m.path_match(kind == "GRPCRoute").is_ok_and(|path| {
                            routes::filters(
                                rule,
                                80,
                                matches!(
                                    path,
                                    PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                                ),
                            )
                            .is_ok()
                        })
                    })
            });
            let policy_script = route_policies.script_spec(&ns, kind, &object.name_any());
            // Fail closed before `script()` ONLY when the route carries a RoutePolicy script
            // dependency or explicit auth annotations; an ordinary `rgnix.io/script` route
            // whose ConfigMap was deleted/recreated with invalid code and no valid checkpoint
            // must be rejected (`Accepted=False`) without shadowing broader routes.
            let has_policy_or_auth = policy_script.is_some()
                || object.annotations().keys().any(|k| {
                    matches!(
                        k.as_str(),
                        "rgnix.io/auth-service"
                            | "rgnix.io/jwt-secret"
                            | "rgnix.io/jwt-jwks-configmap"
                            | "rgnix.io/jwt-jwks-url"
                    )
                });
            if initial_within_quota && initial_rules_valid && has_policy_or_auth {
                rejected_spec = Some(spec.clone());
            }
            let (plugin_config, raw_params_val) = if let Some(ps) = policy_script {
                let inline_val = ps.config.clone().unwrap_or_else(|| json!({}));
                let ref_val = if let Some(cfg_ref) = &ps.config_ref {
                    let cm = find(resources, "ConfigMap", &ns, &cfg_ref.config_map_ref)
                        .with_context(|| {
                            format!(
                                "script configRef ConfigMap {} missing",
                                cfg_ref.config_map_ref
                            )
                        })?;
                    let raw = cm.data["data"][&cfg_ref.key].as_str().with_context(|| {
                        format!(
                            "script configRef key {} missing in {}",
                            cfg_ref.key, cfg_ref.config_map_ref
                        )
                    })?;
                    Some(
                        serde_json::from_str::<serde_json::Value>(raw)
                            .context("script configRef value must be valid JSON")?,
                    )
                } else {
                    None
                };
                if ps.config.is_some()
                    || ref_val.is_some()
                    || !ps.metrics.is_empty()
                    || ps.fuel.is_some()
                {
                    let cfg =
                        crate::script::PluginConfig::from_value(&inline_val, ref_val.as_ref())?
                            .with_policy(&ps.metrics, ps.fuel)?;
                    let effective_val = ref_val.or_else(|| ps.config.clone());
                    (Some(Arc::new(cfg)), effective_val)
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let (spec, script, retained) = script(
                resources,
                object,
                spec,
                shared,
                &mut history,
                quota,
                (options, kind, policy_script),
            )?;
            stale = retained;
            // Re-validate explicit administrator domain grants on the EFFECTIVE spec (including any
            // retained checkpointed `previous.spec`) so a revoked domain grant cannot be hijacked
            // via script retention.
            if retained && let Some(grants) = domain_grants {
                let hosts_vec = effective_hosts_for(&spec);
                if !hosts_vec.is_empty()
                    && let Err(err) = crate::tenancy::domains::check_gateway(
                        &ns,
                        &hosts_vec,
                        Some(grants),
                        &empty_domain_owners,
                    )
                {
                    evict_retained_script = true;
                    return Err(err);
                }
            }
            ensure!(
                within_quota(&spec, &counts),
                "namespace configuration quota exceeded"
            );
            let mut accepted_object = (**object).clone();
            if retained && let Some(previous) = history.scripts.get(&uid) {
                accepted_object.metadata.annotations = Some(previous.annotations.clone());
            }
            for rule in &spec.rules {
                ensure!(
                    kind != "GRPCRoute" || rule.timeouts.is_none(),
                    "GRPCRoute timeouts are not supported"
                );
                ensure!(
                    kind != "GRPCRoute" || rule.retry.is_none(),
                    "GRPCRoute retry is not supported"
                );
                if let Some(retry) = &rule.retry {
                    validate_gateway_retry(retry)?;
                }
                ensure!(
                    rule.mirror().is_none() || quota.is_none_or(|q| q.allow_mirroring),
                    "administrator policy forbids mirroring"
                );
                ensure!(
                    rule.name
                        .as_deref()
                        .is_none_or(crate::tenancy::namespace_name),
                    "invalid rule name"
                );
                for matcher in rule
                    .matches
                    .iter()
                    .cloned()
                    .chain(if rule.matches.is_empty() {
                        Some(Default::default())
                    } else {
                        None
                    })
                {
                    let path = matcher.path_match(kind == "GRPCRoute")?;
                    routes::filters(
                        rule,
                        80,
                        matches!(
                            path,
                            PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                        ),
                    )?;
                }
            }
            // An unavailable auth dependency must not expose a broader unauthenticated route.
            rejected_spec = Some(spec.clone());
            let (mut settings, mut backend_opts, backend_tls) = settings(
                &accepted_object,
                options,
                quota,
                kind == "GRPCRoute",
                &dependencies,
                &backend_index,
            )?;
            let mut traffic = accepted_object
                .annotations()
                .get("rgnix.io/traffic-policy")
                .map(|v| crate::rollout::Policy::parse(v))
                .transpose()?;
            route_policies.apply(
                (&ns, kind, &object.name_any()),
                &mut settings,
                &mut backend_opts,
                &mut traffic,
                (&dependencies, &backend_index),
                options,
            )?;
            if tenants.is_some()
                && let Some(ext) = &settings.traffic.external_rate
            {
                ext.validate_kubernetes_namespace(&ns)?;
            }
            crate::ingress::policy::bind_controller_storage(
                &mut settings,
                options.cache_zone.as_ref(),
                options.upload_temp_dir.as_deref(),
            )?;
            if let Some(quota) = quota {
                quota.constrain(&mut settings);
            }
            settings.experiment.experiments_disabled |= experiments_disabled;
            if let Some(guard) = settings.experiment.mirror_guard.as_mut() {
                guard.scale_for_replicas(budget_replicas);
            }
            let mut declared_backends = BTreeSet::new();
            for rule in &spec.rules {
                for b in &rule.backend_refs {
                    if let Some(port) = b.port {
                        let b_ns = b.namespace.as_deref().unwrap_or(&ns);
                        declared_backends.insert(format!("{b_ns}/{}:{port}", b.name));
                        if b_ns == ns {
                            declared_backends.insert(format!("{}:{port}", b.name));
                        }
                    }
                }
            }
            if let Some(fb) = settings.script_policy.fallback_backend.as_deref() {
                ensure!(
                    declared_backends.contains(fb),
                    "RoutePolicy script.fallbackBackend {fb:?} is not a declared backendRef in this route"
                );
            }
            if let Some(params_val) = &raw_params_val
                && let Some(decl) =
                    crate::model::DeclarativeExperiment::from_params_value(params_val)?
            {
                decl.validate_against(&settings.script_policy.capabilities, |b| {
                    declared_backends.contains(b)
                })?;
                if decl.needs_body {
                    ensure!(
                        settings.body_policy.inspection != crate::body::Inspection::Off,
                        "declarative params.json json_eq requires RoutePolicy body.mode=full or prefix"
                    );
                }
                settings.experiment.declarative = Some(Arc::new(decl));
            }
            if let Some(cfg) = &plugin_config
                && let Some(exp_str) = cfg.lookup("expires_at")
            {
                let exp_unix = crate::model::ExperimentPolicy::validate_expires_at(
                    exp_str,
                    settings.experiment.max_experiment_ttl_secs,
                )
                .context("invalid params.json expires_at")?;
                settings.experiment.expires_at_unix = Some(
                    settings
                        .experiment
                        .expires_at_unix
                        .map_or(exp_unix, |p| p.min(exp_unix)),
                );
            }
            if let Some(cfg) = &plugin_config
                && let Some(warmup_str) = cfg.lookup("warmup_until")
            {
                let warmup_unix = crate::model::parse_rfc3339_unix(warmup_str)
                    .context("invalid params.json warmup_until")?;
                if let Some(exp_unix) = settings.experiment.expires_at_unix {
                    ensure!(
                        warmup_unix <= exp_unix,
                        "params.json warmup_until ({warmup_str}) must not exceed expires_at"
                    );
                }
                settings.experiment.warmup_until_unix = Some(warmup_unix);
            }
            let disabled_by_params = plugin_config
                .as_ref()
                .is_some_and(|c| c.lookup("enabled") == Some("false"));
            if settings.experiment.max_experiment_ttl_secs.is_some()
                && !settings.experiment.experiments_disabled
                && !disabled_by_params
                && (script.is_some()
                    || settings.experiment.declarative.is_some()
                    || traffic.is_some())
            {
                ensure!(
                    settings.experiment.expires_at_unix.is_some(),
                    "RoutePolicy maxExperimentTtl requires expires_at in params.json or traffic.expiresAt"
                );
            }
            let settings = (settings, backend_opts, backend_tls, plugin_config);
            if let Some(traffic) = &traffic {
                ensure!(
                    !traffic.has_mirrors() || spec.rules.iter().all(|r| r.mirror().is_none()),
                    "standard RequestMirror and traffic-policy mirror cannot be combined"
                );
                ensure!(
                    !traffic.has_mirrors() || quota.is_none_or(|q| q.allow_mirroring),
                    "administrator policy forbids mirroring"
                );
                for rule in &spec.rules {
                    ensure!(
                        traffic
                            .services()
                            .all(|alias| rule.backend_refs.iter().any(|b| b
                                .namespace
                                .as_deref()
                                .unwrap_or(&ns)
                                == ns
                                && b.group.as_deref().unwrap_or("").is_empty()
                                && b.kind.as_deref().unwrap_or("Service") == "Service"
                                && alias == format!("{}:{}", b.name, b.port.unwrap_or(0)))),
                        "traffic policy targets must be numeric-port Service backendRefs in every rule in this namespace"
                    );
                    ensure!(
                        !rule.filters.iter().any(|f| f.type_ == "RequestRedirect"),
                        "traffic policy cannot be combined with RequestRedirect"
                    );
                }
            }
            Ok((spec, script, settings, traffic))
        })();
        if prepared.is_err() {
            let policy_script = route_policies.script_spec(&ns, kind, &object.name_any());
            let previous_script = (!evict_retained_script)
                .then_some(previous_script)
                .flatten()
                .filter(|previous| {
                    previous.source_still_valid(resources, &ns, object, policy_script)
                });
            if let Some(previous) = previous_script {
                history.scripts.insert(uid.clone(), previous);
            } else {
                history.scripts.remove(&uid);
            }
        }
        let rejected = if prepared.is_err() {
            rejected_spec
                .filter(|spec| {
                    within_quota(spec, &counts)
                        && domain_grants.is_none_or(|grants| {
                            let hosts_vec = effective_hosts_for(spec);
                            hosts_vec.is_empty()
                                || crate::tenancy::domains::check_gateway(
                                    &ns,
                                    &hosts_vec,
                                    Some(grants),
                                    &empty_domain_owners,
                                )
                                .is_ok()
                        })
                })
                .map(|spec| {
                    (
                        spec,
                        None,
                        (
                            Settings::default(),
                            crate::backend::Options::default(),
                            false,
                            None,
                        ),
                        None,
                    )
                })
        } else {
            None
        };
        let failed_policy = rejected.is_some();
        let plan = prepared.as_ref().ok().or(rejected.as_ref());
        // Charge namespace quotas ONLY when a route is actually programmed (either active or
        // fail-closed `rejected`), preventing unbounded fail-closed entry injection.
        if let Some((spec, _, _, _)) = plan {
            let (matches, backends) = quota_metrics_for(spec);
            let count = counts.entry(ns.clone()).or_default();
            count.0 += 1;
            count.1 += matches;
            count.2.extend(backends);
        }
        let mut parent_statuses = vec![];
        let mut programmed_listeners: BTreeSet<usize> = BTreeSet::new();
        let mut policy_programmed = false;
        for parent in parents {
            let mut accepted = false;
            let mut resolved = true;
            let mut ref_reason = "ResolvedRefs";
            let mut reason = "NoMatchingParent";
            let mut message = "No matching listener".to_owned();
            if let Some((
                spec,
                script,
                (settings, backend_options, backend_tls, plugin_config),
                traffic,
            )) = plan
            {
                for (listener_index, route_index, valid) in &active {
                    let listener = &listeners[*listener_index];
                    if parent
                        .section_name
                        .as_ref()
                        .is_some_and(|s| s != text(listener, "name", ""))
                        || parent
                            .port
                            .is_some_and(|p| Some(u64::from(p)) != listener["port"].as_u64())
                    {
                        continue;
                    }
                    if !allows(resources, listener, &options.namespace, &ns, kind) {
                        if !accepted {
                            reason = "NotAllowedByListeners";
                            message = "Listener does not allow this route".into();
                        }
                        continue;
                    }
                    let route_hosts = if spec.hostnames.is_empty() {
                        vec![String::new()]
                    } else {
                        spec.hostnames.clone()
                    };
                    let hosts: Vec<_> = route_hosts
                        .iter()
                        .filter_map(|h| routes::intersect(text(listener, "hostname", ""), h))
                        .collect();
                    if hosts.is_empty() {
                        if !accepted {
                            reason = "NoMatchingListenerHostname";
                            message = "Route and listener hostnames do not intersect".into();
                        }
                        continue;
                    }
                    accepted = !failed_policy;
                    reason = if failed_policy {
                        "UnsupportedValue"
                    } else {
                        "Accepted"
                    };
                    message = if stale {
                        "Previous valid plugin and route retained after compilation failure"
                    } else {
                        "Route accepted"
                    }
                    .into();
                    if failed_policy {
                        resolved = false;
                        ref_reason = "InvalidPolicy";
                        message = format!("{:#}", prepared.as_ref().err().unwrap());
                    } else {
                        domains
                            .entry(*listener_index)
                            .or_insert_with(BTreeSet::new)
                            .insert((kind, ns.clone(), object.name_any()));
                    }
                    // Duplicate or overlapping parentRefs targeting the same Gateway listener
                    // still receive accurate parent status, but must only program the listener once.
                    if !programmed_listeners.insert(*listener_index) {
                        continue;
                    }
                    for (rule_index, rule) in spec.rules.iter().enumerate() {
                        let mut weights = vec![];
                        let mut bindings = BTreeMap::new();
                        let mut mirror_backend = None;
                        for (backend, mirrored) in rule
                            .backend_refs
                            .iter()
                            .map(|b| (b, false))
                            .chain(rule.mirror().map(|m| (&m.backend_ref, true)))
                            .filter(|_| !failed_policy)
                        {
                            let weight = backend.weight.unwrap_or(1);
                            if weight == 0
                                && traffic.is_none()
                                && script.is_none()
                                && settings.experiment.declarative.is_none()
                                && !mirrored
                            {
                                continue;
                            }
                            let backend_ns = backend.namespace.as_deref().unwrap_or(&ns);
                            let key = format!(
                                "gateway:{uid}:{backend_ns}/{}:{}",
                                backend.name,
                                backend.port.unwrap_or(0)
                            );
                            let invalid = if !backend.group.as_deref().unwrap_or("").is_empty()
                                || backend.kind.as_deref().unwrap_or("Service") != "Service"
                            {
                                Some("InvalidKind")
                            } else if !permitted(
                                resources,
                                &ns,
                                kind,
                                backend_ns,
                                "Service",
                                &backend.name,
                            ) {
                                Some("RefNotPermitted")
                            } else if !backend.filters.is_empty() || backend.port.is_none() {
                                Some("UnsupportedValue")
                            } else {
                                None
                            };
                            if let Some(error) = invalid {
                                resolved = false;
                                ref_reason = error;
                                if !mirrored {
                                    weights.push((None, weight));
                                }
                                continue;
                            }
                            let reference = IngressServiceBackend {
                                name: backend.name.clone(),
                                port: Some(ServiceBackendPort {
                                    name: None,
                                    number: backend.port.map(i32::from),
                                }),
                            };
                            let (mut backend_value, error) =
                                backend_index.resolve(backend_ns, &reference);
                            if error.is_some() {
                                resolved = false;
                                ref_reason = "BackendNotFound";
                                if !mirrored {
                                    weights.push((None, weight));
                                }
                                continue;
                            }
                            backend_value.tls = *backend_tls;
                            backend_value.options = backend_options.clone();
                            backend_value.profile = settings.upstream.clone();
                            backend_value.ca_pem = settings.upstream.ca_pem.clone();
                            if let Some(name) = &settings.upstream.server_name {
                                backend_value.hostname = name.clone();
                            }
                            let svc_obj = backend_index.service(backend_ns, &backend.name);
                            let svc_labels = svc_obj.and_then(|s| s.metadata.labels.as_ref());
                            backend_value.tags = crate::backend::BackendTags {
                                variant: Some(
                                    svc_labels
                                        .and_then(|l| l.get("rgnix.io/variant"))
                                        .cloned()
                                        .unwrap_or_else(|| backend.name.clone()),
                                ),
                                version: svc_labels.and_then(|l| {
                                    l.get("app.kubernetes.io/version")
                                        .or_else(|| l.get("version"))
                                        .cloned()
                                }),
                                commit: svc_labels.and_then(|l| l.get("rgnix.io/git-sha")).cloned(),
                            };
                            let service_port = svc_obj
                                .and_then(|s| s.spec.as_ref())
                                .and_then(|s| s.ports.as_ref())
                                .and_then(|ports| {
                                    ports.iter().find(|p| {
                                        Some(p.port) == backend.port.map(i32::from)
                                            && p.protocol.as_deref().unwrap_or("TCP") == "TCP"
                                    })
                                });
                            let tls = tls_policies.apply(
                                backend_ns,
                                &backend.name,
                                service_port.and_then(|p| p.name.as_deref()),
                                &mut backend_value,
                            );
                            if tls.is_err() {
                                resolved = false;
                                ref_reason = "InvalidCACertificateRef";
                                if !mirrored {
                                    weights.push((None, weight));
                                }
                                continue;
                            }
                            match service_port.and_then(|p| p.app_protocol.as_deref()) {
                                None | Some("kubernetes.io/ws") => {}
                                Some(protocol)
                                    if protocol.eq_ignore_ascii_case("http")
                                        || (backend_value.tls
                                            && protocol.eq_ignore_ascii_case("https")) => {}
                                Some("kubernetes.io/h2c") => {
                                    backend_value.profile.protocol =
                                        crate::upstream::Protocol::Http2
                                }
                                Some(_) => {
                                    resolved = false;
                                    ref_reason = "UnsupportedProtocol";
                                    if !mirrored {
                                        weights.push((None, weight));
                                    }
                                    continue;
                                }
                            }
                            if !valid {
                                continue;
                            }
                            snapshot
                                .backends
                                .entry(key.clone())
                                .or_insert_with(|| Arc::new(backend_value));
                            if mirrored {
                                mirror_backend = Some(key);
                                continue;
                            }
                            bindings.insert(
                                format!("{backend_ns}/{}:{}", backend.name, backend.port.unwrap()),
                                key.clone(),
                            );
                            if backend_ns == ns {
                                bindings.insert(
                                    format!("{}:{}", backend.name, backend.port.unwrap()),
                                    key.clone(),
                                );
                            }
                            weights.push((Some(key), weight));
                        }
                        // Attachment and reference status still apply when a listener cannot serve traffic.
                        if !valid {
                            continue;
                        }
                        let rollout = traffic.as_ref().and_then(|policy| {
                            if !policy.services().all(|s| bindings.contains_key(s)) {
                                return None;
                            }
                            let state = shared.rollouts.get_for(
                                kind,
                                &format!("{ns}/{}", object.name_any()),
                                &uid,
                                policy.clone(),
                                bindings.clone(),
                            );
                            if state
                                .sync_progress(
                                    object
                                        .annotations()
                                        .get(crate::ingress::release::PROGRESS)
                                        .map(String::as_str),
                                )
                                .is_err()
                            {
                                return None;
                            }
                            if object.annotations().get("rgnix.io/rolled-back-revision")
                                == Some(&policy.revision)
                            {
                                state.force_rollback();
                            }
                            Some(state)
                        });
                        let invalid_traffic = traffic.is_some() && rollout.is_none();
                        if invalid_traffic {
                            resolved = false;
                            ref_reason = "BackendNotFound";
                            weights = vec![(None, 1)];
                            bindings.clear();
                        }
                        let mut route_defense = None;
                        if !failed_policy {
                            match security_policies.resolve_for_route(
                                &ns,
                                kind,
                                &object.name_any(),
                                &bindings,
                                &mut updates,
                                &mut snapshot.backends,
                            ) {
                                Ok(def) => route_defense = def,
                                Err(err) => {
                                    // Fail-closed: invalid SecurityPolicy blocks serving unprotected route.
                                    resolved = false;
                                    ref_reason = "InvalidSecurityPolicy";
                                    message = format!("{err:#}");
                                    weights = vec![(None, 1)];
                                    bindings.clear();
                                }
                            }
                        }
                        for (match_index, matcher) in rule
                            .matches
                            .iter()
                            .cloned()
                            .chain(if rule.matches.is_empty() {
                                Some(Default::default())
                            } else {
                                None
                            })
                            .enumerate()
                        {
                            let path = matcher.path_match(kind == "GRPCRoute").unwrap();
                            let mut policy = if failed_policy {
                                Default::default()
                            } else {
                                routes::filters(
                                    rule,
                                    listener["port"].as_u64().unwrap() as u16,
                                    matches!(
                                        path,
                                        PathMatch::IngressPrefix(_) | PathMatch::GatewayPrefix(_)
                                    ),
                                )
                                .unwrap_or_default()
                            };
                            policy.backends = weights.clone();
                            if let Some(mirror) = &mut policy.mirror {
                                mirror.backend = mirror_backend.clone();
                            }
                            if let Some(quota) = quota {
                                let ceiling =
                                    std::time::Duration::from_secs(quota.max_timeout_seconds);
                                policy.timeouts.request =
                                    policy.timeouts.request.map(|v| v.min(ceiling));
                                policy.timeouts.backend_request =
                                    policy.timeouts.backend_request.map(|v| v.min(ceiling));
                            }
                            let mut settings = settings.clone();
                            settings.defense = route_defense.clone();
                            if let Some(retry) = &rule.retry {
                                apply_gateway_retry(
                                    retry,
                                    &mut settings.proxy_request,
                                    options.upload_temp_dir.as_deref(),
                                );
                            }
                            settings.gateway = Some(policy);
                            let id = format!(
                                "{ns}/{}:gateway:{kind}:{listener_index}:{rule_index}:{match_index}",
                                object.name_any()
                            );
                            let route = Arc::new(Route {
                                metrics: Default::default(),
                                id: id.clone(),
                                namespace: Some(ns.clone()),
                                tenant: quota.map(|q| shared.tenants.tenant(&ns, q)),
                                rollout: rollout.clone(),
                                matcher: path,
                                action: Action::Unavailable,
                                settings,
                                script: if invalid_traffic {
                                    None
                                } else {
                                    script.clone()
                                },
                                plugin_config: plugin_config.clone(),
                                allowed_backends: bindings.clone(),
                            });
                            policy_programmed |= !invalid_traffic && !failed_policy;
                            for host in &hosts {
                                let routing = snapshot.gateway.as_mut().unwrap();
                                routing.listeners[*route_index].entries.push(Entry {
                                    hostname: host.clone(),
                                    matcher: matcher.clone(),
                                    grpc: kind == "GRPCRoute",
                                    order: (
                                        canonical_timestamp_order(object.creation_timestamp()),
                                        ns.clone(),
                                        object.name_any(),
                                        rule_index,
                                        match_index,
                                    ),
                                    route_id: id.clone(),
                                    route: route.clone(),
                                });
                                snapshot.hosts.push(VirtualHost {
                                    listener: routing.listeners[*route_index].address,
                                    names: vec![host.clone()],
                                    default: host.is_empty(),
                                    ingress: false,
                                    routes: vec![route.clone()],
                                    rewrites: vec![],
                                });
                            }
                        }
                    }
                }
            } else if let Err(error) = &prepared {
                reason = "UnsupportedValue";
                message = format!("{error:#}");
            }
            let mut route_conditions =
                conditions(object, accepted, reason, &message, resolved, ref_reason);
            if stale {
                route_conditions.push(condition(object, "rgnix.io/PluginReady", false, "CompilationFailed", "Previous valid plugin retained; current references and endpoint withdrawals still apply"));
            }
            parent_statuses.push(json!({"parentRef":parent,"controllerName":CONTROLLER,"conditions":route_conditions}));
        }
        if policy_programmed
            && !stale
            && let Ok((_, script, (settings, _, _, plugin_config), _)) = &prepared
        {
            let script_digest = script.as_ref().map(|s| s.digest.clone()).or_else(|| {
                settings
                    .experiment
                    .declarative
                    .as_ref()
                    .map(|d| d.digest.clone())
            });
            let params_digest = settings
                .experiment
                .declarative
                .as_ref()
                .map(|d| d.digest.clone())
                .or_else(|| {
                    plugin_config.as_ref().map(|c| {
                        let mut hex = String::with_capacity(64);
                        for b in c.digest {
                            use std::fmt::Write;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        hex
                    })
                });
            let owner = format!("{ns}/{}", object.name_any());
            let rollback_reason = shared.rollouts.rollback_status_for(kind, &owner);
            policy_observations.insert(
                (ns.clone(), kind.to_owned(), object.name_any()),
                PolicyObservation {
                    script_digest,
                    params_digest,
                    rollback_reason,
                },
            );
        }
        updates.push(Update::new(
            kind,
            object,
            json!({"parents": parent_statuses}),
        ));
    }
    enrich_policy_statuses(&mut updates, &policy_observations);
    history.scripts.retain(|uid, _| live_scripts.contains(uid));
    shared.tenants.retain(&counts.into_keys().collect());
    for (index, status) in listener_statuses.iter_mut().enumerate() {
        status["attachedRoutes"] = json!(domains.get(&index).map_or(0, BTreeSet::len));
    }
    let accepted_listeners = active.iter().filter(|(_, _, valid)| *valid).count();
    let listeners_ready = accepted_listeners > 0;
    snapshot.ready =
        listeners_ready && (shared.snapshot.load().ready || history.pending_restores.is_empty());
    let programmed = snapshot.ready;
    let (accepted_reason, accepted_message) =
        if !class_valid || spec["infrastructure"]["parametersRef"].is_object() {
            ("InvalidParameters", "Gateway parametersRef is unsupported")
        } else if !gateway_valid {
            ("UnsupportedValue", "Unsupported Gateway configuration")
        } else if accepted_listeners != listeners.len() || !listeners_ready {
            (
                "ListenersNotValid",
                "One or more Gateway listeners could not be accepted",
            )
        } else {
            ("Accepted", "All Gateway listeners accepted")
        };
    let (programmed_reason, programmed_message) = if programmed {
        ("Programmed", "Configuration published")
    } else if listeners_ready {
        ("Pending", "Waiting for accepted plugins to restore")
    } else {
        ("Invalid", "No valid listener")
    };
    updates.push(Update::new(
        "Gateway",
        gateway,
        json!({
            "listeners": listener_statuses,
            "conditions": [
                condition(gateway, "Accepted", listeners_ready, accepted_reason, accepted_message),
                condition(gateway, "Programmed", programmed, programmed_reason, programmed_message)
            ]
        }),
    ));
    (Built { snapshot, updates }, history)
}

// Gossip needs both address families. The mirror budget is shared by
// processes, so a dual-stack Pod receives a single share.
fn ready_gateway_peers(
    slices: &[Arc<k8s_openapi::api::discovery::v1::EndpointSlice>],
    namespace: &str,
    service: &str,
) -> (Vec<std::net::IpAddr>, usize) {
    let mut ready_addrs = BTreeSet::new();
    let mut pods = BTreeSet::new();
    let mut anonymous = BTreeSet::new();
    for slice in slices {
        let same_ns = slice.metadata.namespace.as_deref() == Some(namespace);
        let same_svc = slice
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("kubernetes.io/service-name"))
            .is_some_and(|s| s == service);
        if !same_ns || !same_svc {
            continue;
        }
        for ep in &slice.endpoints {
            let ready = ep.conditions.as_ref().and_then(|c| c.ready).unwrap_or(true);
            if !ready || ep.conditions.as_ref().and_then(|c| c.terminating) == Some(true) {
                continue;
            }
            let uid = ep
                .target_ref
                .as_ref()
                .and_then(|r| r.uid.as_deref())
                .filter(|u| !u.is_empty());
            for ip in ep
                .addresses
                .iter()
                .filter_map(|addr| addr.parse::<std::net::IpAddr>().ok())
            {
                ready_addrs.insert(ip);
                if let Some(uid) = uid {
                    pods.insert(uid);
                } else {
                    anonymous.insert(ip);
                }
            }
        }
    }
    (
        ready_addrs.into_iter().collect(),
        (pods.len() + anonymous.len()).max(1),
    )
}

struct PolicyObservation {
    script_digest: Option<String>,
    params_digest: Option<String>,
    rollback_reason: Option<String>,
}

type PolicyObservations = BTreeMap<(String, String, String), PolicyObservation>;

fn enrich_policy_statuses(updates: &mut [Update], observations: &PolicyObservations) {
    for update in updates.iter_mut() {
        let security = update.kind == super::security_policy::SECURITY_POLICY_KIND;
        if !security && update.kind != super::route_policy::POLICY_KIND {
            continue;
        }
        // Only enrich Accepted RoutePolicies so Conflicted/Invalid policies never falsely
        // report `rgnix.io/Converged=True` or another policy's `observedScriptDigest`.
        let accepted = update.status["ancestors"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|a| a["conditions"].as_array())
            .is_some_and(|cs| {
                cs.iter().any(|c| {
                    c["type"].as_str() == Some("Accepted") && c["status"].as_str() == Some("True")
                })
            });
        if !accepted {
            continue;
        }
        let Some((kind, name)) = super::references::policy_target(&update.object) else {
            continue;
        };
        let key = (update.object.namespace().unwrap_or_default(), kind, name);
        if security {
            if key.1 != "Gateway" && !observations.contains_key(&key) {
                let status = &mut update.status;
                status
                    .as_object_mut()
                    .unwrap()
                    .retain(|k, _| matches!(k.as_str(), "ancestors" | "readyReplicas"));
                let condition = &mut status["ancestors"][0]["conditions"][1];
                condition["status"] = json!("Unknown");
                condition["reason"] = json!("Pending");
                condition["message"] = json!("Target route is not programmed");
            }
            continue;
        }
        let Some(PolicyObservation {
            script_digest,
            params_digest,
            rollback_reason,
        }) = observations.get(&key)
        else {
            continue;
        };
        if let Some(obj) = update.status.as_object_mut() {
            if let Some(d) = script_digest {
                obj.insert("observedScriptDigest".into(), json!(d));
            }
            if let Some(d) = params_digest {
                obj.insert("observedParamsDigest".into(), json!(d));
            }
            obj.insert("rollbackActive".into(), json!(rollback_reason.is_some()));
            if let Some(reason) = rollback_reason {
                obj.insert("rollbackReason".into(), json!(reason));
                if let Some(conds) = obj
                    .get_mut("ancestors")
                    .and_then(Value::as_array_mut)
                    .and_then(|a| a.first_mut())
                    .and_then(|a| a.get_mut("conditions"))
                    .and_then(Value::as_array_mut)
                {
                    conds.push(condition(
                        &update.object,
                        "rgnix.io/AutoRollback",
                        true,
                        "AutoRollbackTriggered",
                        reason,
                    ));
                }
            }
        }
    }
}

fn validate_gateway_retry(retry: &super::spec::Retry) -> Result<()> {
    if let Some(attempts) = retry.attempts {
        ensure!(
            (1..=16).contains(&attempts),
            "HTTPRoute retry.attempts must be 1..=16"
        );
    }
    for &code in &retry.codes {
        ensure!(
            matches!(code, 403 | 404 | 429 | 500 | 502 | 503 | 504),
            "unsupported HTTPRoute retry status code {code}"
        );
    }
    if let Some(backoff) = &retry.backoff {
        let dur = super::timeouts::duration(backoff)?;
        ensure!(
            dur <= std::time::Duration::from_secs(30),
            "HTTPRoute retry.backoff must be <= 30s"
        );
    }
    Ok(())
}

fn apply_gateway_retry(
    retry: &super::spec::Retry,
    policy: &mut crate::upstream::RequestPolicy,
    upload_temp_dir: Option<&std::path::Path>,
) {
    policy.configured = true;
    policy.buffering = true;
    if let Some(dir) = upload_temp_dir {
        policy.temp_path = dir.to_path_buf();
    }
    policy.next.clear();
    policy.next.insert("error".into());
    policy.next.insert("timeout".into());
    if retry.codes.is_empty() {
        policy.next.insert("http_502".into());
        policy.next.insert("http_503".into());
        policy.next.insert("http_504".into());
    } else {
        for &code in &retry.codes {
            policy.next.insert(format!("http_{code}"));
        }
    }
    // Gateway API `attempts` is the number of retries after the initial attempt.
    policy.tries = retry.attempts.map_or(2, |a| a as usize + 1);
    if let Some(backoff) = &retry.backoff
        && let Ok(dur) = super::timeouts::duration(backoff)
    {
        policy.backoff = dur;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn gw_resources(
        binary_wasm: &[u8],
        endpoints_ready: bool,
        checkpoint: Option<DynamicObject>,
    ) -> Resources {
        let mut res = Resources::new();
        res.insert(
            "GatewayClass".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "GatewayClass",
                    "metadata": {"name": "rgnix", "uid": "gc-1"},
                    "spec": {"controllerName": CONTROLLER}
                }))
                .unwrap(),
            )],
        );
        res.insert(
            "Gateway".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
                    "spec": {
                        "gatewayClassName": "rgnix",
                        "listeners": [{
                            "name": "http",
                            "protocol": "HTTP",
                            "port": 80,
                            "allowedRoutes": {"namespaces": {"from": "All"}}
                        }]
                    }
                }))
                .unwrap(),
            )],
        );
        res.insert(
            "HTTPRoute".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {
                        "name": "app",
                        "namespace": "app",
                        "uid": "rt-1",
                        "annotations": {"rgnix.io/script": "router-cm/router.wasm"}
                    },
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "rules": [{
                            "backendRefs": [{"name": "api", "port": 8080}]
                        }]
                    }
                }))
                .unwrap(),
            )],
        );
        res.insert(
            "Service".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "api", "namespace": "app", "uid": "svc-1"},
                    "spec": {"ports": [{"port": 8080, "targetPort": 8080}]}
                }))
                .unwrap(),
            )],
        );
        let endpoints = if endpoints_ready {
            json!([{"addresses": ["10.0.0.10"], "conditions": {"ready": true}}])
        } else {
            json!([])
        };
        res.insert(
            "EndpointSlice".into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "discovery.k8s.io/v1",
                    "kind": "EndpointSlice",
                    "metadata": {
                        "name": "api-1",
                        "namespace": "app",
                        "labels": {"kubernetes.io/service-name": "api"}
                    },
                    "addressType": "IPv4",
                    "ports": [{"port": 8080}],
                    "endpoints": endpoints
                }))
                .unwrap(),
            )],
        );
        let mut cm_vec = vec![Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "router-cm", "namespace": "app", "uid": "cm-1"},
                "binaryData": {"router.wasm": crate::script::encode_base64(binary_wasm)}
            }))
            .unwrap(),
        )];
        if let Some(cp) = checkpoint {
            cm_vec.push(Arc::new(cp));
        }
        res.insert("ConfigMap".into(), cm_vec);
        res
    }

    fn test_opts(artifact_policy: crate::script::artifact::ArtifactPolicy) -> Options {
        Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec![],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "pod-0".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy,
        }
    }

    #[test]
    fn gateway_removing_listener_annotation_restores_startup_policy() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18443".parse().unwrap(),
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let opts = test_opts(Default::default());
        let mut resources = gw_resources(&[], true, None);
        let mut gateway = (**resources.find("Gateway", "edge", "edge").unwrap()).clone();
        gateway.metadata.annotations = Some(BTreeMap::from([(
            "rgnix.io/ssl-groups".into(),
            "X25519".into(),
        )]));
        resources.insert("Gateway".into(), vec![Arc::new(gateway.clone())]);
        let (configured, history) = build(&resources, &opts, &shared, History::default());
        assert!(configured.snapshot.listeners[0].tls_policy.groups.is_some());
        shared.snapshot.store(Arc::new(configured.snapshot));
        gateway.metadata.annotations = None;
        resources.insert("Gateway".into(), vec![Arc::new(gateway)]);
        let (restored, _) = build(&resources, &opts, &shared, history);
        assert_eq!(
            restored.snapshot.listeners[0].tls_policy,
            Default::default()
        );
    }

    #[test]
    fn gateway_listener_status_reports_supported_kinds_and_partial_acceptance() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18080".parse().unwrap(),
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let opts = test_opts(Default::default());
        let mut resources = gw_resources(&[], true, None);
        let mut gateway = (**resources.find("Gateway", "edge", "edge").unwrap()).clone();
        let mut route = (**resources.find("HTTPRoute", "app", "app").unwrap()).clone();
        route.metadata.annotations = None;
        resources.insert("HTTPRoute".into(), vec![Arc::new(route)]);

        let unsupported = json!({"name": "unknown", "port": 1111, "protocol": "INVALID"});
        gateway.data["spec"]["listeners"] = json!([unsupported]);
        resources.insert("Gateway".into(), vec![Arc::new(gateway.clone())]);
        let (built, _) = build(&resources, &opts, &shared, History::default());
        let status = &built
            .updates
            .iter()
            .find(|u| u.kind == "Gateway")
            .unwrap()
            .status;
        assert_eq!(status["conditions"][0]["status"], "False");
        assert_eq!(status["conditions"][0]["reason"], "ListenersNotValid");
        assert_eq!(
            status["listeners"][0]["conditions"][0]["reason"],
            "UnsupportedProtocol"
        );
        assert_eq!(status["listeners"][0]["supportedKinds"], json!([]));

        gateway.data["spec"]["listeners"] = json!([
            unsupported,
            {
                "name": "http", "port": 80, "protocol": "HTTP",
                "allowedRoutes": {
                    "namespaces": {"from": "All"},
                    "kinds": [{"kind": "InvalidRoute"}, {"kind": "HTTPRoute"}]
                }
            }
        ]);
        resources.insert("Gateway".into(), vec![Arc::new(gateway)]);
        let (built, _) = build(&resources, &opts, &shared, History::default());
        let status = &built
            .updates
            .iter()
            .find(|u| u.kind == "Gateway")
            .unwrap()
            .status;
        assert_eq!(status["conditions"][0]["status"], "True");
        assert_eq!(status["conditions"][0]["reason"], "ListenersNotValid");
        let http = &status["listeners"][1];
        assert_eq!(
            http["supportedKinds"],
            json!([{"group": GROUP, "kind": "HTTPRoute"}])
        );
        assert_eq!(http["conditions"][1]["status"], "False");
        assert_eq!(http["conditions"][1]["reason"], "InvalidRouteKinds");
        assert_eq!(http["attachedRoutes"], 1);
    }

    #[test]
    fn gateway_class_status_is_published_without_a_bound_gateway() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
        let opts = test_opts(Default::default());
        let mut resources = Resources::new();
        let class = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "other-rgnix", "generation": 2},
            "spec": {"controllerName": CONTROLLER, "description": "updated"}
        }))
        .unwrap();
        resources.insert("GatewayClass".into(), vec![Arc::new(class)]);
        let (built, _) = build(&resources, &opts, &shared, History::default());
        assert_eq!(built.updates.len(), 1);
        let accepted = &built.updates[0].status["conditions"][0];
        assert_eq!(accepted["status"], "True");
        assert_eq!(accepted["observedGeneration"], 2);
    }

    #[test]
    fn gateway_reports_attached_route_with_unresolved_refs_without_programming_listener() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18443".parse().unwrap(),
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let opts = test_opts(Default::default());
        let mut resources = gw_resources(&[], true, None);
        let mut gateway = (**resources.find("Gateway", "edge", "edge").unwrap()).clone();
        gateway.data["spec"]["listeners"] = json!([{
            "name": "https", "port": 443, "protocol": "HTTPS",
            "tls": {"certificateRefs": [{"name": "missing-secret"}]},
            "allowedRoutes": {"namespaces": {"from": "All"}}
        }]);
        resources.insert("Gateway".into(), vec![Arc::new(gateway)]);
        let mut route = (**resources.find("HTTPRoute", "app", "app").unwrap()).clone();
        route.metadata.annotations = None;
        resources.insert("HTTPRoute".into(), vec![Arc::new(route)]);
        resources.insert("Service".into(), vec![]);

        let (built, _) = build(&resources, &opts, &shared, History::default());
        let gateway_status = &built
            .updates
            .iter()
            .find(|u| u.kind == "Gateway")
            .unwrap()
            .status;
        let https = &gateway_status["listeners"][0];
        assert_eq!(https["attachedRoutes"], 1);
        assert_eq!(https["conditions"][1]["reason"], "InvalidCertificateRef");
        assert_eq!(https["conditions"][2]["status"], "False");

        let route_status = &built
            .updates
            .iter()
            .find(|u| u.kind == "HTTPRoute")
            .unwrap()
            .status;
        let conditions = &route_status["parents"][0]["conditions"];
        assert_eq!(conditions[0]["status"], "True");
        assert_eq!(conditions[1]["status"], "False");
        assert_eq!(conditions[1]["reason"], "BackendNotFound");
        assert!(!built.snapshot.ready);
        assert!(
            built.snapshot.gateway.unwrap().listeners[0]
                .entries
                .is_empty()
        );
    }

    #[test]
    fn wasm_configmap_hot_update_retains_valid_plugin_on_bad_update_and_applies_endpoint_withdrawal()
     {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18080".parse().unwrap(),
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let opts = test_opts(Default::default());
        let good_wasm =
            crate::script::compile("function on_request() return route.pass() end").unwrap();

        let mut history = History {
            strict: BTreeSet::from(["rt-1".into()]),
            ..Default::default()
        };
        let res1 = gw_resources(&good_wasm, true, None);
        let (built1, hist1) = build(&res1, &opts, &shared, history);
        let route1 = &built1.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
        assert!(route1.script.is_some());
        assert!(
            built1
                .snapshot
                .backends
                .contains_key("gateway:rt-1:app/api:8080")
        );
        let cp = hist1.checkpoints().get("rt-1").unwrap().clone();
        assert_eq!(cp.schema, 2);
        assert_eq!(cp.format, crate::script::PluginFormat::Wasm);
        assert!(cp.source.is_empty());
        assert!(!cp.source_b64.is_empty());

        // Corrupt the .wasm binary AND remove endpoints simultaneously:
        // previous valid .wasm must be retained, while backend endpoints must be emptied immediately.
        history = hist1;
        history.strict.clear();
        let bad_wasm = b"\0asm\x01\x00\x00\x00corrupt";
        let res2 = gw_resources(bad_wasm, false, None);
        let (built2, hist2) = build(&res2, &opts, &shared, history);
        let route2 = &built2.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
        assert_eq!(
            route2.script.as_ref().unwrap().digest,
            route1.script.as_ref().unwrap().digest
        );
        let backend2 = built2.snapshot.backends.get("gateway:rt-1:app/api:8080");
        assert!(backend2.is_none_or(|b| b.endpoints.is_empty()));

        // Controller restart recovery via schema: 2 checkpoint.
        let cp_cm: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": super::super::checkpoint::name(&opts, "rt-1"),
                "namespace": opts.publish_namespace,
                "labels": { "rgnix.io/gateway-checkpoint": super::super::checkpoint::scope(&opts) }
            },
            "data": { "accepted.json": serde_json::to_string(hist2.checkpoints().get("rt-1").unwrap()).unwrap() }
        }))
        .unwrap();
        let res_restart = gw_resources(bad_wasm, true, Some(cp_cm));
        let restart_hist = History {
            strict: BTreeSet::from(["rt-1".into()]),
            ..Default::default()
        };
        // Non-strict controller restore recovers the valid checkpointed .wasm while bad live binaryData stays rejected.
        let mut controller_hist = restart_hist;
        controller_hist.strict.clear();
        let (built3, _hist3) = build(&res_restart, &opts, &shared, controller_hist);
        let route3 = &built3.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
        assert!(route3.script.is_some());
    }

    #[test]
    fn route_policy_artifact_disk_cache_and_checkpoint_v2_restore() {
        let dir = tempfile::tempdir().unwrap();
        let wasm = crate::script::compile("function on_request() return route.pass() end").unwrap();
        let hex = format!("{:x}", Sha256::digest(&wasm));
        let plugin_dir = dir.path().join("plugins");
        std::fs::create_dir_all(&plugin_dir).unwrap();
        std::fs::write(plugin_dir.join(format!("{hex}.wasm")), &wasm).unwrap();

        let opts = test_opts(crate::script::artifact::ArtifactPolicy {
            allowed_registries: vec!["https://artifacts.internal/plugins/".into()],
            allowed_hosts: vec![],
            cache_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        });
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18081".parse().unwrap(),
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let mut res = gw_resources(&[], true, None);
        // Remove annotation from HTTPRoute; attach RoutePolicy artifact instead.
        res.upsert(
            "HTTPRoute",
            Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "app", "namespace": "app", "uid": "rt-1"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
                    }
                }))
                .unwrap(),
            ),
        );
        res.insert(
            super::super::route_policy::POLICY_KIND.into(),
            vec![Arc::new(
                serde_json::from_value(json!({
                    "apiVersion": "rgnix.io/v1alpha1",
                    "kind": "RoutePolicy",
                    "metadata": {"name": "rp-1", "namespace": "app"},
                    "spec": {
                        "targetRefs": [{"kind": "HTTPRoute", "name": "app"}],
                        "script": {
                            "artifact": {
                                "url": "https://artifacts.internal/plugins/router.wasm",
                                "sha256": hex
                            },
                            "config": {"canaryPercent": 10}
                        }
                    }
                }))
                .unwrap(),
            )],
        );
        let hist = History {
            strict: BTreeSet::from(["rt-1".into()]),
            ..Default::default()
        };
        let (built, next_hist) = build(&res, &opts, &shared, hist);
        let route = &built.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
        assert!(route.script.is_some());
        let cp = next_hist.checkpoints().get("rt-1").unwrap().clone();
        assert_eq!(cp.schema, 2);
        assert_eq!(
            cp.artifact_url,
            "https://artifacts.internal/plugins/router.wasm"
        );
        assert_eq!(cp.artifact_sha256, hex);
        assert!(cp.source.is_empty() && cp.source_b64.is_empty());
        assert_eq!(cp.config_json.as_deref(), Some("{\"canaryPercent\":10}"));

        // Unauthorized registry URL must fail closed (Action::Unavailable / 503)
        // even when artifact bytes exist on disk so a broken protected route cannot
        // fall through to a broader unauthenticated route.
        let denied_opts = test_opts(crate::script::artifact::ArtifactPolicy::default());
        let (built_denied, _) = build(
            &res,
            &denied_opts,
            &shared,
            History {
                strict: BTreeSet::from(["rt-1".into()]),
                ..Default::default()
            },
        );
        let denied_entries = &built_denied.snapshot.gateway.as_ref().unwrap().listeners[0].entries;
        assert!(
            !denied_entries.is_empty()
                && denied_entries.iter().all(|e| {
                    matches!(e.route.action, Action::Unavailable)
                        && e.route
                            .settings
                            .gateway
                            .as_ref()
                            .is_some_and(|g| g.backends.is_empty())
                        && e.route.script.is_none()
                })
        );
    }

    #[test]
    fn service_with_udp_before_tcp_on_same_port_resolves_http_route_and_tls_policy() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
            address: "127.0.0.1:18082".parse().unwrap(),
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
        let opts = test_opts(Default::default());

        let build_with_ports = |ports: serde_json::Value| {
            let mut res = gw_resources(&[], true, None);
            res.upsert(
                "Service",
                Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": "api", "namespace": "app", "uid": "svc-1"},
                        "spec": { "ports": ports }
                    }))
                    .unwrap(),
                ),
            );
            res.upsert(
                "EndpointSlice",
                Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "discovery.k8s.io/v1",
                        "kind": "EndpointSlice",
                        "metadata": {
                            "name": "api-1",
                            "namespace": "app",
                            "labels": {"kubernetes.io/service-name": "api"}
                        },
                        "addressType": "IPv4",
                        "ports": [
                            {"name": "dns", "port": 5353, "protocol": "UDP"},
                            {"name": "http", "port": 8080, "protocol": "TCP"}
                        ],
                        "endpoints": [{"addresses": ["10.0.0.9"], "conditions": {"ready": true}}]
                    }))
                    .unwrap(),
                ),
            );
            res.upsert(
                "HTTPRoute",
                Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "HTTPRoute",
                        "metadata": {"name": "app", "namespace": "app", "uid": "rt-1"},
                        "spec": {
                            "parentRefs": [{"name": "edge", "namespace": "edge"}],
                            "rules": [{"backendRefs": [{"name": "api", "port": 80}]}]
                        }
                    }))
                    .unwrap(),
                ),
            );
            build(&res, &opts, &shared, History::default()).0
        };

        let tcp_first = build_with_ports(json!([
            {"name": "http", "port": 80, "protocol": "TCP"},
            {"name": "dns", "port": 80, "protocol": "UDP"}
        ]));
        let udp_first = build_with_ports(json!([
            {"name": "dns", "port": 80, "protocol": "UDP"},
            {"name": "http", "port": 80, "protocol": "TCP"}
        ]));
        let udp_only = build_with_ports(json!([
            {"name": "dns", "port": 80, "protocol": "UDP"}
        ]));

        let b_tcp = tcp_first
            .snapshot
            .backends
            .get("gateway:rt-1:app/api:80")
            .expect("TCP-first must resolve backend");
        let b_udp = udp_first
            .snapshot
            .backends
            .get("gateway:rt-1:app/api:80")
            .expect("UDP-first must still resolve TCP/80 backend");
        assert_eq!(b_tcp.endpoints.len(), 1);
        assert_eq!(b_udp.endpoints, b_tcp.endpoints);
        assert_eq!(
            b_udp.endpoints[0].address,
            "10.0.0.9:8080".parse::<std::net::SocketAddr>().unwrap()
        );
        assert!(
            !udp_only
                .snapshot
                .backends
                .contains_key("gateway:rt-1:app/api:80"),
            "UDP-only Service port must still be rejected"
        );
    }
}
