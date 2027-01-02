use super::History;
#[cfg(feature = "wasm-jit")]
use super::collect_declared_backends;
use crate::gateway::{
    checkpoint,
    controller::{Options, Resources},
    references::find,
    route_policy,
    spec::RouteSpec,
};
use crate::{runtime::Shared, script::CompiledScript};
use anyhow::{Context, Result, ensure};
use kube::{ResourceExt, core::DynamicObject};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone)]
pub(super) struct GoodScript {
    pub reference: String,
    pub configmap_uid: String,
    pub format: crate::script::PluginFormat,
    pub artifact_url: String,
    pub artifact_sha256: String,
    pub spec: Arc<RouteSpec>,
    pub script: Arc<CompiledScript>,
    pub source_bytes: usize,
    pub annotations: BTreeMap<String, String>,
    pub accepted: Arc<checkpoint::Accepted>,
}

fn dyn_cm_has_key(map: &DynamicObject, key: &str) -> bool {
    map.data["data"][key].is_string() || map.data["binaryData"][key].is_string()
}

impl GoodScript {
    pub(super) fn source_still_valid(
        &self,
        resources: &Resources,
        ns: &str,
        object: &DynamicObject,
        policy_script: Option<&route_policy::ScriptSpec>,
    ) -> bool {
        let cm_valid = |cm: &str, key: &str| {
            find(resources, "ConfigMap", ns, cm).is_some_and(|map| {
                map.uid().as_deref() == Some(&self.configmap_uid) && dyn_cm_has_key(map, key)
            })
        };
        if let Some(ps) = policy_script {
            if let Some(artifact) = &ps.artifact {
                return !self.artifact_url.is_empty()
                    && self.artifact_url == artifact.url
                    && crate::script::artifact::parse_sha256_hex(&artifact.sha256)
                        .is_ok_and(|(_, hex)| hex == self.artifact_sha256);
            }
            if let (Some(cm), Some(key)) = (&ps.config_map_ref, &ps.key) {
                return self.reference == format!("{cm}/{key}") && cm_valid(cm, key);
            }
            return false;
        }
        object.annotations().get("rgnix.io/script") == Some(&self.reference)
            && self
                .reference
                .split_once('/')
                .is_some_and(|(name, key)| cm_valid(name, key))
    }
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

fn restore_checkpoint_script(
    shared: &Shared,
    history: &mut History,
    owner: (&str, &str),
    quota: Option<&crate::tenancy::Quota>,
    accepted: checkpoint::Accepted,
    payload: (&[u8], crate::script::PluginFormat),
) {
    let (uid, ns) = owner;
    let (bytes, format) = payload;
    match shared.compiler.for_tenant(
        ns,
        bytes,
        format,
        quota.map_or(60, |q| q.max_compilations_per_minute),
        !history.strict.is_empty(),
    ) {
        Ok(script) => {
            history.scripts.insert(
                uid.to_owned(),
                GoodScript {
                    reference: accepted.reference.clone(),
                    configmap_uid: accepted.configmap_uid.clone(),
                    format,
                    artifact_url: accepted.artifact_url.clone(),
                    artifact_sha256: accepted.artifact_sha256.clone(),
                    spec: Arc::new(accepted.spec.clone()),
                    script,
                    source_bytes: bytes.len(),
                    annotations: accepted.annotations.clone(),
                    accepted: Arc::new(accepted),
                },
            );
        }
        Err(error) if error.is::<crate::script::PendingCompilation>() => {
            history.pending_restores.insert(uid.to_owned());
        }
        Err(_) => {}
    }
}

fn record_accepted_script(
    history: &mut History,
    uid: String,
    object: &DynamicObject,
    spec: &Arc<RouteSpec>,
    script: &Arc<CompiledScript>,
    source_bytes: usize,
    accepted: checkpoint::Accepted,
) -> Result<()> {
    history.pending_restores.remove(&uid);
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
            reference: accepted.reference.clone(),
            configmap_uid: accepted.configmap_uid.clone(),
            format: accepted.format,
            artifact_url: accepted.artifact_url.clone(),
            artifact_sha256: accepted.artifact_sha256.clone(),
            spec: spec.clone(),
            script: script.clone(),
            source_bytes,
            annotations: object.annotations().clone(),
            accepted,
        },
    );
    Ok(())
}

pub(super) fn resolve_script(
    resources: &Resources,
    object: &DynamicObject,
    mut spec: Arc<RouteSpec>,
    shared: &Shared,
    history: &mut History,
    quota: Option<&crate::tenancy::Quota>,
    owner: (&Options, &str, Option<&route_policy::ScriptSpec>),
) -> Result<(Arc<RouteSpec>, Option<Arc<CompiledScript>>, bool)> {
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
    let plugin_trust_guard = shared.controls.plugin_trust.load();
    let plugin_trust = plugin_trust_guard.as_ref().as_ref();
    let requested_caps = owner
        .2
        .and_then(|s| s.capabilities.clone())
        .unwrap_or_default();
    if let Some(policy_script) = owner.2
        && let Some(artifact) = &policy_script.artifact
    {
        ensure!(
            quota.is_none_or(|q| q.allow_scripts),
            "namespace scripts are disabled"
        );
        let (sha_bytes, sha_hex) = crate::script::artifact::parse_sha256_hex(&artifact.sha256)?;
        if let Some(trust) = plugin_trust
            && trust.is_revoked_sha256(&sha_hex)
        {
            history.scripts.remove(&uid);
            anyhow::bail!("PluginRevoked: artifact {sha_hex} is revoked by platform trust policy");
        }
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
            .filter(|sig| !sig.public_key_ref.is_empty())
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
            inline_signature_b64: inline_signature_b64.clone(),
        };
        let reference = format!("artifact:{sha_hex}");
        if !history.strict.contains(&uid)
            && !history.scripts.contains_key(&uid)
            && let Some(accepted) = checkpoint::restore(resources, owner.0, object, owner.1)
            && accepted.artifact_url == artifact.url
            && accepted.artifact_sha256 == sha_hex
            && let Ok(cached_bytes) = shared.artifacts.fetch_or_get(
                req.clone(),
                &owner.0.artifact_policy,
                Some(&shared.compiler),
            )
            && plugin_trust.is_none_or(|trust| {
                trust
                    .verify_artifact(
                        &ns,
                        &sha_hex,
                        &cached_bytes,
                        inline_signature_b64.as_deref(),
                        &requested_caps,
                    )
                    .is_ok()
            })
        {
            restore_checkpoint_script(
                shared,
                history,
                (&uid, &ns),
                quota,
                accepted,
                (&cached_bytes, crate::script::PluginFormat::Wasm),
            );
        }
        let fetched = shared
            .artifacts
            .fetch_or_get(req, &owner.0.artifact_policy, Some(&shared.compiler))
            .and_then(|bytes| {
                if let Some(trust) = plugin_trust {
                    trust.verify_artifact(
                        &ns,
                        &sha_hex,
                        &bytes,
                        inline_signature_b64.as_deref(),
                        &requested_caps,
                    )?;
                }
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
                record_accepted_script(
                    history,
                    uid.clone(),
                    object,
                    &spec,
                    &script,
                    source_bytes,
                    checkpoint::Accepted {
                        schema: 2,
                        gateway_uid,
                        namespace: ns,
                        name: object.name_any(),
                        kind: owner.1.into(),
                        uid,
                        reference,
                        configmap_uid: String::new(),
                        source: String::new(),
                        format: crate::script::PluginFormat::Wasm,
                        source_b64: String::new(),
                        artifact_url: artifact.url.clone(),
                        artifact_sha256: sha_hex,
                        config_json: policy_script
                            .config
                            .as_ref()
                            .and_then(|c| serde_json::to_string(c).ok()),
                        spec: (*spec).clone(),
                        annotations: checkpoint::annotations(object),
                    },
                )?;
                Ok((spec, Some(script), false))
            }
            Err(error) => {
                let msg = format!("{error:#}");
                if msg.starts_with("PluginRevoked:") || msg.starts_with("PluginProvenanceDenied:") {
                    history.scripts.remove(&uid);
                    anyhow::bail!("{msg}");
                }
                ensure!(
                    !history.strict.contains(&uid),
                    "plugin artifact resolution failed: {msg}"
                );
                let previous = history
                    .scripts
                    .get(&uid)
                    .filter(|s| s.artifact_url == artifact.url && s.artifact_sha256 == sha_hex)
                    .with_context(|| format!("plugin artifact resolution failed: {msg}"))?;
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
    if let Some(trust) = plugin_trust
        && let Err(e) = trust.check_configmap(&ns, format, &source_bytes)
    {
        history.scripts.remove(&uid);
        return Err(e);
    }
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
        && let Some(accepted) = checkpoint::restore(resources, owner.0, object, owner.1)
        && accepted.reference == reference
        && accepted.configmap_uid == map_uid
        && let Ok(accepted_bytes) = accepted.decode_bytes()
        && accepted_bytes.len() <= max_bytes
        && plugin_trust.is_none_or(|trust| {
            trust
                .check_configmap(&ns, accepted.format, &accepted_bytes)
                .is_ok()
        })
    {
        let accepted_format = accepted.format;
        restore_checkpoint_script(
            shared,
            history,
            (&uid, &ns),
            quota,
            accepted,
            (&accepted_bytes, accepted_format),
        );
    }
    let static_check = if !format.is_wasm()
        && let Some(ps) = owner.2
    {
        #[cfg(feature = "wasm-jit")]
        {
            let allowed = collect_declared_backends(&spec, &ns);
            let capabilities = ps.capabilities.clone().unwrap_or_default();
            let opts = crate::script::CompileOptions {
                strict_null_check: ps.strict_null_check,
                allowed_backends: (!allowed.is_empty()).then_some(allowed),
                capabilities: Some(capabilities),
            };
            std::str::from_utf8(&source_bytes)
                .map_err(anyhow::Error::from)
                .and_then(|src| crate::script::compile_with_options(src, &opts).map(|_| ()))
        }
        #[cfg(not(feature = "wasm-jit"))]
        {
            let _ = ps;
            Err(anyhow::anyhow!(
                "RoutePolicy RGL static compilation requires building rgnix with `--features wasm-jit`"
            ))
        }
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
            let (source_text, source_b64) = if format.is_wasm() {
                (String::new(), crate::script::encode_base64(&source_bytes))
            } else {
                (String::from_utf8(source_bytes.clone())?, String::new())
            };
            record_accepted_script(
                history,
                uid.clone(),
                object,
                &spec,
                &script,
                source_bytes.len(),
                checkpoint::Accepted {
                    schema: 2,
                    gateway_uid,
                    namespace: ns,
                    name: object.name_any(),
                    kind: owner.1.into(),
                    uid,
                    reference,
                    configmap_uid: map_uid,
                    source: source_text,
                    format,
                    source_b64,
                    artifact_url: String::new(),
                    artifact_sha256: String::new(),
                    config_json: owner
                        .2
                        .and_then(|s| s.config.as_ref())
                        .and_then(|c| serde_json::to_string(c).ok()),
                    spec: (*spec).clone(),
                    annotations: checkpoint::annotations(object),
                },
            )?;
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
