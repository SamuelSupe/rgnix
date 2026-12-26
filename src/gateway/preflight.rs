use super::{
    build,
    controller::{Options, Resources},
    references::{find, policy_in_scope, policy_target},
    spec::RouteSpec,
};
use crate::runtime::Shared;
use anyhow::{Context, Result, ensure};
use kube::{ResourceExt, core::DynamicObject};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct PreviewInput {
    pub(super) options: Options,
    pub(super) resources: Resources,
    pub(crate) history: Arc<build::History>,
}

#[cfg(test)]
impl PreviewInput {
    pub(crate) fn for_test(options: Options, resources: Resources) -> Self {
        Self {
            options,
            resources,
            history: Arc::new(Default::default()),
        }
    }
}

fn kind(candidate: &DynamicObject) -> Result<&str> {
    let types = candidate
        .types
        .as_ref()
        .context("apiVersion and kind are required")?;
    if super::route_policy::is_supported_api_version(&types.api_version)
        && types.kind == super::route_policy::POLICY_KIND
    {
        return Ok(&types.kind);
    }
    if super::security_policy::is_supported_api_version(&types.api_version)
        && types.kind == super::security_policy::SECURITY_POLICY_KIND
    {
        return Ok(&types.kind);
    }
    if types.api_version == "v1" && types.kind == "ConfigMap" {
        return Ok(&types.kind);
    }
    ensure!(
        (types.api_version == "gateway.networking.k8s.io/v1"
            && ["Gateway", "HTTPRoute", "GRPCRoute"].contains(&types.kind.as_str()))
            || (types.api_version == "gateway.networking.k8s.io/v1alpha2"
                && types.kind == "GRPCRoute"),
        "expected a v1 Gateway, HTTPRoute, GRPCRoute, ConfigMap, rgnix.io/v1beta1 SecurityPolicy, or RoutePolicy"
    );
    Ok(&types.kind)
}

struct ConfigMapPolicyRef {
    policy_kind: &'static str,
    policy_name: String,
    target: Option<(String, String)>,
}

fn referencing_policies_for_configmap(
    resources: &Resources,
    namespace: &str,
    cm_name: &str,
) -> Vec<ConfigMapPolicyRef> {
    let mut targets = Vec::new();
    for obj in super::references::objects(resources, super::route_policy::POLICY_KIND) {
        if obj.namespace().as_deref() != Some(namespace) {
            continue;
        }
        let script = &obj.data["spec"]["script"];
        let refs_script = script["configMapRef"].as_str() == Some(cm_name);
        let refs_cfg = script["configRef"]["configMapRef"].as_str() == Some(cm_name);
        if refs_script || refs_cfg {
            targets.push(ConfigMapPolicyRef {
                policy_kind: super::route_policy::POLICY_KIND,
                policy_name: obj.name_any(),
                target: policy_target(obj),
            });
        }
    }
    for obj in super::references::objects(resources, super::security_policy::SECURITY_POLICY_KIND) {
        if obj.namespace().as_deref() != Some(namespace) {
            continue;
        }
        let refs_decoy = obj.data["spec"]["deception"]["decoys"]
            .as_array()
            .is_some_and(|decoys| {
                decoys
                    .iter()
                    .any(|decoy| decoy["bodyConfigMapRef"]["name"].as_str() == Some(cm_name))
            });
        if refs_decoy {
            targets.push(ConfigMapPolicyRef {
                policy_kind: super::security_policy::SECURITY_POLICY_KIND,
                policy_name: obj.name_any(),
                target: policy_target(obj),
            });
        }
    }
    targets
}

pub(crate) fn managed(shared: &Shared, candidate: &DynamicObject) -> Result<bool> {
    let kind = kind(candidate)?;
    let input = shared
        .gateway_preview
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let input = input.as_ref().context("Gateway cache is not ready")?;
    let namespace = candidate.namespace().context("namespace is required")?;
    if kind == "Gateway" {
        return Ok(
            namespace == input.options.namespace && candidate.name_any() == input.options.name
        );
    }
    if !input.options.watches_namespace(&namespace) {
        return Ok(false);
    }
    if kind == "ConfigMap" {
        let cm_name = candidate.name_any();
        let refs = referencing_policies_for_configmap(&input.resources, &namespace, &cm_name);
        return Ok(refs.iter().any(|r| {
            if let Some((t_kind, t_name)) = &r.target {
                if t_kind == "Gateway" {
                    return namespace == input.options.namespace && t_name == &input.options.name;
                }
                find(&input.resources, t_kind, &namespace, t_name).is_some_and(|route_obj| {
                    let parents: Vec<super::spec::Reference> =
                        <Vec<super::spec::Reference> as serde::Deserialize>::deserialize(
                            &route_obj.data["spec"]["parentRefs"],
                        )
                        .unwrap_or_default();
                    parents
                        .iter()
                        .any(|p| build::parent_targets(p, &namespace, &input.options))
                })
            } else {
                find(&input.resources, r.policy_kind, &namespace, &r.policy_name)
                    .is_some_and(|obj| policy_in_scope(&input.resources, &input.options, obj))
            }
        }));
    }
    if kind == super::route_policy::POLICY_KIND
        || kind == super::security_policy::SECURITY_POLICY_KIND
    {
        return Ok(policy_in_scope(&input.resources, &input.options, candidate));
    }
    let parents: Vec<super::spec::Reference> =
        <Vec<super::spec::Reference> as serde::Deserialize>::deserialize(
            &candidate.data["spec"]["parentRefs"],
        )
        .unwrap_or_default();
    Ok(parents
        .iter()
        .any(|p| build::parent_targets(p, &namespace, &input.options)))
}

pub(crate) fn validate(shared: &Shared, mut candidate: DynamicObject) -> Result<Value> {
    let kind = kind(&candidate)?.to_owned();
    let mut warnings = vec![];
    if kind == super::route_policy::POLICY_KIND
        && candidate
            .types
            .as_ref()
            .is_some_and(|t| t.api_version == super::route_policy::LEGACY_POLICY_API_VERSION)
    {
        warnings.push(json!(
            "rgnix.io/v1alpha1 RoutePolicy is deprecated; migrate manifests to rgnix.io/v1beta1"
        ));
    }
    ensure!(
        managed(shared, &candidate)?,
        "resource does not target this Gateway or watch scope"
    );
    let mut input = shared
        .gateway_preview
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .context("Gateway cache is not ready")?;
    let active = shared.snapshot.load_full();
    let controls = shared.controls.active.load_full();
    let namespace = candidate.namespace().context("namespace is required")?;
    let name = candidate.name_any();
    ensure!(
        crate::tenancy::namespace_name(&namespace) && !name.is_empty(),
        "namespace/name is required"
    );
    if kind == super::route_policy::POLICY_KIND {
        <super::route_policy::Spec as serde::Deserialize>::deserialize(&candidate.data["spec"])?;
    } else if kind == super::security_policy::SECURITY_POLICY_KIND {
        <super::security_policy::Spec as serde::Deserialize>::deserialize(&candidate.data["spec"])?;
    } else if kind != "Gateway" && kind != "ConfigMap" {
        <RouteSpec as serde::Deserialize>::deserialize(&candidate.data["spec"])?;
    }
    if let Some(previous) = find(&input.resources, &kind, &namespace, &name) {
        candidate.metadata.uid = previous.uid();
        candidate.metadata.creation_timestamp = previous.creation_timestamp();
    } else {
        candidate.metadata.uid = Some(format!("preflight-{namespace}-{kind}-{name}"));
        candidate.metadata.creation_timestamp = Some(
            k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(k8s_openapi::chrono::Utc::now()),
        );
    }
    let cm_targets = if kind == "ConfigMap" {
        referencing_policies_for_configmap(&input.resources, &namespace, &name)
    } else {
        Vec::new()
    };
    let target_route = if kind == super::route_policy::POLICY_KIND
        || kind == super::security_policy::SECURITY_POLICY_KIND
    {
        policy_target(&candidate).filter(|(k, _)| k != "Gateway")
    } else if kind == "ConfigMap" {
        cm_targets
            .iter()
            .find_map(|r| r.target.as_ref().filter(|(k, _)| k != "Gateway").cloned())
    } else {
        None
    };
    let mut history = Arc::unwrap_or_clone(input.history);
    history.strict.clear();
    if kind == "ConfigMap" {
        for r in &cm_targets {
            if let Some((t_kind, t_name)) = &r.target
                && t_kind != "Gateway"
                && let Some(uid) =
                    find(&input.resources, t_kind, &namespace, t_name).and_then(|obj| obj.uid())
            {
                history.strict.insert(uid);
            }
        }
    } else if let Some(uid) = target_route
        .as_ref()
        .and_then(|(t_kind, t_name)| find(&input.resources, t_kind, &namespace, t_name))
        .and_then(|obj| obj.uid())
        .or_else(|| candidate.uid())
    {
        history.strict.insert(uid);
    }
    input.resources.upsert(&kind, Arc::new(candidate));
    let isolated = shared.preview();
    let (built, _) = build::build(&input.resources, &input.options, &isolated, history);
    let mut errors = vec![];
    let mut reported = false;
    for update in &built.updates {
        if update.kind == kind
            && update.object.namespace().as_deref() == Some(&namespace)
            && update.object.name_any() == name
        {
            reported = true;
            collect_errors(&update.status, &mut errors);
        } else if let Some((t_kind, t_name)) = &target_route
            && update.kind == t_kind.as_str()
            && update.object.namespace().as_deref() == Some(&namespace)
            && update.object.name_any() == *t_name
        {
            if kind == "ConfigMap" {
                reported = true;
            }
            collect_errors(&update.status, &mut errors);
        } else if kind == "ConfigMap"
            && cm_targets.iter().any(|r| {
                (update.kind == r.policy_kind
                    && update.object.namespace().as_deref() == Some(&namespace)
                    && update.object.name_any() == r.policy_name)
                    || r.target.as_ref().is_some_and(|(t_kind, t_name)| {
                        update.kind == t_kind.as_str()
                            && update.object.namespace().as_deref() == Some(&namespace)
                            && update.object.name_any() == *t_name
                    })
            })
        {
            reported = true;
            collect_errors(&update.status, &mut errors);
        }
    }
    ensure!(
        reported,
        "Gateway or GatewayClass is unavailable or belongs to another controller"
    );
    crate::ingress::k8s::preflight_result(
        shared,
        &active,
        &controls.digest,
        &built.snapshot,
        (kind != "Gateway").then_some(namespace),
        errors,
        warnings,
    )
}

fn collect_errors(value: &Value, errors: &mut Vec<Value>) {
    match value {
        Value::Object(object) => {
            if object.get("status").is_some_and(|v| v == "False") {
                errors.push(json!({"condition":value["type"], "reason":value["reason"], "message":value["message"]}));
            }
            for value in object.values() {
                collect_errors(value, errors);
            }
        }
        Value::Array(values) => {
            for value in values {
                collect_errors(value, errors);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configmap_preflight_validates_security_policy_decoy_body_configmap_ref() {
        let mut resources = Resources::new();
        let dyn_obj = |v: Value| Arc::new(serde_json::from_value::<DynamicObject>(v).unwrap());
        resources.insert(
            "GatewayClass".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "rgnix", "uid": "gc-1"},
                "spec": {"controllerName": super::super::CONTROLLER}
            }))],
        );
        resources.insert(
            "Gateway".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]
                }
            }))],
        );
        resources.insert(
            super::super::security_policy::SECURITY_POLICY_KIND.into(),
            vec![dyn_obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "gw-sec", "namespace": "edge", "uid": "sp-1"},
                "spec": {
                    "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                    "mode": "observe",
                    "deception": {
                        "decoys": [{
                            "name": "env-decoy",
                            "matchPaths": ["/.env"],
                            "bodyConfigMapRef": {"name": "decoy-cm", "key": "body.txt"}
                        }]
                    }
                }
            }))],
        );
        resources.insert(
            "ConfigMap".into(),
            vec![dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "decoy-cm", "namespace": "edge", "uid": "cm-1"},
                "data": {"body.txt": "FAKE=1"}
            }))],
        );
        let options = Options {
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
            artifact_policy: Default::default(),
        };
        let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener {
                address: "127.0.0.1:18080".parse().unwrap(),
                tls: false,
                http2: true,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        ]));
        *shared.gateway_preview.lock().unwrap() = Some(PreviewInput::for_test(options, resources));

        let valid_cm: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "decoy-cm", "namespace": "edge"},
            "data": {"body.txt": "UPDATED_FAKE=2"}
        }))
        .unwrap();
        assert!(managed(&shared, &valid_cm).unwrap());
        let ok_res = validate(&shared, valid_cm).unwrap();
        assert_eq!(ok_res["valid"], true, "expected valid preflight: {ok_res}");

        let missing_key_cm: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "decoy-cm", "namespace": "edge"},
            "data": {"wrong.txt": "oops"}
        }))
        .unwrap();
        let bad_res = validate(&shared, missing_key_cm).unwrap();
        assert_eq!(
            bad_res["valid"], false,
            "missing decoy ConfigMap key must fail preflight: {bad_res}"
        );
    }

    #[test]
    fn watch_namespaces_still_validates_gateway_namespace_security_policy_and_decoy_configmap() {
        let mut resources = Resources::new();
        let dyn_obj = |v: Value| Arc::new(serde_json::from_value::<DynamicObject>(v).unwrap());
        resources.insert(
            "GatewayClass".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "rgnix", "uid": "gc-1"},
                "spec": {"controllerName": super::super::CONTROLLER}
            }))],
        );
        resources.insert(
            "Gateway".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]
                }
            }))],
        );
        resources.insert(
            super::super::security_policy::SECURITY_POLICY_KIND.into(),
            vec![dyn_obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "gw-sec", "namespace": "edge", "uid": "sp-1"},
                "spec": {
                    "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                    "mode": "observe",
                    "deception": {
                        "decoys": [{
                            "name": "env-decoy",
                            "matchPaths": ["/.env"],
                            "bodyConfigMapRef": {"name": "decoy-cm", "key": "body.txt"}
                        }]
                    }
                }
            }))],
        );
        resources.insert(
            "ConfigMap".into(),
            vec![dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "decoy-cm", "namespace": "edge", "uid": "cm-1"},
                "data": {"body.txt": "FAKE=1"}
            }))],
        );
        // watchNamespaces omits the Gateway release namespace (`edge`).
        let options = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec!["app".into()],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "pod-0".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener {
                address: "127.0.0.1:18080".parse().unwrap(),
                tls: false,
                http2: true,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        ]));
        *shared.gateway_preview.lock().unwrap() = Some(PreviewInput::for_test(options, resources));

        // Gateway SecurityPolicy in `edge` MUST be managed & validated!
        let gw_sp: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "gw-sec", "namespace": "edge"},
            "spec": {
                "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                "mode": "enforce",
                "deception": {
                    "decoys": [{
                        "name": "env-decoy",
                        "matchPaths": ["/.env"],
                        "bodyConfigMapRef": {"name": "decoy-cm", "key": "body.txt"}
                    }]
                }
            }
        }))
        .unwrap();
        assert!(managed(&shared, &gw_sp).unwrap());
        let ok = validate(&shared, gw_sp).unwrap();
        assert_eq!(
            ok["valid"], true,
            "expected valid Gateway SecurityPolicy: {ok}"
        );

        // Decoy ConfigMap in `edge` MUST also be managed & validated!
        let bad_cm: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "decoy-cm", "namespace": "edge"},
            "data": {"wrong.txt": "nope"}
        }))
        .unwrap();
        assert!(managed(&shared, &bad_cm).unwrap());
        let bad = validate(&shared, bad_cm).unwrap();
        assert_eq!(
            bad["valid"], false,
            "broken decoy ConfigMap in gateway ns must fail: {bad}"
        );

        // Unrelated namespace (`other`) remains unmanaged.
        let other_route: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "r", "namespace": "other"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}]}
        }))
        .unwrap();
        assert!(!managed(&shared, &other_route).unwrap());
    }
}
