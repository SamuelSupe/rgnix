use super::{
    build,
    controller::{Options, Resources},
    references::{find, objects, parse_parent_refs, policy_in_scope, policy_target},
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
    if types.api_version
        == format!(
            "{}/{}",
            super::proxy_config::PROXY_CONFIG_GROUP,
            super::proxy_config::PROXY_CONFIG_VERSION
        )
        && types.kind == super::proxy_config::PROXY_CONFIG_KIND
    {
        return Ok(&types.kind);
    }
    if types.api_version == "v1" && types.kind == "ConfigMap" {
        return Ok(&types.kind);
    }
    ensure!(
        (types.api_version == "gateway.networking.k8s.io/v1"
            && [
                "Gateway",
                "HTTPRoute",
                "GRPCRoute",
                "TLSRoute",
                "TCPRoute",
                "BackendTLSPolicy",
                "ReferenceGrant"
            ]
            .contains(&types.kind.as_str()))
            || (types.api_version == "gateway.networking.k8s.io/v1alpha2"
                && ["GRPCRoute", "TLSRoute", "TCPRoute"].contains(&types.kind.as_str()))
            || (types.api_version == "gateway.networking.k8s.io/v1alpha3"
                && ["BackendTLSPolicy", "TLSRoute"].contains(&types.kind.as_str()))
            || (types.api_version == "gateway.networking.k8s.io/v1beta1"
                && types.kind == "ReferenceGrant"),
        "expected a Gateway API resource, ConfigMap, or rgnix.io/v1beta1 policy/config"
    );
    Ok(&types.kind)
}

struct ConfigMapRef {
    owner_kind: &'static str,
    owner_name: String,
    target: Option<(String, String)>,
}

fn referencing_targets_for_configmap(
    resources: &Resources,
    namespace: &str,
    cm_name: &str,
) -> Vec<ConfigMapRef> {
    let mut targets = Vec::new();
    for obj in objects(resources, super::route_policy::POLICY_KIND) {
        if obj.namespace().as_deref() != Some(namespace) {
            continue;
        }
        let script = &obj.data["spec"]["script"];
        if script["configMapRef"].as_str() == Some(cm_name)
            || script["configRef"]["configMapRef"].as_str() == Some(cm_name)
        {
            targets.push(ConfigMapRef {
                owner_kind: super::route_policy::POLICY_KIND,
                owner_name: obj.name_any(),
                target: policy_target(obj),
            });
        }
    }
    for obj in objects(resources, super::security_policy::SECURITY_POLICY_KIND) {
        if obj.namespace().as_deref() != Some(namespace) {
            continue;
        }
        if obj.data["spec"]["deception"]["decoys"]
            .as_array()
            .is_some_and(|decoys| {
                decoys
                    .iter()
                    .any(|decoy| decoy["bodyConfigMapRef"]["name"].as_str() == Some(cm_name))
            })
        {
            targets.push(ConfigMapRef {
                owner_kind: super::security_policy::SECURITY_POLICY_KIND,
                owner_name: obj.name_any(),
                target: policy_target(obj),
            });
        }
    }
    // Also cover HTTPRoute/GRPCRoute resources referencing this ConfigMap via `rgnix.io/script`.
    for route_kind in ["HTTPRoute", "GRPCRoute"] {
        for obj in objects(resources, route_kind) {
            if obj.namespace().as_deref() != Some(namespace) {
                continue;
            }
            if obj
                .annotations()
                .get("rgnix.io/script")
                .and_then(|v| v.split_once('/'))
                .is_some_and(|(cm, _)| cm == cm_name)
            {
                let name = obj.name_any();
                targets.push(ConfigMapRef {
                    owner_kind: route_kind,
                    owner_name: name.clone(),
                    target: Some((route_kind.into(), name)),
                });
            }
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
        let refs = referencing_targets_for_configmap(&input.resources, &namespace, &cm_name);
        return Ok(refs.iter().any(|r| {
            if let Some((t_kind, t_name)) = &r.target {
                if t_kind == "Gateway" {
                    return namespace == input.options.namespace && t_name == &input.options.name;
                }
                find(&input.resources, t_kind, &namespace, t_name).is_some_and(|route_obj| {
                    parse_parent_refs(route_obj)
                        .iter()
                        .any(|p| build::parent_targets(p, &namespace, &input.options))
                })
            } else {
                find(&input.resources, r.owner_kind, &namespace, &r.owner_name)
                    .is_some_and(|obj| policy_in_scope(&input.resources, &input.options, obj))
            }
        }));
    }
    if kind == super::proxy_config::PROXY_CONFIG_KIND {
        return Ok(input.options.watches_namespace(&namespace));
    }
    if kind == "BackendTLSPolicy" {
        return Ok(super::tls_policy::is_policy_in_scope(
            &input.resources,
            &input.options,
            candidate,
        ));
    }
    if kind == "ReferenceGrant" {
        return Ok(input.options.watches_namespace(&namespace));
    }
    if kind == super::route_policy::POLICY_KIND
        || kind == super::security_policy::SECURITY_POLICY_KIND
    {
        return Ok(policy_in_scope(&input.resources, &input.options, candidate));
    }
    Ok(parse_parent_refs(candidate)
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
    if kind == super::proxy_config::PROXY_CONFIG_KIND {
        let is_class_config = objects(&input.resources, "GatewayClass").iter().any(|gc| {
            let p = &gc.data["spec"]["parametersRef"];
            p["group"].as_str() == Some(super::proxy_config::PROXY_CONFIG_GROUP)
                && p["kind"].as_str() == Some(super::proxy_config::PROXY_CONFIG_KIND)
                && p["name"].as_str() == Some(name.as_str())
                && p["namespace"].as_str().unwrap_or(&input.options.namespace) == namespace
        });
        let is_gw_override = objects(&input.resources, "Gateway").iter().any(|gw| {
            let p = &gw.data["spec"]["infrastructure"]["parametersRef"];
            p["group"].as_str() == Some(super::proxy_config::PROXY_CONFIG_GROUP)
                && p["kind"].as_str() == Some(super::proxy_config::PROXY_CONFIG_KIND)
                && p["name"].as_str() == Some(name.as_str())
                && gw.namespace().as_deref() == Some(namespace.as_str())
        });
        if is_class_config {
            super::proxy_config::ProxyConfigSpec::from_dynamic_for_class(&candidate)?;
        } else {
            let parsed = super::proxy_config::ProxyConfigSpec::from_dynamic(&candidate)?;
            if is_gw_override {
                parsed.validate_gateway_override()?;
            }
        }
        return Ok(json!({"valid": true, "errors": [], "warnings": warnings}));
    }
    if kind == "ReferenceGrant" {
        let from = candidate.data["spec"]["from"]
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 16)
            .context("ReferenceGrant spec.from must contain 1..=16 entries")?;
        for entry in from {
            ensure!(
                entry.get("group").and_then(Value::as_str).is_some()
                    && entry
                        .get("kind")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    && entry
                        .get("namespace")
                        .and_then(Value::as_str)
                        .is_some_and(crate::tenancy::namespace_name),
                "ReferenceGrant spec.from entry requires group, non-empty kind, and valid namespace"
            );
        }
        let to = candidate.data["spec"]["to"]
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= 16)
            .context("ReferenceGrant spec.to must contain 1..=16 entries")?;
        for entry in to {
            ensure!(
                entry.get("group").and_then(Value::as_str).is_some()
                    && entry
                        .get("kind")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                    && entry
                        .get("name")
                        .is_none_or(|n| n.is_null() || n.as_str().is_some_and(|s| !s.is_empty())),
                "ReferenceGrant spec.to entry requires group, non-empty kind, and optional non-empty name"
            );
        }
        return Ok(json!({"valid": true, "errors": [], "warnings": warnings}));
    }
    if kind == super::route_policy::POLICY_KIND {
        <super::route_policy::Spec as serde::Deserialize>::deserialize(&candidate.data["spec"])?;
    } else if kind == super::security_policy::SECURITY_POLICY_KIND {
        <super::security_policy::Spec as serde::Deserialize>::deserialize(&candidate.data["spec"])?;
    } else if !matches!(
        kind.as_str(),
        "Gateway" | "ConfigMap" | "TLSRoute" | "TCPRoute" | "BackendTLSPolicy" | "ReferenceGrant"
    ) {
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
        referencing_targets_for_configmap(&input.resources, &namespace, &name)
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
                (update.kind == r.owner_kind
                    && update.object.namespace().as_deref() == Some(&namespace)
                    && update.object.name_any() == r.owner_name)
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
    use crate::gateway::references::test_fixtures::{
        basic_gateway_resources, config_map, gateway_class, obj,
    };

    fn decoy_shared(namespaces: Vec<String>) -> Arc<Shared> {
        let mut resources = Resources::new();
        resources.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
        resources.insert(
            "Gateway".into(),
            vec![obj(json!({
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
            vec![obj(json!({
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
            vec![config_map(
                "edge",
                "decoy-cm",
                json!({"body.txt": "FAKE=1"}),
            )],
        );
        let mut options = Options::for_test();
        options.namespaces = namespaces;
        let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener::for_test("127.0.0.1:18080", false),
        ]));
        *shared.gateway_preview.lock().unwrap() = Some(PreviewInput::for_test(options, resources));
        shared
    }

    #[test]
    fn configmap_preflight_validates_security_policy_decoy_body_configmap_ref() {
        let shared = decoy_shared(vec![]);
        let valid_cm =
            (*config_map("edge", "decoy-cm", json!({"body.txt": "UPDATED_FAKE=2"}))).clone();
        assert!(managed(&shared, &valid_cm).unwrap());
        let ok_res = validate(&shared, valid_cm).unwrap();
        assert_eq!(ok_res["valid"], true, "expected valid preflight: {ok_res}");

        let missing_key_cm =
            (*config_map("edge", "decoy-cm", json!({"wrong.txt": "oops"}))).clone();
        let bad_res = validate(&shared, missing_key_cm).unwrap();
        assert_eq!(
            bad_res["valid"], false,
            "missing decoy ConfigMap key must fail preflight: {bad_res}"
        );
    }

    #[test]
    fn watch_namespaces_still_validates_gateway_namespace_security_policy_and_decoy_configmap() {
        // watchNamespaces omits the Gateway release namespace (`edge`).
        let shared = decoy_shared(vec!["app".into()]);

        // Gateway SecurityPolicy in `edge` MUST be managed & validated!
        let gw_sp = (*obj(json!({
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
        })))
        .clone();
        assert!(managed(&shared, &gw_sp).unwrap());
        let ok = validate(&shared, gw_sp).unwrap();
        assert_eq!(
            ok["valid"], true,
            "expected valid Gateway SecurityPolicy: {ok}"
        );

        // Decoy ConfigMap in `edge` MUST also be managed & validated!
        let bad_cm = (*config_map("edge", "decoy-cm", json!({"wrong.txt": "nope"}))).clone();
        assert!(managed(&shared, &bad_cm).unwrap());
        let bad = validate(&shared, bad_cm).unwrap();
        assert_eq!(
            bad["valid"], false,
            "broken decoy ConfigMap in gateway ns must fail: {bad}"
        );

        // Unrelated namespace (`other`) remains unmanaged.
        let other_route = (*obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "r", "namespace": "other"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}]}
        })))
        .clone();
        assert!(!managed(&shared, &other_route).unwrap());
    }

    #[test]
    fn configmap_preflight_validates_httproute_script_annotation_configmap() {
        let mut resources = basic_gateway_resources("app", "web", "10.0.0.1");
        resources.insert(
            "HTTPRoute".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "name": "scripted",
                    "namespace": "app",
                    "uid": "rt-script",
                    "annotations": {"rgnix.io/script": "edge-script/route.rgl"}
                },
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "rules": [{"backendRefs": [{"name": "web", "port": 80}]}]
                }
            }))],
        );
        resources.insert(
            "ConfigMap".into(),
            vec![config_map(
                "app",
                "edge-script",
                json!({"route.rgl": crate::ingress::policy::PASS}),
            )],
        );
        let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener::for_test("127.0.0.1:18080", false),
        ]));
        *shared.gateway_preview.lock().unwrap() =
            Some(PreviewInput::for_test(Options::for_test(), resources));

        let good_cm = (*config_map(
            "app",
            "edge-script",
            json!({"route.rgl": crate::ingress::policy::PASS}),
        ))
        .clone();
        assert!(managed(&shared, &good_cm).unwrap());
        let ok = validate(&shared, good_cm).unwrap();
        assert_eq!(
            ok["valid"], true,
            "valid annotated script CM should pass: {ok}"
        );

        let broken_cm =
            (*config_map("app", "edge-script", json!({"route.rgl": "broken("}))).clone();
        let bad = validate(&shared, broken_cm).unwrap();
        assert_eq!(
            bad["valid"], false,
            "broken annotated script CM must fail preflight: {bad}"
        );
    }

    #[test]
    fn gateway_proxy_config_preflight_enforces_gateway_vs_class_privileges_and_forbidden_args() {
        use crate::gateway::proxy_config::{ProxyConfigSpec, RuntimeConfigSpec};

        // 1. Newly forbidden control-plane / resource-exhaustion flags are rejected everywhere.
        for flag in [
            "--allowed-secret-name=stolen",
            "--no-gateway-class-status",
            "--field-manager=spoof",
            "--identity=spoof",
            "--hyper-max-connections=999999",
            "--cache-max-size=1024",
            "--max-mirrors=999",
            "--admin-ui",
        ] {
            let spec = ProxyConfigSpec {
                runtime: Some(RuntimeConfigSpec {
                    extra_args: vec![flag.into()],
                    ..Default::default()
                }),
                ..Default::default()
            };
            assert!(
                spec.validate().is_err(),
                "expected forbidden flag {flag} to fail GatewayProxyConfig validation"
            );
        }

        // 2. GatewayClass-referenced GatewayProxyConfig may set image + secret volume,
        //    whereas Gateway-referenced GatewayProxyConfig MUST fail closed on privileged overrides.
        let mut resources = Resources::new();
        resources.insert(
            "GatewayClass".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "rgnix"},
                "spec": {
                    "controllerName": "rgnix.io/gateway-controller",
                    "parametersRef": {
                        "group": "rgnix.io",
                        "kind": "GatewayProxyConfig",
                        "name": "class-defaults",
                        "namespace": "edge"
                    }
                }
            }))],
        );
        resources.insert(
            "Gateway".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "infrastructure": {
                        "parametersRef": {
                            "group": "rgnix.io",
                            "kind": "GatewayProxyConfig",
                            "name": "gw-override"
                        }
                    },
                    "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]
                }
            }))],
        );
        let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
            crate::model::Listener::for_test("127.0.0.1:18080", false),
        ]));
        *shared.gateway_preview.lock().unwrap() =
            Some(PreviewInput::for_test(Options::for_test(), resources));

        let class_gpc = (*obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "GatewayProxyConfig",
            "metadata": {"name": "class-defaults", "namespace": "edge"},
            "spec": {
                "image": "ghcr.io/samuelsupe/rgnix:2.3.8",
                "volumes": [{"name": "ca-bundle", "secret": {"secretName": "corp-ca"}}],
                "volumeMounts": [{"name": "ca-bundle", "mountPath": "/etc/corp-ca"}]
            }
        })))
        .clone();
        let class_res = validate(&shared, class_gpc).unwrap();
        assert_eq!(
            class_res["valid"], true,
            "GatewayClass GatewayProxyConfig must permit class-admin fields: {class_res}"
        );

        let gw_priv_gpc = (*obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "GatewayProxyConfig",
            "metadata": {"name": "gw-override", "namespace": "edge"},
            "spec": {
                "image": "evil.registry/backdoor:latest"
            }
        })))
        .clone();
        let gw_res = validate(&shared, gw_priv_gpc);
        assert!(
            gw_res.as_ref().is_err_and(|e| e
                .to_string()
                .contains("Gateway parametersRef override cannot set image")),
            "Gateway-referenced GatewayProxyConfig must reject privileged image override: {gw_res:?}"
        );

        // P0: ReferenceGrant is validated cleanly instead of being deserialized as RouteSpec.
        let valid_rg = (*obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": {"name": "allow-svc", "namespace": "app"},
            "spec": {
                "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "edge"}],
                "to": [{"group": "", "kind": "Service"}]
            }
        })))
        .clone();
        let rg_res = validate(&shared, valid_rg).unwrap();
        assert_eq!(
            rg_res["valid"], true,
            "valid ReferenceGrant must pass: {rg_res}"
        );

        let invalid_rg = (*obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": {"name": "bad-rg", "namespace": "app"},
            "spec": { "from": [], "to": [] }
        })))
        .clone();
        assert!(validate(&shared, invalid_rg).is_err());
    }
}
