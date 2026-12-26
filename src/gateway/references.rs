use super::{GROUP, controller::Resources};
use crate::model::{Certificate, RuntimeSnapshot, TlsHost};
use anyhow::{Context, Result, ensure};
use kube::{ResourceExt, core::DynamicObject};
use serde_json::Value;
use std::sync::Arc;

pub(super) fn objects<'a>(resources: &'a Resources, kind: &str) -> &'a [Arc<DynamicObject>] {
    resources.objects(kind)
}
pub(crate) fn find<'a>(
    resources: &'a Resources,
    kind: &str,
    ns: &str,
    name: &str,
) -> Option<&'a Arc<DynamicObject>> {
    resources.find(kind, ns, name)
}
pub(super) fn text<'a>(value: &'a Value, name: &str, fallback: &'a str) -> &'a str {
    value.get(name).and_then(Value::as_str).unwrap_or(fallback)
}

/// Zero-allocation canonical Kubernetes object ordering:
/// timestamped cluster objects sort ahead of untimestamped drafts, then by
/// `(creationTimestamp, namespace, name_any)`.
pub(super) fn compare_objects(a: &DynamicObject, b: &DynamicObject) -> std::cmp::Ordering {
    let a_name = a
        .metadata
        .name
        .as_deref()
        .or(a.metadata.generate_name.as_deref())
        .unwrap_or("");
    let b_name = b
        .metadata
        .name
        .as_deref()
        .or(b.metadata.generate_name.as_deref())
        .unwrap_or("");
    a.metadata
        .creation_timestamp
        .is_none()
        .cmp(&b.metadata.creation_timestamp.is_none())
        .then_with(|| {
            a.metadata
                .creation_timestamp
                .cmp(&b.metadata.creation_timestamp)
        })
        .then_with(|| {
            a.metadata
                .namespace
                .as_deref()
                .cmp(&b.metadata.namespace.as_deref())
        })
        .then_with(|| a_name.cmp(b_name))
}

pub(super) fn is_same_ns_route_target(target: &Value) -> bool {
    target.get("namespace").is_none_or(Value::is_null)
        && target.get("sectionName").is_none_or(Value::is_null)
        && target.get("port").is_none_or(Value::is_null)
}

pub(super) fn parse_parent_refs(route: &DynamicObject) -> Vec<super::spec::Reference> {
    <Vec<super::spec::Reference> as serde::Deserialize>::deserialize(
        &route.data["spec"]["parentRefs"],
    )
    .unwrap_or_default()
}

pub(super) fn ancestor_status(options: &super::Options, conditions: Value) -> Value {
    serde_json::json!({
        "ancestors": [{
            "ancestorRef": {
                "group": GROUP,
                "kind": "Gateway",
                "namespace": options.namespace,
                "name": options.name,
            },
            "controllerName": super::CONTROLLER,
            "conditions": conditions,
        }]
    })
}

pub(super) fn policy_target(candidate: &DynamicObject) -> Option<(String, String)> {
    let targets = candidate.data["spec"]["targetRefs"].as_array()?;
    if targets.len() != 1 {
        return None;
    }
    let target = &targets[0];
    let group = target["group"].as_str().unwrap_or(super::GROUP);
    let kind = target["kind"].as_str()?;
    let name = target["name"].as_str()?;
    if group == super::GROUP
        && matches!(kind, "Gateway" | "HTTPRoute" | "GRPCRoute")
        && !name.is_empty()
        && is_same_ns_route_target(target)
    {
        Some((kind.to_owned(), name.to_owned()))
    } else {
        None
    }
}

/// A policy for an unrelated Gateway must not overwrite its observations.
/// Unresolved references stay in scope so validation can report the error.
pub(super) fn policy_in_scope(
    resources: &Resources,
    options: &super::Options,
    policy: &DynamicObject,
) -> bool {
    let Some((kind, name)) = policy_target(policy) else {
        return true;
    };
    let ns = policy.namespace().unwrap_or_default();
    if kind == "Gateway" {
        return ns == options.namespace && name == options.name;
    }
    let Some(route) = find(resources, &kind, &ns, &name) else {
        return true;
    };
    let parents = parse_parent_refs(route);
    parents.is_empty()
        || parents
            .iter()
            .any(|p| super::build::parent_targets(p, &ns, options))
}

fn matches_route_kind(reference: &Value, kind: &str) -> bool {
    text(reference, "group", GROUP) == GROUP && text(reference, "kind", "") == kind
}

pub(super) fn listener_route_kinds(listener: &Value) -> (Vec<&'static str>, bool) {
    const KINDS: [&str; 2] = ["HTTPRoute", "GRPCRoute"];
    if !matches!(text(listener, "protocol", ""), "HTTP" | "HTTPS") {
        return (Vec::new(), false);
    }
    let Some(requested) = listener["allowedRoutes"]["kinds"]
        .as_array()
        .filter(|kinds| !kinds.is_empty())
    else {
        return (KINDS.to_vec(), false);
    };
    let kinds = KINDS
        .into_iter()
        .filter(|kind| requested.iter().any(|r| matches_route_kind(r, kind)))
        .collect();
    let invalid = requested
        .iter()
        .any(|reference| !KINDS.iter().any(|kind| matches_route_kind(reference, kind)));
    (kinds, invalid)
}

pub(crate) fn permitted(
    resources: &Resources,
    from_ns: &str,
    from_kind: &str,
    to_ns: &str,
    to_kind: &str,
    name: &str,
) -> bool {
    permitted_from_group(resources, GROUP, from_ns, from_kind, to_ns, to_kind, name)
}

pub(crate) fn permitted_from_group(
    resources: &Resources,
    from_group: &str,
    from_ns: &str,
    from_kind: &str,
    to_ns: &str,
    to_kind: &str,
    name: &str,
) -> bool {
    if from_ns == to_ns {
        return true;
    }
    resources.grants_in(to_ns).iter().any(|grant| {
        let spec = &grant.data["spec"];
        spec["from"].as_array().is_some_and(|from| {
            from.iter().any(|f| {
                text(f, "group", "") == from_group
                    && text(f, "kind", "") == from_kind
                    && text(f, "namespace", "") == from_ns
            })
        }) && spec["to"].as_array().is_some_and(|to| {
            to.iter().any(|t| {
                let core_group = match t.get("group") {
                    None | Some(Value::Null) => true,
                    Some(Value::String(g)) => g.is_empty(),
                    Some(_) => false,
                };
                core_group
                    && text(t, "kind", "") == to_kind
                    && match t.get("name") {
                        None | Some(Value::Null) => true,
                        Some(Value::String(n)) => n.is_empty() || n == name,
                        Some(_) => false,
                    }
            })
        })
    })
}

pub(crate) fn allows(
    resources: &Resources,
    listener: &Value,
    gateway_ns: &str,
    route_ns: &str,
    kind: &str,
) -> bool {
    let allowed = &listener["allowedRoutes"];
    if let Some(kinds) = allowed["kinds"].as_array()
        && !kinds.is_empty()
        && !kinds
            .iter()
            .any(|reference| matches_route_kind(reference, kind))
    {
        return false;
    }
    let from_mode = match allowed["namespaces"].get("from") {
        None | Some(Value::Null) => "Same",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return false,
    };
    match from_mode {
        "Same" => gateway_ns == route_ns,
        "All" => true,
        "Selector" => find(resources, "Namespace", "", route_ns).is_some_and(|ns| {
            let Some(selector) = allowed["namespaces"]["selector"].as_object() else {
                return false;
            };
            // Fail closed on unknown selector fields or malformed types so a broken
            // selector can never degrade into matching every namespace in the cluster.
            if !selector
                .keys()
                .all(|k| matches!(k.as_str(), "matchLabels" | "matchExpressions"))
            {
                return false;
            }
            let labels = ns.labels();
            let labels_ok = match selector.get("matchLabels") {
                None | Some(Value::Null) => true,
                Some(Value::Object(wanted)) => wanted.iter().all(|(key, value)| {
                    value.as_str().is_some_and(|expected| {
                        labels.get(key).map(String::as_str) == Some(expected)
                    })
                }),
                Some(_) => false,
            };
            let exprs_ok = match selector.get("matchExpressions") {
                None | Some(Value::Null) => true,
                Some(Value::Array(expressions)) => expressions.iter().all(|expression| {
                    let Some(expr) = expression.as_object() else {
                        return false;
                    };
                    if !expr
                        .keys()
                        .all(|k| matches!(k.as_str(), "key" | "operator" | "values"))
                    {
                        return false;
                    }
                    let Some(key) = expr.get("key").and_then(Value::as_str) else {
                        return false;
                    };
                    let Some(op) = expr.get("operator").and_then(Value::as_str) else {
                        return false;
                    };
                    let value = labels.get(key);
                    match op {
                        "In" | "NotIn" => {
                            let Some(vs) = expr.get("values").and_then(Value::as_array) else {
                                return false;
                            };
                            if vs.is_empty() || !vs.iter().all(Value::is_string) {
                                return false;
                            }
                            let contains = value.is_some_and(|v| {
                                vs.iter().any(|wanted| wanted.as_str() == Some(v))
                            });
                            if op == "In" { contains } else { !contains }
                        }
                        "Exists" | "DoesNotExist" => {
                            let no_values = match expr.get("values") {
                                None | Some(Value::Null) => true,
                                Some(Value::Array(vs)) => vs.is_empty(),
                                Some(_) => false,
                            };
                            if !no_values {
                                return false;
                            }
                            if op == "Exists" {
                                value.is_some()
                            } else {
                                value.is_none()
                            }
                        }
                        _ => false,
                    }
                }),
                Some(_) => false,
            };
            labels_ok && exprs_ok
        }),
        _ => false,
    }
}

pub(super) fn certificate(
    resources: &Resources,
    gateway: &DynamicObject,
    listener: &Value,
    snapshot: &mut RuntimeSnapshot,
    address: std::net::SocketAddr,
) -> Result<()> {
    let hostname = text(listener, "hostname", "");
    let mut tls_host = TlsHost {
        listener: address,
        name: hostname.into(),
        ingress: false,
        default: hostname.is_empty(),
        certificate: None,
        client_auth: Default::default(),
    };
    let result = (|| {
        ensure!(
            listener["tls"]
                .as_object()
                .is_some_and(|tls| tls
                    .keys()
                    .all(|key| ["mode", "certificateRefs"].contains(&key.as_str()))),
            "unsupported TLS field; frontend validation and TLS options are not implemented"
        );
        ensure!(
            text(&listener["tls"], "mode", "Terminate") == "Terminate",
            "only TLS termination is supported"
        );
        ensure!(
            listener["tls"].get("options").is_none_or(Value::is_null),
            "TLS options are unsupported"
        );
        let refs = listener["tls"]["certificateRefs"]
            .as_array()
            .context("certificateRefs required")?;
        ensure!(
            refs.len() == 1,
            "exactly one certificate reference is supported per listener"
        );
        let reference = &refs[0];
        ensure!(
            text(reference, "group", "").is_empty()
                && text(reference, "kind", "Secret") == "Secret",
            "certificate must reference a Secret"
        );
        let gateway_ns = gateway.namespace().unwrap_or_default();
        let ns = text(reference, "namespace", &gateway_ns);
        let name = text(reference, "name", "");
        ensure!(
            permitted(resources, &gateway_ns, "Gateway", ns, "Secret", name),
            "RefNotPermitted"
        );
        let secret =
            find(resources, "Secret", ns, name).context("InvalidCertificateRef: Secret missing")?;
        let secret: k8s_openapi::api::core::v1::Secret =
            serde_json::from_value(serde_json::to_value(secret)?)?;
        ensure!(
            secret.type_.as_deref() == Some("kubernetes.io/tls"),
            "Secret type must be kubernetes.io/tls"
        );
        let data = secret.data.context("empty TLS Secret")?;
        let cert = Certificate::parse(
            &data.get("tls.crt").context("tls.crt missing")?.0,
            &data.get("tls.key").context("tls.key missing")?.0,
        )?;
        if !hostname.is_empty() {
            cert.validate_name(hostname)?;
        }
        tls_host.certificate = Some(Arc::new(cert));
        Ok(())
    })();
    snapshot.certificates.push(tls_host);
    result
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use super::super::{CONTROLLER, GROUP, controller::Resources};
    use kube::core::DynamicObject;
    use serde_json::{Value, json};
    use std::sync::Arc;

    pub(crate) fn obj(value: Value) -> Arc<DynamicObject> {
        Arc::new(serde_json::from_value(value).unwrap())
    }

    pub(crate) fn dyn_spec(
        api_version: &str,
        kind: &str,
        ns: &str,
        name: &str,
        spec: Value,
    ) -> Arc<DynamicObject> {
        obj(json!({
            "apiVersion": api_version,
            "kind": kind,
            "metadata": {"name": name, "namespace": ns},
            "spec": spec,
        }))
    }

    pub(crate) fn gateway_class(name: &str) -> Arc<DynamicObject> {
        obj(json!({
            "apiVersion": format!("{GROUP}/v1"),
            "kind": "GatewayClass",
            "metadata": {"name": name, "generation": 1},
            "spec": {"controllerName": CONTROLLER},
        }))
    }

    pub(crate) fn service(ns: &str, name: &str, port: u16) -> Arc<DynamicObject> {
        dyn_spec(
            "v1",
            "Service",
            ns,
            name,
            json!({"ports": [{"port": port, "targetPort": port}]}),
        )
    }

    pub(crate) fn endpoint_slice(ns: &str, svc: &str, addr: &str, port: u16) -> Arc<DynamicObject> {
        obj(json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {"name": format!("{svc}-1"), "namespace": ns, "labels": {"kubernetes.io/service-name": svc}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": [addr], "conditions": {"ready": true}}],
            "ports": [{"port": port}],
        }))
    }

    pub(crate) fn config_map(ns: &str, name: &str, data: Value) -> Arc<DynamicObject> {
        obj(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": ns, "uid": format!("cm-{ns}-{name}")},
            "data": data,
        }))
    }

    pub(crate) fn basic_gateway_resources(ns: &str, svc: &str, addr: &str) -> Resources {
        let mut resources = Resources::new();
        resources.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
        resources.insert(
            "Gateway".into(),
            vec![obj(json!({
                "apiVersion": format!("{GROUP}/v1"),
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
                }
            }))],
        );
        resources.insert("Service".into(), vec![service(ns, svc, 80)]);
        resources.insert(
            "EndpointSlice".into(),
            vec![endpoint_slice(ns, svc, addr, 8080)],
        );
        resources
    }
}
