use super::conditions;
use crate::gateway::{
    CONTROLLER, GROUP,
    controller::{Options, Resources},
    references::{certificate, find, listener_route_kinds, objects, text},
    routes::{self, ListenerRoutes},
    status::{Update, condition},
};
use crate::model::RuntimeSnapshot;
use kube::{ResourceExt, core::DynamicObject};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) struct PreparedGateway<'a> {
    pub gateway: &'a Arc<DynamicObject>,
    pub class_valid: bool,
    pub gateway_valid: bool,
    pub experiments_disabled: bool,
    pub listeners: Vec<Value>,
    pub listener_statuses: Vec<Value>,
    pub active: Vec<(usize, usize, bool)>,
}

pub(super) fn emit_gateway_class_statuses(resources: &Resources, updates: &mut Vec<Update>) {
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
}

pub(super) fn prepare_gateway<'a>(
    resources: &'a Resources,
    options: &Options,
    snapshot: &mut RuntimeSnapshot,
) -> Option<PreparedGateway<'a>> {
    let gateway = find(resources, "Gateway", &options.namespace, &options.name)?;
    let class_name = text(&gateway.data["spec"], "gatewayClassName", "");
    let class = find(resources, "GatewayClass", "", class_name)?;
    if text(&class.data["spec"], "controllerName", "") != CONTROLLER {
        return None;
    }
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
    let gateway_spec_valid = spec.as_object().is_some_and(|s| {
        s.keys().all(|k| {
            matches!(
                k.as_str(),
                "gatewayClassName" | "listeners" | "infrastructure" | "addresses"
            )
        }) && match s.get("addresses") {
            None | Some(Value::Null) => true,
            Some(Value::Array(addrs)) => addrs.is_empty(),
            Some(_) => false,
        } && match s.get("infrastructure") {
            None | Some(Value::Null) => true,
            Some(Value::Object(infra)) => {
                infra
                    .keys()
                    .all(|k| matches!(k.as_str(), "labels" | "annotations" | "parametersRef"))
                    && infra.get("parametersRef").is_none_or(Value::is_null)
                    && ["labels", "annotations"]
                        .into_iter()
                        .all(|field| match infra.get(field) {
                            None | Some(Value::Null) => true,
                            Some(Value::Object(map)) => map.values().all(Value::is_string),
                            Some(_) => false,
                        })
            }
            Some(_) => false,
        }
    });
    let gateway_valid = class_valid && gateway_tls_policy.is_ok() && gateway_spec_valid;
    if let Ok(Some(policy)) = gateway_tls_policy {
        for l in snapshot.listeners.iter_mut().filter(|l| l.tls) {
            l.tls_policy = policy.clone();
        }
    }
    let listeners = spec["listeners"].as_array().cloned().unwrap_or_default();
    let mut listener_statuses = Vec::with_capacity(listeners.len());
    let mut active = Vec::with_capacity(listeners.len());
    let mut seen = BTreeSet::new();
    for (index, listener) in listeners.iter().enumerate() {
        let name = text(listener, "name", "");
        let hostname = text(listener, "hostname", "");
        let protocol = text(listener, "protocol", "");
        let port = listener["port"].as_u64().unwrap_or(0);
        let (supported_kinds, invalid_route_kinds) = listener_route_kinds(listener);
        let address = u16::try_from(port)
            .ok()
            .filter(|&p| p > 0)
            .and_then(|ext_port| {
                let want_tls = match protocol {
                    "HTTP" => false,
                    "HTTPS" => true,
                    _ => return None,
                };
                if let Some(&bound) = snapshot.gateway_ports.get(&(want_tls, ext_port)) {
                    return snapshot
                        .listeners
                        .iter()
                        .find(|l| l.tls == want_tls && l.address == bound)
                        .map(|l| l.address);
                }
                snapshot
                    .listeners
                    .iter()
                    .find(|l| {
                        (!want_tls && !l.tls && ext_port == options.http_port)
                            || (want_tls && l.tls && ext_port == options.https_port)
                    })
                    .map(|l| l.address)
            });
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
            && let Err(error) =
                certificate(resources, gateway, listener, snapshot, address.unwrap())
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
        let mut conds = conditions(gateway, valid, reason, &message, resolved, ref_reason);
        conds.push(condition(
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
            "conditions": conds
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
    Some(PreparedGateway {
        gateway,
        class_valid,
        gateway_valid,
        experiments_disabled,
        listeners,
        listener_statuses,
        active,
    })
}

pub(super) fn finalize_gateway_status(
    mut prepared: PreparedGateway<'_>,
    domains: &BTreeMap<usize, BTreeSet<(&'static str, String, String)>>,
    snapshot_ready_prior: bool,
    pending_restores_empty: bool,
    snapshot: &mut RuntimeSnapshot,
    updates: &mut Vec<Update>,
) {
    for (index, status) in prepared.listener_statuses.iter_mut().enumerate() {
        status["attachedRoutes"] = json!(domains.get(&index).map_or(0, BTreeSet::len));
    }
    let accepted_listeners = prepared
        .active
        .iter()
        .filter(|(_, _, valid)| *valid)
        .count();
    let listeners_ready = accepted_listeners > 0;
    snapshot.ready = listeners_ready && (snapshot_ready_prior || pending_restores_empty);
    let programmed = snapshot.ready;
    let spec = &prepared.gateway.data["spec"];
    let (accepted_reason, accepted_message) = if !prepared.class_valid
        || spec["infrastructure"]
            .get("parametersRef")
            .is_some_and(|v| !v.is_null())
    {
        ("InvalidParameters", "Gateway parametersRef is unsupported")
    } else if !prepared.gateway_valid {
        ("UnsupportedValue", "Unsupported Gateway configuration")
    } else if accepted_listeners != prepared.listeners.len() || !listeners_ready {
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
        prepared.gateway,
        json!({
            "listeners": prepared.listener_statuses,
            "conditions": [
                condition(prepared.gateway, "Accepted", listeners_ready, accepted_reason, accepted_message),
                condition(prepared.gateway, "Programmed", programmed, programmed_reason, programmed_message)
            ]
        }),
    ));
}
