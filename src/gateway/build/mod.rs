mod backends;
mod listeners;
mod policies;
mod routes;
mod scripts;
#[cfg(test)]
mod tests;

use self::{
    listeners::{emit_gateway_class_statuses, finalize_gateway_status, prepare_gateway},
    policies::enrich_policy_statuses,
    routes::{RouteBuildContext, process_routes},
    scripts::GoodScript,
};
use super::{
    GROUP,
    controller::{Options, Resources},
    references::objects,
    routes::Routing,
    spec::{Reference, RouteSpec},
    status::{Update, condition},
};
use crate::{
    certificates::{FastBuildHasher, FastMap},
    model::*,
    runtime::Shared,
};
use k8s_openapi::api::{
    core::v1::{Secret, Service},
    discovery::v1::EndpointSlice,
};
use kube::core::DynamicObject;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub(super) type TypedEntries<T> = FastMap<usize, (Arc<DynamicObject>, Arc<T>)>;

#[inline]
pub(super) fn new_typed_entries<T>(cap: usize) -> TypedEntries<T> {
    std::collections::HashMap::with_capacity_and_hasher(cap, FastBuildHasher::default())
}

#[derive(Clone, Default)]
struct TypedCache {
    services: TypedEntries<Service>,
    slices: TypedEntries<EndpointSlice>,
    secrets: TypedEntries<Secret>,
    routes: TypedEntries<RouteSpec>,
    route_policies: TypedEntries<super::route_policy::Spec>,
    security_policies: TypedEntries<super::security_policy::Spec>,
}

pub(super) fn parse_spec_cached<T: serde::de::DeserializeOwned>(
    obj: &Arc<DynamicObject>,
    prev: &TypedEntries<T>,
    next: &mut TypedEntries<T>,
) -> std::result::Result<Arc<T>, serde_json::Error> {
    let key = Arc::as_ptr(obj) as usize;
    if let Some((cached_dyn, cached_typed)) = prev.get(&key)
        && Arc::ptr_eq(cached_dyn, obj)
    {
        next.insert(key, (cached_dyn.clone(), cached_typed.clone()));
        return Ok(cached_typed.clone());
    }
    let parsed = T::deserialize(&obj.data["spec"])?;
    let arc = Arc::new(parsed);
    next.insert(key, (obj.clone(), arc.clone()));
    Ok(arc)
}

fn convert_cached_with<T>(
    items: &[Arc<DynamicObject>],
    prev: &TypedEntries<T>,
    convert: impl Fn(&DynamicObject) -> Option<T>,
) -> (Vec<Arc<T>>, TypedEntries<T>) {
    let mut out = Vec::with_capacity(items.len());
    let mut next = new_typed_entries(items.len());
    for obj in items {
        let key = Arc::as_ptr(obj) as usize;
        if let Some((cached_dyn, cached_typed)) = prev.get(&key)
            && Arc::ptr_eq(cached_dyn, obj)
        {
            out.push(cached_typed.clone());
            next.insert(key, (cached_dyn.clone(), cached_typed.clone()));
            continue;
        }
        if let Some(parsed) = convert(obj) {
            let arc = Arc::new(parsed);
            out.push(arc.clone());
            next.insert(key, (obj.clone(), arc));
        }
    }
    (out, next)
}

/// Direct typed decoders from `DynamicObject` avoid double-serde (`to_value` + `from_value`)
/// and `ObjectMeta` JSON roundtrips on cold reconciliation.
fn convert_service(obj: &DynamicObject) -> Option<Service> {
    let spec = obj
        .data
        .get("spec")
        .filter(|v| !v.is_null())
        .map(Deserialize::deserialize)
        .transpose()
        .ok()?;
    Some(Service {
        metadata: obj.metadata.clone(),
        spec,
        status: None,
    })
}

fn convert_endpoint_slice(obj: &DynamicObject) -> Option<EndpointSlice> {
    let address_type = obj.data.get("addressType")?.as_str()?.to_owned();
    let endpoints = obj
        .data
        .get("endpoints")
        .filter(|v| !v.is_null())
        .map(Deserialize::deserialize)
        .transpose()
        .ok()?
        .unwrap_or_default();
    let ports = obj
        .data
        .get("ports")
        .filter(|v| !v.is_null())
        .map(Deserialize::deserialize)
        .transpose()
        .ok()?;
    Some(EndpointSlice {
        metadata: obj.metadata.clone(),
        address_type,
        endpoints,
        ports,
    })
}

fn convert_secret(obj: &DynamicObject) -> Option<Secret> {
    let data = obj
        .data
        .get("data")
        .filter(|v| !v.is_null())
        .map(Deserialize::deserialize)
        .transpose()
        .ok()?;
    let string_data = obj
        .data
        .get("stringData")
        .filter(|v| !v.is_null())
        .map(Deserialize::deserialize)
        .transpose()
        .ok()?;
    Some(Secret {
        metadata: obj.metadata.clone(),
        data,
        string_data,
        immutable: obj.data.get("immutable").and_then(Value::as_bool),
        type_: obj
            .data
            .get("type")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

#[derive(Clone, Default)]
pub(crate) struct History {
    scripts: BTreeMap<String, GoodScript>,
    pending_restores: BTreeSet<String>,
    pub(crate) strict: BTreeSet<String>,
    typed: TypedCache,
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

pub(super) fn rule_matches(
    rule: &super::spec::Rule,
) -> impl Iterator<Item = super::spec::Match> + '_ {
    rule.matches
        .iter()
        .cloned()
        .chain(rule.matches.is_empty().then(Default::default))
}

pub(super) fn collect_declared_backends(spec: &RouteSpec, ns: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for rule in &spec.rules {
        for b in &rule.backend_refs {
            if let Some(port) = b.port {
                let b_ns = b.namespace.as_deref().unwrap_or(ns);
                out.insert(format!("{b_ns}/{}:{port}", b.name));
                if b_ns == ns {
                    out.insert(format!("{}:{port}", b.name));
                }
            }
        }
    }
    out
}

pub(super) fn conditions(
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
    let current_snapshot = shared.snapshot.load();
    let mut snapshot =
        RuntimeSnapshot::empty(Listener::controller_bindings(&current_snapshot.listeners));
    snapshot.gateway_ports = current_snapshot.gateway_ports.clone();
    snapshot.ready = false;
    snapshot.gateway = Some(Routing::default());
    let mut updates = vec![];
    emit_gateway_class_statuses(resources, &mut updates);
    let Some(prepared_gw) = prepare_gateway(resources, options, &mut snapshot) else {
        history.scripts.clear();
        return (Built { snapshot, updates }, history);
    };

    let (services, next_services) = convert_cached_with(
        objects(resources, "Service"),
        &history.typed.services,
        convert_service,
    );
    let (slices, next_slices) = convert_cached_with(
        objects(resources, "EndpointSlice"),
        &history.typed.slices,
        convert_endpoint_slice,
    );
    let (secrets, next_secrets) = convert_cached_with(
        objects(resources, "Secret"),
        &history.typed.secrets,
        convert_secret,
    );
    let prev_routes = std::mem::take(&mut history.typed.routes);
    let prev_route_policies = std::mem::take(&mut history.typed.route_policies);
    let prev_security_policies = std::mem::take(&mut history.typed.security_policies);
    let mut next_route_policies = new_typed_entries(prev_route_policies.len());
    let mut next_security_policies = new_typed_entries(prev_security_policies.len());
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
    let route_policies = super::route_policy::Policies::build_cached(
        resources,
        options,
        &mut updates,
        &prev_route_policies,
        &mut next_route_policies,
    );
    let (peer_ips, budget_replicas) = ready_gateway_peers(
        &dependencies.slices,
        &options.publish_namespace,
        &options.publish_service,
    );
    shared.taint_gossip.update_k8s_peers(&peer_ips);
    let security_policies = super::security_policy::Policies::build_cached(
        resources,
        options,
        &backend_index,
        &mut updates,
        &prev_security_policies,
        &mut next_security_policies,
    );
    let controls = shared.controls.active.load_full();
    let route_ctx = RouteBuildContext {
        resources,
        options,
        shared,
        listeners: &prepared_gw.listeners,
        active: &prepared_gw.active,
        experiments_disabled: prepared_gw.experiments_disabled,
        budget_replicas,
        dependencies: &dependencies,
        backend_index: &backend_index,
        tls_policies: &tls_policies,
        route_policies: &route_policies,
        security_policies: &security_policies,
        controls: &controls,
        prev_routes: &prev_routes,
    };
    let route_out = process_routes(&route_ctx, &mut history, &mut snapshot, &mut updates);
    history.typed = TypedCache {
        services: next_services,
        slices: next_slices,
        secrets: next_secrets,
        routes: route_out.next_routes,
        route_policies: next_route_policies,
        security_policies: next_security_policies,
    };
    enrich_policy_statuses(&mut updates, &route_out.policy_observations);
    history
        .scripts
        .retain(|uid, _| route_out.live_scripts.contains(uid));
    shared.tenants.retain(&route_out.active_namespaces);
    finalize_gateway_status(
        prepared_gw,
        &route_out.domains,
        shared.snapshot.load().ready,
        history.pending_restores.is_empty(),
        &mut snapshot,
        &mut updates,
    );
    (Built { snapshot, updates }, history)
}

// Gossip needs both address families. The mirror budget is shared by
// processes, so a dual-stack Pod receives a single share.
fn ready_gateway_peers(
    slices: &[Arc<EndpointSlice>],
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
