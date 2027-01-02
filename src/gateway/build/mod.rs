mod backends;
mod l4;
mod listeners;
mod policies;
mod routes;
mod scripts;
#[cfg(test)]
mod tests;
#[cfg(test)]
#[path = "../v22_prop_tests.rs"]
mod v22_prop_tests;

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
    status::Update,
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
struct CachedList<T> {
    raw: Vec<Arc<DynamicObject>>,
    typed: Vec<Arc<T>>,
    map: TypedEntries<T>,
}

#[derive(Clone, Default)]
struct TypedCache {
    services: CachedList<Service>,
    slices: CachedList<EndpointSlice>,
    secrets: CachedList<Secret>,
    peers: (String, String, Vec<std::net::IpAddr>, usize),
    routes: TypedEntries<RouteSpec>,
    l4_routes: TypedEntries<RouteSpec>,
    l4_steady: l4::L4Steady,
    certs: super::references::CertCache,
    mtls: super::references::MtlsCache,
    route_policies: TypedEntries<super::route_policy::Spec>,
    security_policies: TypedEntries<super::security_policy::Spec>,
    had_l7: bool,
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

pub(super) fn ptr_eq_slice(a: &[Arc<DynamicObject>], b: &[Arc<DynamicObject>]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Arc::ptr_eq(x, y))
}

fn convert_cached_list<T>(
    items: &[Arc<DynamicObject>],
    prev: CachedList<T>,
    convert: impl Fn(&DynamicObject) -> Option<T>,
) -> CachedList<T> {
    if ptr_eq_slice(&prev.raw, items) {
        return prev;
    }
    let mut typed = Vec::with_capacity(items.len());
    let mut map = new_typed_entries(items.len());
    for obj in items {
        let key = Arc::as_ptr(obj) as usize;
        if let Some((cached_dyn, cached_typed)) = prev.map.get(&key)
            && Arc::ptr_eq(cached_dyn, obj)
        {
            typed.push(cached_typed.clone());
            map.insert(key, (cached_dyn.clone(), cached_typed.clone()));
            continue;
        }
        if let Some(parsed) = convert(obj) {
            let arc = Arc::new(parsed);
            typed.push(arc.clone());
            map.insert(key, (obj.clone(), arc));
        }
    }
    CachedList {
        raw: items.to_vec(),
        typed,
        map,
    }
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
    pub(super) fn is_synced(&self) -> bool {
        self.pending_restores.is_empty()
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

pub(super) fn cond_at(
    object: &DynamicObject,
    type_: &str,
    status: bool,
    reason: &str,
    message: &str,
    ts: &str,
) -> Value {
    let msg = if message.len() <= 2048 {
        Value::String(message.into())
    } else {
        Value::String(message.chars().take(2048).collect())
    };
    serde_json::json!({
        "type": type_,
        "status": if status { "True" } else { "False" },
        "reason": reason,
        "message": msg,
        "observedGeneration": object.metadata.generation.unwrap_or(1),
        "lastTransitionTime": ts
    })
}

pub(super) fn conditions_at(
    object: &DynamicObject,
    accepted: bool,
    reason: &str,
    message: &str,
    resolved: bool,
    ref_reason: &str,
    ts: &str,
) -> Vec<Value> {
    vec![
        cond_at(object, "Accepted", accepted, reason, message, ts),
        cond_at(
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
            ts,
        ),
    ]
}

pub(super) fn conditions(
    object: &DynamicObject,
    accepted: bool,
    reason: &str,
    message: &str,
    resolved: bool,
    ref_reason: &str,
) -> Vec<Value> {
    let ts = k8s_openapi::chrono::Utc::now()
        .to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Secs, true);
    conditions_at(object, accepted, reason, message, resolved, ref_reason, &ts)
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
    snapshot.l4_ports = current_snapshot.l4_ports.clone();
    snapshot.ready = false;
    snapshot.gateway = Some(Routing::default());
    let ts = k8s_openapi::chrono::Utc::now()
        .to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Secs, true);
    let mut updates = vec![];
    emit_gateway_class_statuses(resources, options, &ts, &mut updates);
    let prev_certs = std::mem::take(&mut history.typed.certs);
    let prev_mtls = std::mem::take(&mut history.typed.mtls);
    let mut next_certs =
        std::collections::HashMap::with_capacity_and_hasher(prev_certs.len(), *prev_certs.hasher());
    let mut next_mtls =
        std::collections::HashMap::with_capacity_and_hasher(prev_mtls.len(), *prev_mtls.hasher());
    let mut tls_caches =
        super::references::TlsCaches(&prev_certs, &mut next_certs, &prev_mtls, &mut next_mtls);
    let Some(prepared_gw) =
        prepare_gateway((resources, options, &ts), &mut snapshot, &mut tls_caches)
    else {
        history.scripts.clear();
        return (Built { snapshot, updates }, history);
    };

    let next_services = convert_cached_list(
        objects(resources, "Service"),
        std::mem::take(&mut history.typed.services),
        convert_service,
    );
    let raw_slices = objects(resources, "EndpointSlice");
    let slices_same = ptr_eq_slice(&history.typed.slices.raw, raw_slices)
        && history.typed.peers.0 == options.publish_namespace
        && history.typed.peers.1 == options.publish_service
        && history.typed.peers.3 > 0;
    let next_slices = convert_cached_list(
        raw_slices,
        std::mem::take(&mut history.typed.slices),
        convert_endpoint_slice,
    );
    let next_secrets = convert_cached_list(
        objects(resources, "Secret"),
        std::mem::take(&mut history.typed.secrets),
        convert_secret,
    );
    let next_peers = if slices_same {
        std::mem::take(&mut history.typed.peers)
    } else {
        let (peer_ips, budget_replicas) = ready_gateway_peers(
            &next_slices.typed,
            &options.publish_namespace,
            &options.publish_service,
        );
        shared.taint_gossip.update_k8s_peers(&peer_ips);
        (
            options.publish_namespace.clone(),
            options.publish_service.clone(),
            peer_ips,
            budget_replicas,
        )
    };
    let budget_replicas = next_peers.3;

    let controls = shared.controls.active.load_full();
    let has_l7 = !objects(resources, "HTTPRoute").is_empty()
        || !objects(resources, "GRPCRoute").is_empty()
        || !objects(resources, "BackendTLSPolicy").is_empty()
        || !objects(resources, super::route_policy::POLICY_KIND).is_empty()
        || !objects(resources, super::security_policy::SECURITY_POLICY_KIND).is_empty();
    let mut l4_steady = std::mem::take(&mut history.typed.l4_steady);
    let prev_l4_routes = std::mem::take(&mut history.typed.l4_routes);
    let empty_counts = routes::Counts::new();
    let empty_owners = BTreeMap::new();

    if !has_l7
        && !prepared_gw.3.2.is_empty()
        && l4::try_reuse_steady(
            &l4_steady,
            (
                &prepared_gw,
                resources,
                options,
                &controls,
                &empty_counts,
                &empty_owners,
            ),
            (None, &mut snapshot, &mut updates),
        )
    {
        let l4_st = l4_steady;
        let cnt_fn = |i| {
            l4_st
                .1
                .3
                .iter()
                .find(|&&(k, _)| k == i)
                .map_or(0, |&(_, n)| n)
        };
        finalize_gateway_status(
            prepared_gw,
            cnt_fn,
            (
                current_snapshot.ready,
                history.pending_restores.is_empty(),
                &ts,
            ),
            &mut snapshot,
            &mut updates,
        );
        let had_l7 = history.typed.had_l7;
        history.typed = TypedCache {
            services: next_services,
            slices: next_slices,
            secrets: next_secrets,
            peers: next_peers,
            routes: new_typed_entries(0),
            l4_routes: prev_l4_routes,
            l4_steady: l4_st,
            certs: next_certs,
            mtls: next_mtls,
            route_policies: new_typed_entries(0),
            security_policies: new_typed_entries(0),
            had_l7: false,
        };
        history.scripts.clear();
        if had_l7 {
            shared.tenants.retain(&BTreeSet::new());
        }
        return (Built { snapshot, updates }, history);
    }

    let prev_routes = std::mem::take(&mut history.typed.routes);
    let prev_route_policies = std::mem::take(&mut history.typed.route_policies);
    let prev_security_policies = std::mem::take(&mut history.typed.security_policies);
    let mut next_route_policies = new_typed_entries(prev_route_policies.len());
    let mut next_security_policies = new_typed_entries(prev_security_policies.len());
    let dependencies = crate::ingress::Resources {
        ingresses: vec![],
        classes: vec![],
        services: next_services.typed.clone(),
        slices: next_slices.typed.clone(),
        secrets: next_secrets.typed.clone(),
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
    let security_policies = super::security_policy::Policies::build_cached(
        resources,
        options,
        &backend_index,
        &mut updates,
        &prev_security_policies,
        &mut next_security_policies,
    );
    let route_ctx = RouteBuildContext {
        resources,
        options,
        shared,
        listeners: prepared_gw.2,
        active: &prepared_gw.3.1,
        experiments_disabled: prepared_gw.1[2],
        require_security_policy: prepared_gw.1[3],
        budget_replicas,
        dependencies: &dependencies,
        backend_index: &backend_index,
        tls_policies: &tls_policies,
        route_policies: &route_policies,
        security_policies: &security_policies,
        controls: &controls,
        prev_routes: &prev_routes,
    };
    let mut route_out = process_routes(&route_ctx, &mut history, &mut snapshot, &mut updates);
    let has_l4 = !prepared_gw.3.2.is_empty()
        || !objects(resources, "TLSRoute").is_empty()
        || !objects(resources, "TCPRoute").is_empty();
    let next_l4_routes = if has_l4 {
        if l4::try_reuse_steady(
            &l4_steady,
            (
                &prepared_gw,
                resources,
                options,
                &controls,
                &route_out.counts,
                &route_out.domain_owners,
            ),
            (Some(&mut route_out.domains), &mut snapshot, &mut updates),
        ) {
            prev_l4_routes
        } else {
            let l4_ctx = l4::L4Ctx {
                res: resources,
                opt: options,
                pg: &prepared_gw,
                bidx: &backend_index,
                controls: &controls,
                seed_counts: &route_out.counts,
                seed_owners: &route_out.domain_owners,
                ts: ts.as_str(),
            };
            l4::process_l4_routes(
                &l4_ctx,
                &prev_l4_routes,
                &mut l4_steady,
                (Some(&mut route_out.domains), &mut snapshot, &mut updates),
            )
        }
    } else {
        l4_steady = l4::L4Steady::default();
        new_typed_entries(0)
    };
    history.typed = TypedCache {
        services: next_services,
        slices: next_slices,
        secrets: next_secrets,
        peers: next_peers,
        routes: route_out.next_routes,
        l4_routes: next_l4_routes,
        l4_steady,
        certs: next_certs,
        mtls: next_mtls,
        route_policies: next_route_policies,
        security_policies: next_security_policies,
        had_l7: !route_out.active_namespaces.is_empty(),
    };
    enrich_policy_statuses(&mut updates, &route_out.policy_observations);
    history
        .scripts
        .retain(|uid, _| route_out.live_scripts.contains(uid));
    shared.tenants.retain(&route_out.active_namespaces);
    finalize_gateway_status(
        prepared_gw,
        |i| route_out.domains.get(&i).map_or(0, BTreeSet::len),
        (
            current_snapshot.ready,
            history.pending_restores.is_empty(),
            &ts,
        ),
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
