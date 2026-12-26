//! Property tests for K8s controller invariants: Domains O(D log D) vs O(D^2) oracle,
//! EndpointSlice UID & readiness filtering, Ingress/Gateway checkpoint UID/class/size binding
//! (B77-B86, P6).

use super::{Rng, Shrink, cases, forall};
use crate::{
    gateway,
    ingress::{self, k8s::short_digest},
    tenancy::Domains,
};
use k8s_openapi::{
    api::{
        core::v1::{ConfigMap, Service, ServicePort, ServiceSpec},
        discovery::v1::{Endpoint as K8sEndpoint, EndpointConditions, EndpointPort, EndpointSlice},
        networking::v1::{IngressRule, IngressServiceBackend, IngressSpec, ServiceBackendPort},
    },
    apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference},
};
use kube::core::DynamicObject;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

fn oracle_covers(pattern: &str, host: &str) -> bool {
    pattern == host
        || (!host.starts_with("*.")
            && pattern.strip_prefix("*.").is_some_and(|suffix| {
                host.strip_suffix(suffix)
                    .and_then(|p| p.strip_suffix('.'))
                    .is_some_and(|p| !p.is_empty() && !p.contains('.'))
            }))
}

fn oracle_covers_multilabel(pattern: &str, host: &str) -> bool {
    pattern == host
        || pattern.strip_prefix("*.").is_some_and(|suffix| {
            let target = host.strip_prefix("*.").unwrap_or(host);
            target
                .strip_suffix(suffix)
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|p| !p.is_empty())
        })
}

fn oracle_domains_validate(domains: &Domains) -> bool {
    if domains.0.len() > 4096 {
        return false;
    }
    let valid_ns = |v: &str| {
        !v.is_empty()
            && v.len() <= 63
            && !v.starts_with('-')
            && !v.ends_with('-')
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let valid_host = |h: &str| {
        let name = h.strip_prefix("*.").unwrap_or(h);
        h.is_empty() || (name.len() <= 253 && name.split('.').all(valid_ns))
    };
    let items: Vec<_> = domains.0.iter().collect();
    for (i, (host, namespaces)) in items.iter().enumerate() {
        if !valid_host(host) || namespaces.is_empty() || !namespaces.iter().all(|n| valid_ns(n)) {
            return false;
        }
        for (other, owners) in &items[i + 1..] {
            if (oracle_covers_multilabel(host, other) || oracle_covers_multilabel(other, host))
                && namespaces != owners
            {
                return false;
            }
        }
    }
    true
}

fn oracle_domains_authorize(domains: &Domains, ns: &str, host: &str) -> bool {
    domains
        .0
        .iter()
        .any(|(pattern, owners)| oracle_covers(pattern, host) && owners.contains(ns))
}

#[derive(Clone, Debug)]
struct DomainsCase {
    grants: Vec<(String, Vec<String>)>,
    claims: Vec<(String, String)>,
}
impl Shrink for DomainsCase {
    fn shrink(&self) -> Vec<Self> {
        if self.grants.len() > 1 {
            vec![Self {
                grants: self.grants[..self.grants.len() / 2].to_vec(),
                claims: self.claims.clone(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b77_b78_p06_domains_matches_quadratic_oracle() {
    let host_pool = [
        "a.example.com",
        "b.example.com",
        "*.example.com",
        "x.sub.example.com",
        "*.sub.example.com",
        "single",
        "*.com",
        "foo.com",
        "",
    ];
    let ns_pool = ["ns-a", "ns-b", "ns-c"];
    forall(
        "b77_b78_p06_domains_oracle",
        cases(300),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 9);
            let grants = (0..n)
                .map(|_| {
                    let h = (*rng.pick(&host_pool)).to_string();
                    let m = rng.range_usize(1, 3);
                    let nss = (0..m).map(|_| (*rng.pick(&ns_pool)).to_string()).collect();
                    (h, nss)
                })
                .collect();
            let claims = (0..8)
                .map(|_| {
                    (
                        (*rng.pick(&ns_pool)).to_string(),
                        (*rng.pick(&host_pool)).to_string(),
                    )
                })
                .collect();
            DomainsCase { grants, claims }
        },
        |case| {
            let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (h, nss) in &case.grants {
                map.insert(h.clone(), nss.iter().cloned().collect());
            }
            let domains = Domains(map);
            let got_valid = domains.validate().is_ok();
            let want_valid = oracle_domains_validate(&domains);
            if got_valid != want_valid {
                return Err(format!(
                    "Domains::validate diverged: got={got_valid} want={want_valid} for {domains:?}"
                ));
            }
            if got_valid {
                for (ns, h) in &case.claims {
                    let spec = IngressSpec {
                        rules: Some(vec![IngressRule {
                            host: (!h.is_empty()).then(|| h.clone()),
                            http: None,
                        }]),
                        ..Default::default()
                    };
                    let got_auth = domains.authorize(ns, &spec).is_ok();
                    let want_auth = oracle_domains_authorize(&domains, ns, h);
                    if got_auth != want_auth {
                        return Err(format!(
                            "Domains::authorize({ns:?}, {h:?}) diverged: got={got_auth} want={want_auth}"
                        ));
                    }
                }
            }
            // Test claim() cross-namespace wildcard/exact conflict oracle.
            let mut claimed: BTreeMap<String, String> = BTreeMap::new();
            let mut oracle_claimed: Vec<(String, String)> = Vec::new();
            for (ns, h) in &case.claims {
                let spec = IngressSpec {
                    rules: Some(vec![IngressRule {
                        host: (!h.is_empty()).then(|| h.clone()),
                        http: None,
                    }]),
                    ..Default::default()
                };
                let got = crate::tenancy::domains::claim(ns, &spec, None, &mut claimed).is_ok();
                let conflict = oracle_claimed
                    .iter()
                    .any(|(oh, ons)| ons != ns && (oracle_covers(oh, h) || oracle_covers(h, oh)));
                let want = !conflict;
                if want {
                    oracle_claimed.push((h.clone(), ns.clone()));
                }
                if got != want {
                    return Err(format!(
                        "domains::claim({ns:?}, {h:?}) diverged: got={got} want={want}"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct SliceCase {
    service_uid: String,
    external_name: bool,
    udp_port: bool,
    slices: Vec<(String, Option<String>, bool, bool, String, u16)>,
}
impl Shrink for SliceCase {
    fn shrink(&self) -> Vec<Self> {
        if self.slices.len() > 1 {
            vec![Self {
                service_uid: self.service_uid.clone(),
                external_name: self.external_name,
                udp_port: self.udp_port,
                slices: self.slices[..self.slices.len() / 2].to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b79_b86_endpoint_slice_uid_filtering_and_checkpoint_binding() {
    forall(
        "b79_service_backend_endpoint_slice_uid",
        cases(200),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 8);
            let slices = (0..n)
                .map(|i| {
                    let addr_type = (*rng.pick(&["IPv4", "IPv6", "FQDN"])).to_string();
                    let owner_uid = match rng.next_usize(3) {
                        0 => Some("svc-uid-good".into()),
                        1 => Some("svc-uid-stale".into()),
                        _ => None,
                    };
                    let ready = rng.chance(3, 4);
                    let terminating = rng.chance(1, 4);
                    let ip = match addr_type.as_str() {
                        "IPv4" => format!("10.0.0.{}", (i % 200) + 1),
                        "IPv6" => format!("fd00::{}", i + 1),
                        _ => "example.com".into(),
                    };
                    (
                        addr_type,
                        owner_uid,
                        ready,
                        terminating,
                        ip,
                        8080 + (i as u16 % 3),
                    )
                })
                .collect();
            SliceCase {
                service_uid: "svc-uid-good".into(),
                external_name: rng.chance(1, 8),
                udp_port: rng.chance(1, 8),
                slices,
            }
        },
        |case| {
            let svc = Arc::new(Service {
                metadata: ObjectMeta {
                    name: Some("app".into()),
                    namespace: Some("default".into()),
                    uid: Some(case.service_uid.clone()),
                    ..Default::default()
                },
                spec: Some(ServiceSpec {
                    type_: Some(if case.external_name {
                        "ExternalName".into()
                    } else {
                        "ClusterIP".into()
                    }),
                    ports: Some(vec![ServicePort {
                        name: Some("http".into()),
                        port: 80,
                        protocol: Some(if case.udp_port {
                            "UDP".into()
                        } else {
                            "TCP".into()
                        }),
                        ..Default::default()
                    }]),
                    ..Default::default()
                }),
                ..Default::default()
            });
            let slices: Vec<Arc<EndpointSlice>> = case
                .slices
                .iter()
                .enumerate()
                .map(
                    |(i, (addr_type, owner_uid, ready, terminating, ip, port))| {
                        let owner_references = owner_uid.as_ref().map(|uid| {
                            vec![OwnerReference {
                                api_version: "v1".into(),
                                kind: "Service".into(),
                                name: "app".into(),
                                uid: uid.clone(),
                                ..Default::default()
                            }]
                        });
                        Arc::new(EndpointSlice {
                            metadata: ObjectMeta {
                                name: Some(format!("app-{i}")),
                                namespace: Some("default".into()),
                                labels: Some(BTreeMap::from([(
                                    "kubernetes.io/service-name".into(),
                                    "app".into(),
                                )])),
                                owner_references,
                                ..Default::default()
                            },
                            address_type: addr_type.clone(),
                            ports: Some(vec![EndpointPort {
                                name: Some("http".into()),
                                port: Some(i32::from(*port)),
                                protocol: Some("TCP".into()),
                                ..Default::default()
                            }]),
                            endpoints: vec![K8sEndpoint {
                                addresses: vec![ip.clone()],
                                conditions: Some(EndpointConditions {
                                    ready: Some(*ready),
                                    terminating: Some(*terminating),
                                    ..Default::default()
                                }),
                                ..Default::default()
                            }],
                        })
                    },
                )
                .collect();
            let reference = IngressServiceBackend {
                name: "app".into(),
                port: Some(ServiceBackendPort {
                    number: Some(80),
                    name: None,
                }),
            };
            let slices: Vec<_> = slices.iter().map(Arc::as_ref).collect();
            let (backend, err) =
                ingress::service_backend(Some(&svc), &slices, "default", &reference);
            if case.external_name || case.udp_port {
                if err.is_none() || !backend.endpoints.is_empty() {
                    return Err(
                        "ExternalName or UDP service must be rejected with 0 endpoints".into(),
                    );
                }
                return Ok(());
            }
            if err.is_some() {
                return Err(format!("valid service errored: {err:?}"));
            }
            // Compute exact expected set of SocketAddrs.
            let mut want = BTreeSet::new();
            for (addr_type, owner_uid, ready, terminating, ip, port) in &case.slices {
                if !matches!(addr_type.as_str(), "IPv4" | "IPv6") {
                    continue;
                }
                if owner_uid.as_deref().is_some_and(|u| u != case.service_uid) {
                    continue;
                }
                if !*ready || *terminating {
                    continue;
                }
                if let Ok(parsed) = ip.parse::<std::net::IpAddr>() {
                    want.insert(std::net::SocketAddr::new(parsed, *port));
                }
            }
            let got: BTreeSet<_> = backend.endpoints.iter().map(|e| e.address).collect();
            if got != want {
                return Err(format!(
                    "EndpointSlice filtering mismatch: got={got:?} want={want:?}"
                ));
            }
            Ok(())
        },
    );

    // B81: Ingress & Gateway checkpoint restore enforces UID, class/gateway UID, and size bounds.
    let opts = ingress::Options::for_test();
    let accepted = ingress::checkpoint::Accepted {
        schema: 1,
        class: "rgnix".into(),
        uid: "ing-uid-1".into(),
        namespace: "default".into(),
        name: "app".into(),
        reference: "cm/key".into(),
        plugin_uid: "cm-uid-1".into(),
        source: "function on_request() { return pass(); }".into(),
        format: crate::script::PluginFormat::Rgl,
        source_b64: String::new(),
        config_json: None,
        spec: IngressSpec::default(),
        body_policy: Default::default(),
        policy: BTreeMap::new(),
    };
    let cm = Arc::new(ConfigMap {
        metadata: ObjectMeta {
            name: Some(ingress::checkpoint::name(&opts.class, "ing-uid-1")),
            namespace: Some(opts.publish_namespace.clone()),
            labels: Some(BTreeMap::from([(
                "rgnix.io/checkpoint-class".into(),
                short_digest(&opts.class),
            )])),
            ..Default::default()
        },
        data: Some(BTreeMap::from([(
            "accepted.json".into(),
            serde_json::to_string(&accepted).unwrap(),
        )])),
        ..Default::default()
    });
    let res = ingress::Resources {
        ingresses: vec![],
        classes: vec![],
        services: vec![],
        slices: vec![],
        secrets: vec![],
        maps: vec![cm],
    };
    assert!(
        ingress::checkpoint::restore(&res, &opts, "ing-uid-1", "cm-uid-1").is_some(),
        "matching Ingress checkpoint must restore"
    );
    assert!(
        ingress::checkpoint::restore(&res, &opts, "ing-uid-1", "cm-uid-other").is_none(),
        "B81: mismatched plugin_uid must NOT restore"
    );
    assert!(
        ingress::checkpoint::restore(&res, &opts, "ing-uid-other", "cm-uid-1").is_none(),
        "B81: mismatched ingress UID must NOT restore"
    );

    // Gateway checkpoint gateway_uid mismatch rejection.
    let mut gw_opts = gateway::Options::for_test();
    gw_opts.namespace = "gw-ns".into();
    gw_opts.name = "main".into();
    gw_opts.namespaces.clear();
    gw_opts.publish_namespace = "rgnix-system".into();
    gw_opts.publish_service = "rgnix".into();
    gw_opts.identity = "pod-0".into();
    let route_obj: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"name": "r1", "namespace": "default", "uid": "rt-uid-1"}
    }))
    .unwrap();
    let gw_good: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": "main", "namespace": "gw-ns", "uid": "gw-uid-1"}
    }))
    .unwrap();
    let gw_recreated: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"name": "main", "namespace": "gw-ns", "uid": "gw-uid-2"}
    }))
    .unwrap();
    let gw_acc = gateway::checkpoint::Accepted {
        schema: 1,
        gateway_uid: "gw-uid-1".into(),
        namespace: "default".into(),
        name: "r1".into(),
        kind: "HTTPRoute".into(),
        uid: "rt-uid-1".into(),
        reference: "cm/key".into(),
        configmap_uid: "cm-uid-1".into(),
        source: "function on_request() { return pass(); }".into(),
        format: crate::script::PluginFormat::Rgl,
        source_b64: String::new(),
        artifact_url: String::new(),
        artifact_sha256: String::new(),
        config_json: None,
        spec: gateway::spec::RouteSpec {
            parent_refs: vec![],
            hostnames: vec![],
            rules: vec![],
        },
        annotations: BTreeMap::new(),
    };
    let gw_cm: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": gateway::checkpoint::name(&gw_opts, "rt-uid-1"),
            "namespace": gw_opts.publish_namespace,
            "labels": { "rgnix.io/gateway-checkpoint": gateway::checkpoint::scope(&gw_opts) }
        },
        "data": { "accepted.json": serde_json::to_string(&gw_acc).unwrap() }
    }))
    .unwrap();
    let mut gw_res_good = gateway::controller::Resources::new();
    gw_res_good.insert("Gateway".into(), vec![Arc::new(gw_good)]);
    gw_res_good.insert("ConfigMap".into(), vec![Arc::new(gw_cm.clone())]);
    assert!(
        gateway::checkpoint::restore(&gw_res_good, &gw_opts, &route_obj, "HTTPRoute").is_some()
    );

    let mut gw_res_bad = gateway::controller::Resources::new();
    gw_res_bad.insert("Gateway".into(), vec![Arc::new(gw_recreated)]);
    gw_res_bad.insert("ConfigMap".into(), vec![Arc::new(gw_cm)]);
    assert!(
        gateway::checkpoint::restore(&gw_res_bad, &gw_opts, &route_obj, "HTTPRoute").is_none(),
        "B81: recreated Gateway UID must invalidate old checkpoint"
    );
}

#[derive(Clone, Debug)]
struct PolicyGraphCase {
    is_grpc: bool,
    route_ns: String,
    backend_ns: String,
    grant_mode: u8, // 0=none, 1=valid, 2=wrong_from_ns, 3=wrong_from_kind, 4=wrong_to_name, 5=non_string_group
    ns_allow_mode: u8, // 0=Same, 1=All, 2=SelectorMatch, 3=SelectorMismatch, 4=SelectorMalformed, 5=NonStringFrom
    route_policy_mode: u8, // 0=none, 1=valid, 2=parse_error, 3=semantic_error
    gw_sec_mode: u8,   // 0=none, 1=valid, 2=parse_error, 3=ungranted_cross_ns_ref
    rt_sec_mode: u8,   // 0=none, 1=valid, 2=parse_error, 3=bad_alias, 4=ungranted_cross_ns_ref
    has_redirect: bool,
    has_mirror: bool,
    has_rollout: bool,
    has_script: bool,
}

impl Shrink for PolicyGraphCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.has_redirect {
            out.push(Self {
                has_redirect: false,
                ..self.clone()
            });
        }
        if self.has_mirror {
            out.push(Self {
                has_mirror: false,
                ..self.clone()
            });
        }
        if self.has_rollout {
            out.push(Self {
                has_rollout: false,
                ..self.clone()
            });
        }
        if self.has_script {
            out.push(Self {
                has_script: false,
                ..self.clone()
            });
        }
        if self.route_policy_mode > 0 {
            out.push(Self {
                route_policy_mode: 0,
                ..self.clone()
            });
        }
        if self.gw_sec_mode > 0 {
            out.push(Self {
                gw_sec_mode: 0,
                ..self.clone()
            });
        }
        if self.rt_sec_mode > 0 {
            out.push(Self {
                rt_sec_mode: 0,
                ..self.clone()
            });
        }
        out
    }
}

#[test]
fn prop_formal_fail_closed_policy_and_cross_namespace_reference_grant() {
    let good_wasm =
        crate::script::compile("function on_request() return route.pass() end").unwrap();
    let good_wasm_b64 = crate::script::encode_base64(&good_wasm);
    let shared = crate::runtime::Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![
        crate::model::Listener::for_test("127.0.0.1:18090", false),
    ]));

    forall(
        "formal_fail_closed_policy_and_ref_grant",
        cases(256),
        |rng: &mut Rng| {
            let route_ns = (*rng.pick(&["edge", "app-a", "app-b"])).to_string();
            let backend_ns = (*rng.pick(&["edge", "app-a", "app-b", "secret-ns"])).to_string();
            let is_grpc = rng.chance(1, 3);
            let has_redirect = !is_grpc && rng.chance(1, 3);
            let has_rollout = !has_redirect && route_ns == backend_ns && rng.chance(1, 2);
            let has_mirror = !is_grpc && !has_rollout && rng.chance(1, 3);
            PolicyGraphCase {
                is_grpc,
                route_ns,
                backend_ns,
                grant_mode: rng.range_u64(0, 5) as u8,
                ns_allow_mode: rng.range_u64(0, 5) as u8,
                route_policy_mode: rng.range_u64(0, 3) as u8,
                gw_sec_mode: rng.range_u64(0, 3) as u8,
                rt_sec_mode: rng.range_u64(0, 4) as u8,
                has_redirect,
                has_mirror,
                has_rollout,
                has_script: rng.chance(1, 2),
            }
        },
        |case| {
            let route_kind = if case.is_grpc {
                "GRPCRoute"
            } else {
                "HTTPRoute"
            };
            let mut opts = gateway::Options::for_test();
            opts.namespaces.clear();
            opts.identity = "pod-0".into();

            let mut res = gateway::controller::Resources::new();
            res.insert(
                "GatewayClass".into(),
                vec![Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "GatewayClass",
                        "metadata": {"name": "rgnix", "generation": 1},
                        "spec": {"controllerName": gateway::CONTROLLER}
                    }))
                    .unwrap(),
                )],
            );
            let allowed_ns = match case.ns_allow_mode {
                0 => json!({"from": "Same"}),
                1 => json!({"from": "All"}),
                2 => json!({
                    "from": "Selector",
                    "selector": {
                        "matchLabels": {"tier": "allowed"},
                        "matchExpressions": [{"key": "env", "operator": "Exists"}]
                    }
                }),
                3 => json!({
                    "from": "Selector",
                    "selector": {
                        "matchExpressions": [{"key": "env", "operator": "In", "values": ["other"]}]
                    }
                }),
                4 => json!({
                    "from": "Selector",
                    "selector": {
                        "matchExpressions": [{"key": "env", "operator": "Exists", "values": ["forbid-nonempty"]}]
                    }
                }),
                _ => json!({"from": 12345}),
            };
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
                                "allowedRoutes": {"namespaces": allowed_ns}
                            }]
                        }
                    }))
                    .unwrap(),
                )],
            );
            res.insert(
                "Namespace".into(),
                ["edge", "app-a", "app-b", "secret-ns"]
                    .into_iter()
                    .map(|ns| {
                        Arc::new(
                            serde_json::from_value(json!({
                                "apiVersion": "v1",
                                "kind": "Namespace",
                                "metadata": {
                                    "name": ns,
                                    "labels": {"tier": "allowed", "env": "prod"}
                                }
                            }))
                            .unwrap(),
                        )
                    })
                    .collect(),
            );
            // Put backend Service + EndpointSlice in every candidate namespace.
            let mut svcs = Vec::new();
            let mut slices = Vec::new();
            for (i, ns) in ["edge", "app-a", "app-b", "secret-ns"]
                .into_iter()
                .enumerate()
            {
                svcs.push(Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": "svc", "namespace": ns, "uid": format!("svc-{i}")},
                        "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
                    }))
                    .unwrap(),
                ));
                slices.push(Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "discovery.k8s.io/v1",
                        "kind": "EndpointSlice",
                        "metadata": {
                            "name": format!("svc-{i}"),
                            "namespace": ns,
                            "labels": {"kubernetes.io/service-name": "svc"}
                        },
                        "addressType": "IPv4",
                        "endpoints": [{"addresses": [format!("10.0.0.{}", i + 1)], "conditions": {"ready": true}}],
                        "ports": [{"port": 8080}]
                    }))
                    .unwrap(),
                ));
            }
            res.insert("Service".into(), svcs);
            res.insert("EndpointSlice".into(), slices);
            res.insert(
                "ConfigMap".into(),
                vec![Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "metadata": {"name": "plug", "namespace": case.route_ns, "uid": "cm-plug"},
                        "binaryData": {"p.wasm": good_wasm_b64}
                    }))
                    .unwrap(),
                )],
            );

            // ReferenceGrant in backend_ns.
            if case.grant_mode > 0 {
                let grant_spec = match case.grant_mode {
                    1 => json!({
                        "from": [{"group": gateway::GROUP, "kind": route_kind, "namespace": case.route_ns}],
                        "to": [{"group": "", "kind": "Service", "name": "svc"}]
                    }),
                    2 => json!({
                        "from": [{"group": gateway::GROUP, "kind": route_kind, "namespace": "other-ns"}],
                        "to": [{"group": "", "kind": "Service", "name": "svc"}]
                    }),
                    3 => json!({
                        "from": [{"group": gateway::GROUP, "kind": "Gateway", "namespace": case.route_ns}],
                        "to": [{"group": "", "kind": "Service", "name": "svc"}]
                    }),
                    4 => json!({
                        "from": [{"group": gateway::GROUP, "kind": route_kind, "namespace": case.route_ns}],
                        "to": [{"group": "", "kind": "Service", "name": "different-svc"}]
                    }),
                    _ => json!({
                        "from": [{"group": gateway::GROUP, "kind": route_kind, "namespace": case.route_ns}],
                        "to": [{"group": 123, "kind": "Service", "name": "svc"}]
                    }),
                };
                res.insert(
                    "ReferenceGrant".into(),
                    vec![Arc::new(
                        serde_json::from_value(json!({
                            "apiVersion": "gateway.networking.k8s.io/v1",
                            "kind": "ReferenceGrant",
                            "metadata": {"name": "rg-1", "namespace": case.backend_ns},
                            "spec": grant_spec
                        }))
                        .unwrap(),
                    )],
                );
            }

            let mut rule = if case.has_redirect {
                json!({
                    "filters": [{
                        "type": "RequestRedirect",
                        "requestRedirect": {"hostname": "moved.example.test", "statusCode": 302}
                    }]
                })
            } else {
                let mut r = json!({
                    "backendRefs": [{
                        "name": "svc",
                        "namespace": case.backend_ns,
                        "port": 80
                    }]
                });
                if case.has_mirror {
                    r["filters"] = json!([{
                        "type": "RequestMirror",
                        "requestMirror": {
                            "backendRef": {"name": "svc", "namespace": case.backend_ns, "port": 80}
                        }
                    }]);
                }
                r
            };
            if !case.is_grpc {
                rule["matches"] = json!([{"path": {"type": "PathPrefix", "value": "/app"}}]);
            }
            let mut annotations = serde_json::Map::new();
            if case.has_script {
                annotations.insert("rgnix.io/script".into(), json!("plug/p.wasm"));
            }
            if case.has_rollout {
                annotations.insert(
                    "rgnix.io/traffic-policy".into(),
                    json!(json!({
                        "revision": "rev-1",
                        "backends": [{"service": "svc:80", "weight": 100}],
                        "rollback": {"fallback": "svc:80", "min_requests": 2, "error_percent": 50, "window_seconds": 60}
                    }).to_string()),
                );
            }
            res.insert(
                route_kind.into(),
                vec![Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": route_kind,
                        "metadata": {
                            "name": "rt",
                            "namespace": case.route_ns,
                            "uid": "rt-1",
                            "annotations": annotations
                        },
                        "spec": {
                            "parentRefs": [{"name": "edge", "namespace": "edge"}],
                            "rules": [rule]
                        }
                    }))
                    .unwrap(),
                )],
            );

            // RoutePolicy (valid / parse_error / semantic_error).
            if case.route_policy_mode > 0 {
                let rp_spec = match case.route_policy_mode {
                    1 => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "rateLimit": {"local": {"requestsPerSecond": 50, "key": "ip"}}
                    }),
                    2 => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "unknownPolicyFieldTypo": true
                    }),
                    _ => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "rateLimit": {"local": {"requestsPerSecond": 0, "key": "ip"}}
                    }),
                };
                res.insert(
                    gateway::route_policy::POLICY_KIND.into(),
                    vec![Arc::new(
                        serde_json::from_value(json!({
                            "apiVersion": "rgnix.io/v1beta1",
                            "kind": "RoutePolicy",
                            "metadata": {"name": "rp-1", "namespace": case.route_ns},
                            "spec": rp_spec
                        }))
                        .unwrap(),
                    )],
                );
            }

            // SecurityPolicy (Gateway & Route: valid / parse_error / bad_alias / ungranted cross-ns ref).
            let mut sec_objs = Vec::new();
            if case.gw_sec_mode > 0 {
                let sp_spec = match case.gw_sec_mode {
                    1 => json!({
                        "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                        "mode": "enforce"
                    }),
                    2 => json!({
                        "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                        "mode": "enforce",
                        "unknownTypoField": true
                    }),
                    _ => json!({
                        "targetRefs": [{"kind": "Gateway", "name": "edge"}],
                        "mode": "enforce",
                        "deception": {"honeypotBackendRef": {"namespace": "secret-ns", "name": "svc", "port": 80}}
                    }),
                };
                sec_objs.push(Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "rgnix.io/v1beta1",
                        "kind": "SecurityPolicy",
                        "metadata": {"name": "gw-sp", "namespace": "edge"},
                        "spec": sp_spec
                    }))
                    .unwrap(),
                ));
            }
            if case.rt_sec_mode > 0 {
                let sp_spec = match case.rt_sec_mode {
                    1 => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "mode": "enforce"
                    }),
                    2 => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "mode": "bogus-mode"
                    }),
                    3 => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "mode": "enforce",
                        "deception": {"honeypotBackend": "undeclared:80"}
                    }),
                    _ => json!({
                        "targetRefs": [{"kind": route_kind, "name": "rt"}],
                        "mode": "enforce",
                        "forensic": {"mirrorBackendRef": {"namespace": "secret-ns", "name": "svc", "port": 80}}
                    }),
                };
                sec_objs.push(Arc::new(
                    serde_json::from_value(json!({
                        "apiVersion": "rgnix.io/v1beta1",
                        "kind": "SecurityPolicy",
                        "metadata": {"name": "rt-sp", "namespace": case.route_ns},
                        "spec": sp_spec
                    }))
                    .unwrap(),
                ));
            }
            if !sec_objs.is_empty() {
                res.insert(
                    gateway::security_policy::SECURITY_POLICY_KIND.into(),
                    sec_objs,
                );
            }

            let mut hist = gateway::build::History::default();
            hist.strict.insert("rt-1".into());
            let (built, _) = gateway::build::build(&res, &opts, &shared, hist);
            let entries = &built.snapshot.gateway.as_ref().unwrap().listeners[0].entries;

            // Invariant 1: Listener namespace selector enforcement.
            let ns_allowed = match case.ns_allow_mode {
                0 => case.route_ns == "edge",
                1 | 2 => true,
                _ => false,
            };
            if !ns_allowed {
                if !entries.is_empty() {
                    return Err(format!(
                        "route in disallowed namespace {:?} (mode={}) was programmed!",
                        case.route_ns, case.ns_allow_mode
                    ));
                }
                return Ok(());
            }

            // Invariant 2: Ungranted cross-namespace backendRef MUST NEVER resolve!
            let cross_ns = case.route_ns != case.backend_ns;
            let granted = !cross_ns || case.grant_mode == 1;
            if !granted {
                let leaked_key = format!("gateway:rt-1:{}/svc:80", case.backend_ns);
                if built.snapshot.backends.contains_key(&leaked_key) {
                    return Err(format!(
                        "ungranted cross-ns backend {leaked_key} leaked into snapshot.backends!"
                    ));
                }
                for e in entries {
                    if e.route.allowed_backends.values().any(|v| v == &leaked_key) {
                        return Err(format!(
                            "ungranted cross-ns backend {leaked_key} leaked into allowed_backends!"
                        ));
                    }
                    if let Some(gw) = &e.route.settings.gateway {
                        if gw
                            .backends
                            .iter()
                            .any(|(b, _)| b.as_deref() == Some(&leaked_key))
                        {
                            return Err(
                                "ungranted cross-ns backend leaked into gateway backends!".into()
                            );
                        }
                        if gw
                            .mirror
                            .as_ref()
                            .is_some_and(|m| m.backend.as_deref() == Some(&leaked_key))
                        {
                            return Err("ungranted cross-ns backend leaked into mirror!".into());
                        }
                    }
                }
            }

            // Invariant 3: Ungranted cross-namespace SecurityPolicy backendRef MUST NEVER leak!
            if (case.gw_sec_mode == 3 || (case.rt_sec_mode == 4 && case.route_ns != "secret-ns"))
                && built
                    .snapshot
                    .backends
                    .contains_key("defense:secret-ns/svc:80")
            {
                return Err("ungranted SecurityPolicy cross-ns backend leaked!".into());
            }

            // Invariant 4: Invalid / parse-error RoutePolicy or SecurityPolicy MUST FAIL CLOSED —
            // ZERO leakage of rollout, script, redirect, mirror, declarative, or allowed_backends!
            let invalid_rp = matches!(case.route_policy_mode, 2 | 3);
            let invalid_gw_sp = matches!(case.gw_sec_mode, 2 | 3);
            let invalid_rt_sp = matches!(case.rt_sec_mode, 2 | 3)
                || (case.rt_sec_mode == 4 && case.route_ns != "secret-ns");
            if invalid_rp || invalid_gw_sp || invalid_rt_sp {
                if entries.is_empty() {
                    return Err(format!(
                        "invalid policy dropped route instead of programming fail-closed entry (rp={} gw_sp={} rt_sp={})",
                        case.route_policy_mode, case.gw_sec_mode, case.rt_sec_mode
                    ));
                }
                for e in entries {
                    if e.route.rollout.is_some() {
                        return Err("rollout leaked under invalid policy!".into());
                    }
                    if e.route.script.is_some() {
                        return Err("script leaked under invalid policy!".into());
                    }
                    if !e.route.allowed_backends.is_empty() {
                        return Err("allowed_backends leaked under invalid policy!".into());
                    }
                    if e.route.settings.experiment.declarative.is_some() {
                        return Err("declarative experiment leaked under invalid policy!".into());
                    }
                    if e.route.settings.proxy.cache.is_some() {
                        return Err("cache settings leaked under invalid policy!".into());
                    }
                    let gw = e
                        .route
                        .settings
                        .gateway
                        .as_ref()
                        .ok_or("fail-closed gateway route missing gateway policy")?;
                    if gw.redirect.is_some() {
                        return Err("redirect leaked under invalid policy!".into());
                    }
                    if gw.mirror.is_some() {
                        return Err("mirror leaked under invalid policy!".into());
                    }
                    if gw.backends.iter().any(|(b, _)| b.is_some()) {
                        return Err("valid backend leaked under invalid policy!".into());
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct CheckpointCase {
    is_wasm: bool,
    payload: Vec<u8>,
    legacy_mode: bool,
    extra_bloat_bytes: usize,
    duplicate_wasm_keys: bool,
}

impl Shrink for CheckpointCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.payload.len() > 16 {
            out.push(Self {
                payload: self.payload[..self.payload.len() / 2].to_vec(),
                ..self.clone()
            });
        }
        if self.extra_bloat_bytes > 0 {
            out.push(Self {
                extra_bloat_bytes: 0,
                ..self.clone()
            });
        }
        out
    }
}

#[test]
fn prop_formal_checkpoint_codec_roundtrip_size_bound_and_legacy_fallback() {
    use k8s_openapi::ByteString;

    forall(
        "formal_checkpoint_codec_invariants",
        cases(180),
        |rng: &mut Rng| {
            let is_wasm = rng.bool();
            let legacy_mode = !is_wasm && rng.chance(1, 3);
            let compressible = rng.chance(2, 3);
            let size = if is_wasm {
                if rng.chance(1, 6) {
                    // Occasionally generate large payloads near/above limit.
                    rng.range_usize(16 * 1024, 128 * 1024)
                } else {
                    rng.range_usize(16, 4096)
                }
            } else {
                rng.range_usize(16, 2048)
            };
            let mut payload = Vec::with_capacity(size);
            if is_wasm {
                payload.extend_from_slice(b"\0asm\x01\x00\x00\x00");
                if compressible {
                    while payload.len() < size {
                        payload.extend_from_slice(b"compressible-wasm-segment-0123456789");
                    }
                    payload.truncate(size);
                } else {
                    while payload.len() < size {
                        payload.push((rng.next_u64() & 0xff) as u8);
                    }
                }
            } else {
                let body = rng.ascii_string(b"abcdef0123456789 _\n", size, size);
                payload.extend_from_slice(body.as_bytes());
            }
            CheckpointCase {
                is_wasm,
                payload,
                legacy_mode,
                extra_bloat_bytes: if rng.chance(1, 8) {
                    1024 * 1024 + 64
                } else {
                    0
                },
                duplicate_wasm_keys: is_wasm && rng.chance(1, 4),
            }
        },
        |case| {
            let (format, source, source_b64) = if case.is_wasm {
                (
                    crate::script::PluginFormat::Wasm,
                    String::new(),
                    crate::script::encode_base64(&case.payload),
                )
            } else {
                (
                    crate::script::PluginFormat::Rgl,
                    String::from_utf8(case.payload.clone()).unwrap(),
                    String::new(),
                )
            };
            let acc = gateway::checkpoint::Accepted {
                schema: 2,
                gateway_uid: "gw-1".into(),
                namespace: "app".into(),
                name: "rt".into(),
                kind: "HTTPRoute".into(),
                uid: "rt-1".into(),
                reference: "cm/key".into(),
                configmap_uid: "cm-1".into(),
                source,
                format,
                source_b64,
                artifact_url: String::new(),
                artifact_sha256: String::new(),
                config_json: Some(r#"{"k":"v"}"#.into()),
                spec: gateway::spec::RouteSpec {
                    parent_refs: vec![],
                    hostnames: vec![],
                    rules: vec![],
                },
                annotations: BTreeMap::new(),
            };

            if case.legacy_mode {
                let raw_json = serde_json::to_string(&acc).unwrap();
                let cm = ConfigMap {
                    data: Some(BTreeMap::from([(
                        ingress::k8s::CHECKPOINT_DATA.into(),
                        raw_json.clone(),
                    )])),
                    ..Default::default()
                };
                let dyn_cm: DynamicObject = serde_json::from_value(json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": "cp", "namespace": "edge"},
                    "data": {ingress::k8s::CHECKPOINT_DATA: raw_json}
                }))
                .unwrap();
                let d1: gateway::checkpoint::Accepted =
                    ingress::k8s::decode_checkpoint_from_configmap(
                        &cm,
                        |a: &mut gateway::checkpoint::Accepted, w| {
                            a.source_b64 = crate::script::encode_base64(&w);
                        },
                    )
                    .ok_or("legacy typed ConfigMap decode failed")?;
                let d2: gateway::checkpoint::Accepted =
                    ingress::k8s::decode_checkpoint_from_dynamic(
                        &dyn_cm,
                        |a: &mut gateway::checkpoint::Accepted, w| {
                            a.source_b64 = crate::script::encode_base64(&w);
                        },
                    )
                    .ok_or("legacy DynamicObject decode failed")?;
                if d1 != acc || d2 != acc {
                    return Err("legacy checkpoint round-trip mismatch".into());
                }
                return Ok(());
            }

            let mut encoded = acc.encode_binary_data().map_err(|e| format!("{e:#}"))?;
            let encoded_sum: usize = encoded.values().map(Vec::len).sum();
            if encoded_sum > ingress::k8s::CHECKPOINT_MAX_BYTES {
                return Err(format!(
                    "encoded checkpoint exceeded max bytes: {encoded_sum}"
                ));
            }
            if case.extra_bloat_bytes > 0 {
                encoded.insert("extra.bin".into(), vec![0x5a; case.extra_bloat_bytes]);
            }
            if case.duplicate_wasm_keys && case.extra_bloat_bytes == 0 {
                // Inject both `plugin.wasm.gz` and `plugin.wasm` to verify typed/dynamic parity.
                encoded
                    .entry(ingress::k8s::CHECKPOINT_WASM_GZ.into())
                    .or_insert_with(|| ingress::k8s::gzip_bytes(&case.payload).unwrap());
                encoded
                    .entry(ingress::k8s::CHECKPOINT_WASM_RAW.into())
                    .or_insert_with(|| case.payload.clone());
            }

            let total_bytes: usize = encoded.values().map(Vec::len).sum();
            let cm = ConfigMap {
                binary_data: Some(
                    encoded
                        .iter()
                        .map(|(k, v)| (k.clone(), ByteString(v.clone())))
                        .collect(),
                ),
                ..Default::default()
            };
            let dyn_bin: serde_json::Map<String, serde_json::Value> = encoded
                .iter()
                .map(|(k, v)| (k.clone(), json!(crate::script::encode_base64(v))))
                .collect();
            let dyn_cm: DynamicObject = serde_json::from_value(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cp", "namespace": "edge"},
                "binaryData": dyn_bin
            }))
            .unwrap();

            let d1: Option<gateway::checkpoint::Accepted> =
                ingress::k8s::decode_checkpoint_from_configmap(
                    &cm,
                    |a: &mut gateway::checkpoint::Accepted, w| {
                        a.source_b64 = crate::script::encode_base64(&w);
                    },
                );
            let d2: Option<gateway::checkpoint::Accepted> =
                ingress::k8s::decode_checkpoint_from_dynamic(
                    &dyn_cm,
                    |a: &mut gateway::checkpoint::Accepted, w| {
                        a.source_b64 = crate::script::encode_base64(&w);
                    },
                );
            if (d1.is_some()) != (d2.is_some()) {
                return Err(format!(
                    "typed vs dynamic checkpoint decoder diverged (total={total_bytes}): typed={} dynamic={}",
                    d1.is_some(),
                    d2.is_some()
                ));
            }
            if total_bytes > 1024 * 1024 {
                if d1.is_some() || d2.is_some() {
                    return Err(format!(
                        "oversized binaryData ({total_bytes} > 1 MiB) was accepted!"
                    ));
                }
            } else {
                let d1 = d1.ok_or("valid typed checkpoint failed decode")?;
                let d2 = d2.ok_or("valid dynamic checkpoint failed decode")?;
                if d1 != acc || d2 != acc {
                    return Err("checkpoint binaryData round-trip diverged".into());
                }
                if d1.decode_bytes().map_err(|e| e.to_string())? != case.payload {
                    return Err("decoded payload bytes differed from original".into());
                }
            }
            Ok(())
        },
    );

    // Permanent regression for simultaneous `plugin.wasm.gz` + `plugin.wasm` > 1 MiB total-size bound!
    let meta_gz = ingress::k8s::gzip_bytes(br#"{"ok":true}"#).unwrap();
    let gz_part = vec![0x11; 600 * 1024];
    let raw_part = vec![0x22; 426 * 1024]; // 600 KiB + 426 KiB = 1026 KiB > 1024 KiB, yet < 1024 KiB + 4096!
    let dyn_dual: DynamicObject = serde_json::from_value(json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "cp", "namespace": "edge"},
        "binaryData": {
            ingress::k8s::CHECKPOINT_BINARY_DATA: crate::script::encode_base64(&meta_gz),
            ingress::k8s::CHECKPOINT_WASM_GZ: crate::script::encode_base64(&gz_part),
            ingress::k8s::CHECKPOINT_WASM_RAW: crate::script::encode_base64(&raw_part),
        }
    }))
    .unwrap();
    assert!(
        ingress::k8s::decode_checkpoint_from_dynamic::<serde_json::Value>(&dyn_dual, |_, _| {})
            .is_none(),
        "simultaneous plugin.wasm.gz + plugin.wasm exceeding 1 MiB must be rejected by dynamic decoder"
    );
}
