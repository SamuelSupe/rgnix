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
    let opts = ingress::Options {
        class: "rgnix".into(),
        namespaces: vec![],
        publish_namespace: "rgnix-system".into(),
        publish_service: "rgnix".into(),
        identity: "pod-0".into(),
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
    };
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
    let gw_opts = gateway::Options {
        namespace: "gw-ns".into(),
        name: "main".into(),
        namespaces: vec![],
        publish_namespace: "rgnix-system".into(),
        publish_service: "rgnix".into(),
        identity: "pod-0".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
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
