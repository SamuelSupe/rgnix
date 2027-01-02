use super::*;
use crate::gateway::{
    CONTROLLER,
    references::test_fixtures::{
        basic_gateway_resources, dyn_spec, endpoint_slice, gateway_class, obj, service,
    },
};
use kube::ResourceExt;
use serde_json::json;
use sha2::{Digest, Sha256};

fn shared_listener(addr: &str, tls: bool) -> Arc<Shared> {
    Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(addr, tls)]))
}

fn http_route(
    ns: &str,
    name: &str,
    uid: &str,
    annotations: Option<Value>,
    rules: Value,
) -> Arc<DynamicObject> {
    let mut meta = json!({"name": name, "namespace": ns, "uid": uid});
    if let Some(ann) = annotations {
        meta["annotations"] = ann;
    }
    obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": meta,
        "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}], "rules": rules}
    }))
}

fn gw_resources(
    binary_wasm: &[u8],
    endpoints_ready: bool,
    checkpoint: Option<DynamicObject>,
) -> Resources {
    let mut res = Resources::new();
    res.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    res.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    res.insert(
        "HTTPRoute".into(),
        vec![http_route(
            "app",
            "app",
            "rt-1",
            Some(json!({"rgnix.io/script": "router-cm/router.wasm"})),
            json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
        )],
    );
    res.insert("Service".into(), vec![service("app", "api", 8080)]);
    let mut slice = (*endpoint_slice("app", "api", "10.0.0.10", 8080)).clone();
    if !endpoints_ready {
        slice.data["endpoints"] = json!([]);
    }
    res.insert("EndpointSlice".into(), vec![Arc::new(slice)]);
    let mut cm_vec = vec![obj(json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "router-cm", "namespace": "app", "uid": "cm-1"},
        "binaryData": {"router.wasm": crate::script::encode_base64(binary_wasm)}
    }))];
    if let Some(cp) = checkpoint {
        cm_vec.push(Arc::new(cp));
    }
    res.insert("ConfigMap".into(), cm_vec);
    res
}

fn test_opts(artifact_policy: crate::script::artifact::ArtifactPolicy) -> Options {
    let mut opts = Options::for_test();
    opts.namespaces.clear();
    opts.identity = "pod-0".into();
    opts.artifact_policy = artifact_policy;
    opts
}

#[test]
fn gateway_removing_listener_annotation_restores_startup_policy() {
    let shared = shared_listener("127.0.0.1:18443", true);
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
    let shared = shared_listener("127.0.0.1:18080", false);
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
    resources.insert(
        "GatewayClass".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "other-rgnix", "generation": 2},
            "spec": {"controllerName": CONTROLLER, "description": "updated"}
        }))],
    );
    let (built, _) = build(&resources, &opts, &shared, History::default());
    assert_eq!(built.updates.len(), 1);
    let accepted = &built.updates[0].status["conditions"][0];
    assert_eq!(accepted["status"], "True");
    assert_eq!(accepted["observedGeneration"], 2);
}

#[test]
fn gateway_reports_attached_route_with_unresolved_refs_without_programming_listener() {
    let shared = shared_listener("127.0.0.1:18443", true);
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
fn wasm_configmap_hot_update_retains_valid_plugin_on_bad_update_and_applies_endpoint_withdrawal() {
    let shared = shared_listener("127.0.0.1:18080", false);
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
    let shared = shared_listener("127.0.0.1:18081", false);
    let mut res = gw_resources(&[], true, None);
    // Remove annotation from HTTPRoute; attach RoutePolicy artifact instead.
    res.upsert(
        "HTTPRoute",
        http_route(
            "app",
            "app",
            "rt-1",
            None,
            json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
        ),
    );
    res.insert(
        super::super::route_policy::POLICY_KIND.into(),
        vec![dyn_spec(
            "rgnix.io/v1alpha1",
            "RoutePolicy",
            "app",
            "rp-1",
            json!({
                "targetRefs": [{"kind": "HTTPRoute", "name": "app"}],
                "script": {
                    "artifact": {"url": "https://artifacts.internal/plugins/router.wasm", "sha256": hex},
                    "config": {"canaryPercent": 10}
                }
            }),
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
    let shared = shared_listener("127.0.0.1:18082", false);
    let opts = test_opts(Default::default());

    let build_with_ports = |ports: serde_json::Value| {
        let mut res = gw_resources(&[], true, None);
        res.upsert(
            "Service",
            obj(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "api", "namespace": "app", "uid": "svc-1"},
                "spec": { "ports": ports }
            })),
        );
        res.upsert(
            "EndpointSlice",
            obj(json!({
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
            })),
        );
        res.upsert(
            "HTTPRoute",
            http_route(
                "app",
                "app",
                "rt-1",
                None,
                json!([{"backendRefs": [{"name": "api", "port": 80}]}]),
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

#[test]
fn invalid_security_policy_fails_closed_across_rollout_redirect_script_and_declarative() {
    let shared = shared_listener("127.0.0.1:18083", false);
    let opts = test_opts(Default::default());
    let good_wasm =
        crate::script::compile("function on_request() return route.pass() end").unwrap();
    let mut res = gw_resources(&good_wasm, true, None);
    // Route has script, traffic-policy rollout, AND an invalid SecurityPolicy alias.
    res.upsert(
        "HTTPRoute",
        http_route(
            "app",
            "app",
            "rt-1",
            Some(json!({
                "rgnix.io/script": "router-cm/router.wasm",
                "rgnix.io/traffic-policy": json!({
                    "revision": "rev-1",
                    "backends": [{"service": "api:8080", "weight": 100}],
                    "rollback": {"fallback": "api:8080", "min_requests": 2, "error_percent": 50, "window_seconds": 60}
                }).to_string()
            })),
            json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
        ),
    );
    // SecurityPolicy references undeclared alias `missing-hp:8080` -> resolve_for_route fails!
    res.insert(
        super::super::security_policy::SECURITY_POLICY_KIND.into(),
        vec![dyn_spec(
            "rgnix.io/v1beta1",
            "SecurityPolicy",
            "app",
            "sec-bad",
            json!({"targetRefs": [{"kind": "HTTPRoute", "name": "app"}], "mode": "enforce", "deception": {"honeypotBackend": "missing-hp:8080"}}),
        )],
    );
    let (built, _) = build(
        &res,
        &opts,
        &shared,
        History {
            strict: BTreeSet::from(["rt-1".into()]),
            ..Default::default()
        },
    );
    let route = &built.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0].route;
    assert!(
        route.rollout.is_none(),
        "rollout must be stripped when SecurityPolicy fails closed"
    );
    assert!(
        route.script.is_none(),
        "script must be stripped when SecurityPolicy fails closed"
    );
    assert!(
        route.settings.experiment.declarative.is_none(),
        "declarative experiment must be stripped when SecurityPolicy fails closed"
    );
    assert!(
        route.allowed_backends.is_empty(),
        "allowed_backends must be cleared when SecurityPolicy fails closed"
    );
    let gw_pol = route.settings.gateway.as_ref().unwrap();
    assert!(gw_pol.redirect.is_none());
    assert!(gw_pol.mirror.is_none());
    assert!(gw_pol.select_at(0).is_none());

    // Also test RequestRedirect rule failing closed under invalid Gateway SecurityPolicy.
    let mut res_redir = gw_resources(&[], true, None);
    res_redir.upsert(
        "HTTPRoute",
        http_route(
            "app",
            "redir",
            "rt-2",
            None,
            json!([{"filters": [{"type": "RequestRedirect", "requestRedirect": {"hostname": "moved.example.test", "statusCode": 302}}]}]),
        ),
    );
    res_redir.insert(
        super::super::security_policy::SECURITY_POLICY_KIND.into(),
        vec![dyn_spec(
            "rgnix.io/v1beta1",
            "SecurityPolicy",
            "edge",
            "gw-bad",
            json!({"targetRefs": [{"kind": "Gateway", "name": "edge"}], "mode": "enforce", "deception": {"honeypotBackendRef": {"name": "nonexistent", "port": 8080}}}),
        )],
    );
    let (built_redir, _) = build(&res_redir, &opts, &shared, History::default());
    let redir_entry = built_redir.snapshot.gateway.as_ref().unwrap().listeners[0]
        .entries
        .iter()
        .find(|e| e.route.id.starts_with("app/redir:"))
        .expect("redirect route must remain programmed fail-closed");
    assert!(
        redir_entry
            .route
            .settings
            .gateway
            .as_ref()
            .unwrap()
            .redirect
            .is_none(),
        "RequestRedirect must be stripped when Gateway SecurityPolicy fails closed"
    );
}

#[test]
fn new_rollout_revision_does_not_inherit_stale_rollback_status_and_validates_metric_gates() {
    let shared = shared_listener("127.0.0.1:18084", false);
    let opts = test_opts(Default::default());
    let make_res = |rev: &str, gates: &[&str]| {
        let mut res = gw_resources(&[], true, None);
        res.upsert(
            "HTTPRoute",
            http_route(
                "app",
                "app",
                "rt-1",
                None,
                json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
        );
        let mut traffic = json!({
            "revision": rev,
            "backends": [{"service": "api:8080", "weight": 100}],
            "rollback": {"fallback": "api:8080", "minRequests": 1, "errorPercent": 50, "windowSeconds": 60}
        });
        if !gates.is_empty() {
            traffic["metricGates"] = json!(gates);
            traffic["metricRollback"] = json!({"consecutiveFailures": 1, "failureSeconds": 0});
        }
        res.insert(
            super::super::route_policy::POLICY_KIND.into(),
            vec![dyn_spec(
                "rgnix.io/v1beta1",
                "RoutePolicy",
                "app",
                "rp-1",
                json!({"targetRefs": [{"kind": "HTTPRoute", "name": "app"}], "traffic": traffic}),
            )],
        );
        res
    };

    // Publish rev-1 and trigger rollback while rev-1 stays held in published snapshot.
    let res1 = make_res("rev-1", &[]);
    let (built1, hist1) = build(&res1, &opts, &shared, History::default());
    let r1 = built1.snapshot.gateway.as_ref().unwrap().listeners[0].entries[0]
        .route
        .rollout
        .clone()
        .unwrap();
    shared.snapshot.store(Arc::new(built1.snapshot));
    r1.force_rollback();
    assert!(r1.rolled_back());

    // Deploy rev-2 while rev-1 is STILL published in shared.snapshot!
    let res2 = make_res("rev-2", &[]);
    let (built2, _) = build(&res2, &opts, &shared, hist1);
    let rp2 = built2
        .updates
        .iter()
        .find(|u| u.kind == super::super::route_policy::POLICY_KIND)
        .unwrap();
    assert_eq!(
        rp2.status["rollbackActive"],
        json!(false),
        "fresh rev-2 must not inherit rev-1's rollbackActive status: {}",
        rp2.status
    );
    assert!(rp2.status.get("rollbackReason").is_none());

    // Unconfigured metric gate must be rejected cleanly on Gateway routes.
    let res_bad_gate = make_res("rev-3", &["nonexistent-gate"]);
    let (built_bad, _) = build(&res_bad_gate, &opts, &shared, History::default());
    let rt_status = &built_bad
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute")
        .unwrap()
        .status;
    assert_eq!(rt_status["parents"][0]["conditions"][0]["status"], "False");
    assert!(
        rt_status["parents"][0]["conditions"][0]["message"]
            .as_str()
            .unwrap()
            .contains("unconfigured metric gate")
    );
}

#[test]
fn compiled_headers_and_single_backend_select_and_invalid_traffic_preserves_security_policy() {
    // 1. Pre-compiled Headers apply identically to RequestHeader and HeaderMap, and Policy::select
    //    handles weight=0 and single-backend fast paths accurately.
    let rule: super::super::spec::Rule = serde_json::from_value(json!({
        "filters": [{
            "type": "RequestHeaderModifier",
            "requestHeaderModifier": {
                "set": [{"name": "X-Set", "value": "one"}],
                "add": [{"name": "X-Add", "value": "two"}],
                "remove": ["X-Drop"]
            }
        }]
    }))
    .unwrap();
    let mut policy = super::super::routes::filters(&rule, 80, true).unwrap();
    assert!(policy.request_headers.compiled.is_some());
    let mut map = http::HeaderMap::new();
    map.insert("x-drop", http::HeaderValue::from_static("gone"));
    map.insert("x-set", http::HeaderValue::from_static("old"));
    map.insert("x-add", http::HeaderValue::from_static("first"));
    policy.request_headers.apply_map(&mut map);
    assert!(map.get("x-drop").is_none());
    assert_eq!(map.get("x-set").unwrap(), "one");
    let added: Vec<_> = map
        .get_all("x-add")
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(added, vec!["first", "two"]);

    policy.backends = vec![(Some("only".into()), 1)];
    assert_eq!(policy.select().as_deref(), Some("only"));
    policy.backends = vec![(Some("only".into()), 0)];
    assert_eq!(policy.select(), None);

    // 2. A route with invalid traffic rollout must not spuriously corrupt a valid
    //    SecurityPolicy's status with `"alias not declared"`.
    let mut res = basic_gateway_resources("app", "svc-a", "10.0.0.1");
    // Route has valid backend svc-a:80, valid RoutePolicy traffic, and an invalid progress
    // annotation so `invalid_traffic = true` (rollout == None) while SecurityPolicy uses alias `svc-a:80`.
    res.insert(
        "HTTPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {
                "name": "app",
                "namespace": "app",
                "uid": "rt-1",
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "annotations": {"rgnix.io/traffic-progress": "not-valid-json"}
            },
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "hostnames": ["app.example.test"],
                "rules": [{"backendRefs": [{"name": "svc-a", "port": 80}]}]
            }
        }))],
    );
    res.insert(
        super::super::route_policy::POLICY_KIND.into(),
        vec![dyn_spec(
            "rgnix.io/v1beta1",
            "RoutePolicy",
            "app",
            "rp-1",
            json!({"targetRefs": [{"kind": "HTTPRoute", "name": "app"}], "traffic": {"revision": "rev-1", "backends": [{"service": "svc-a:80", "weight": 100}]}}),
        )],
    );
    res.insert(
        super::super::security_policy::SECURITY_POLICY_KIND.into(),
        vec![dyn_spec(
            "rgnix.io/v1beta1",
            "SecurityPolicy",
            "app",
            "sp-1",
            json!({"targetRefs": [{"kind": "HTTPRoute", "name": "app"}], "mode": "enforce", "deception": {"honeypotBackend": "svc-a:80"}}),
        )],
    );
    let shared = shared_listener("127.0.0.1:8080", false);
    let opts = test_opts(Default::default());
    let (built, _) = build(&res, &opts, &shared, History::default());
    let sp = built
        .updates
        .iter()
        .find(|u| u.kind == super::super::security_policy::SECURITY_POLICY_KIND)
        .unwrap();
    assert_eq!(
        sp.status["ancestors"][0]["conditions"][0]["status"], "True",
        "invalid_traffic on route must not corrupt valid SecurityPolicy status: {}",
        sp.status
    );
}

#[test]
fn gateway_accepts_infrastructure_labels_empty_addresses_extra_ports_and_app_protocols() {
    let mut init = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:18080", false),
        Listener::for_test("127.0.0.1:18081", false),
    ]);
    init.gateway_ports
        .insert((false, 80), "127.0.0.1:18080".parse().unwrap());
    init.gateway_ports
        .insert((false, 8080), "127.0.0.1:18081".parse().unwrap());
    let shared = Shared::for_test(init);

    let mut opts = test_opts(Default::default());
    // watchNamespaces omits `edge` (the Gateway namespace), yet `from: Same` route in `edge` must work.
    opts.namespaces = vec!["app".into()];

    let make_base = |infra: Value, addresses: Value| {
        let mut res = gw_resources(&[], true, None);
        let mut gw = (**res.find("Gateway", "edge", "edge").unwrap()).clone();
        gw.data["spec"] = json!({
            "gatewayClassName": "rgnix",
            "infrastructure": infra,
            "addresses": addresses,
            "listeners": [
                {"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}},
                {"name": "http-alt", "protocol": "HTTP", "port": 8080, "allowedRoutes": {"namespaces": {"from": "Same"}}}
            ]
        });
        res.insert("Gateway".into(), vec![Arc::new(gw)]);
        // Remove script annotation from default route and give it dotted rule.name (`api.v1`).
        let mut rt = (**res.find("HTTPRoute", "app", "app").unwrap()).clone();
        rt.metadata.annotations = None;
        rt.data["spec"]["rules"][0]["name"] = json!("api.v1");
        // Add a `from: Same` route in `edge` targeting extra port 8080.
        let same_ns_rt = obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "edge-route", "namespace": "edge", "uid": "rt-edge"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "port": 8080}],
                "rules": [{"name": "edge.rule.v1", "backendRefs": [{"name": "edge-svc", "port": 8080}]}]
            }
        }));
        res.insert("HTTPRoute".into(), vec![Arc::new(rt), same_ns_rt]);
        res.push(
            "Service",
            obj(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "edge-svc", "namespace": "edge", "uid": "svc-edge"},
                "spec": {"ports": [{"port": 8080, "appProtocol": "grpc"}]}
            })),
        );
        res.push(
            "EndpointSlice",
            endpoint_slice("edge", "edge-svc", "10.0.0.20", 8080),
        );
        res
    };

    // 1. Valid infrastructure.labels/annotations + empty addresses: [] + extra port 8080 + from:Same in options.namespace.
    let res = make_base(
        json!({"labels": {"team": "platform"}, "annotations": {"env": "prod"}}),
        json!([]),
    );
    let (built, _) = build(&res, &opts, &shared, History::default());
    assert!(
        built.snapshot.ready,
        "Gateway with infrastructure labels/annotations & empty addresses must be ready"
    );
    let gw_status = &built
        .updates
        .iter()
        .find(|u| u.kind == "Gateway")
        .unwrap()
        .status;
    assert_eq!(
        gw_status["conditions"][0]["reason"], "Accepted",
        "{gw_status}"
    );
    assert_eq!(gw_status["listeners"][0]["conditions"][0]["status"], "True");
    assert_eq!(gw_status["listeners"][1]["conditions"][0]["status"], "True");
    let edge_rt = built
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "edge-route")
        .unwrap();
    assert_eq!(
        edge_rt.status["parents"][0]["conditions"][0]["status"], "True",
        "from:Same route in options.namespace must be accepted: {}",
        edge_rt.status
    );
    assert_eq!(
        edge_rt.status["parents"][0]["conditions"][1]["status"], "True",
        "grpc appProtocol must resolve cleanly: {}",
        edge_rt.status
    );
    let edge_backend = built
        .snapshot
        .backends
        .values()
        .find(|b| b.tags.variant.as_deref() == Some("edge-svc"))
        .unwrap();
    assert_eq!(
        edge_backend.profile.protocol,
        crate::upstream::Protocol::Http2
    );

    // 2. infrastructure.parametersRef must still be rejected with InvalidParameters.
    let bad_params = make_base(
        json!({"parametersRef": {"group": "example.com", "kind": "Cfg", "name": "x"}}),
        json!([]),
    );
    let (bad_built, _) = build(&bad_params, &opts, &shared, History::default());
    assert!(!bad_built.snapshot.ready);
    let bad_gw = &bad_built
        .updates
        .iter()
        .find(|u| u.kind == "Gateway")
        .unwrap()
        .status;
    assert_eq!(bad_gw["conditions"][0]["reason"], "InvalidParameters");

    // 3. Valid static IPAddress spec.addresses is accepted; unsupported address types or invalid IPs are rejected.
    let valid_addrs = make_base(
        json!(null),
        json!([{"type": "IPAddress", "value": "192.0.2.1"}]),
    );
    let (valid_addr_built, _) = build(&valid_addrs, &opts, &shared, History::default());
    assert!(valid_addr_built.snapshot.ready);
    let bad_addrs = make_base(
        json!(null),
        json!([{"type": "NamedAddress", "value": "my-lb"}]),
    );
    let (bad_addr_built, _) = build(&bad_addrs, &opts, &shared, History::default());
    assert!(!bad_addr_built.snapshot.ready);

    // 4. Test all appProtocol values: grpc, h2c, http2 (no TLS ok), grpcs & kubernetes.io/wss (require TLS).
    for (proto, tls, expect_ok, expect_h2) in [
        ("grpc", false, true, true),
        ("h2c", false, true, true),
        ("http2", false, true, true),
        ("grpcs", false, false, false),
        ("grpcs", true, true, true),
        ("kubernetes.io/wss", false, false, false),
        ("kubernetes.io/wss", true, true, false),
        ("mysql", false, false, false),
    ] {
        let mut r = make_base(json!(null), json!([]));
        let mut svc = (**r.find("Service", "app", "api").unwrap()).clone();
        svc.data["spec"]["ports"][0]["appProtocol"] = json!(proto);
        r.upsert("Service", Arc::new(svc));
        if tls {
            r.insert(
                "BackendTLSPolicy".into(),
                vec![obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "BackendTLSPolicy",
                    "metadata": {"name": "api-tls", "namespace": "app"},
                    "spec": {
                        "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                        "validation": {
                            "hostname": "api.internal.example.com",
                            "wellKnownCACertificates": "System"
                        }
                    }
                }))],
            );
        }
        let (b, _) = build(&r, &opts, &shared, History::default());
        let app_rt = b
            .updates
            .iter()
            .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "app")
            .unwrap();
        let resolved_cond = &app_rt.status["parents"][0]["conditions"][1];
        assert_eq!(
            resolved_cond["status"] == "True",
            expect_ok,
            "appProtocol={proto} tls={tls}: {resolved_cond}"
        );
        if !expect_ok {
            assert_eq!(resolved_cond["reason"], "UnsupportedProtocol");
        } else if expect_h2 {
            let backend = b
                .snapshot
                .backends
                .values()
                .find(|bk| bk.tags.variant.as_deref() == Some("api"))
                .unwrap();
            assert_eq!(
                backend.profile.protocol,
                crate::upstream::Protocol::Http2,
                "appProtocol={proto} tls={tls} must use HTTP/2"
            );
        }
    }
}

#[test]
fn gateway_supports_frontend_mtls_l4_tlsroute_tcproute_and_multiple_mirrors() {
    let (srv_cert, srv_key, _) = crate::certificates::test_self_signed(
        "secure.example.test",
        &["secure.example.test"],
        &[],
        30,
    );
    let (ca_cert, _, _) =
        crate::certificates::test_self_signed("client-ca", &["client-ca"], &[], 30);
    let cert_b64 = crate::crypto::base64_encode(&srv_cert.to_pem().unwrap());
    let key_b64 = crate::crypto::base64_encode(&srv_key.private_key_to_pem_pkcs8().unwrap());
    let ca_pem = String::from_utf8(ca_cert.to_pem().unwrap()).unwrap();

    let mut initial = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:8080", false),
        Listener::for_test("127.0.0.1:8443", true),
    ]);
    initial.l4_ports.insert(
        (crate::proxy::l4::L4Mode::TlsPassthrough, 9443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    initial.l4_ports.insert(
        (crate::proxy::l4::L4Mode::Tcp, 5432),
        "127.0.0.1:15432".parse().unwrap(),
    );
    let shared = Shared::for_test(initial);
    let opts = Options::for_test();

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Secret".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "gw-tls", "namespace": "edge"},
            "type": "kubernetes.io/tls",
            "data": {"tls.crt": cert_b64, "tls.key": key_b64}
        }))],
    );
    r.insert(
        "ConfigMap".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "client-ca", "namespace": "edge"},
            "data": {"ca.crt": ca_pem}
        }))],
    );
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "tls": {
                    "frontend": {
                        "default": {
                            "validation": {
                                "mode": "AllowValidOnly",
                                "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "client-ca"}]
                            }
                        }
                    }
                },
                "listeners": [
                    {
                        "name": "http",
                        "protocol": "HTTP",
                        "port": 80,
                        "allowedRoutes": {"namespaces": {"from": "All"}}
                    },
                    {
                        "name": "https-mtls",
                        "hostname": "secure.example.test",
                        "protocol": "HTTPS",
                        "port": 443,
                        "tls": {"mode": "Terminate", "certificateRefs": [{"name": "gw-tls"}]},
                        "allowedRoutes": {"namespaces": {"from": "All"}}
                    },
                    {
                        "name": "tls-pass",
                        "hostname": "*.pass.test",
                        "protocol": "TLS",
                        "port": 9443,
                        "tls": {"mode": "Passthrough"},
                        "allowedRoutes": {"namespaces": {"from": "All"}}
                    },
                    {
                        "name": "tcp-pg",
                        "protocol": "TCP",
                        "port": 5432,
                        "allowedRoutes": {"namespaces": {"from": "All"}}
                    }
                ]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![
            service("app", "main-svc", 80),
            service("app", "shadow-1", 80),
            service("app", "shadow-2", 80),
            service("app", "tls-backend", 8443),
            service("app", "pg-backend", 5432),
        ],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "main-svc", "10.0.0.1", 80),
            endpoint_slice("app", "shadow-1", "10.0.0.2", 80),
            endpoint_slice("app", "shadow-2", "10.0.0.3", 80),
            endpoint_slice("app", "tls-backend", "10.0.0.4", 8443),
            endpoint_slice("app", "pg-backend", "10.0.0.5", 5432),
        ],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "multi-mirror", "namespace": "app", "uid": "http-mm"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "http"}],
                "rules": [{
                    "matches": [{"path": {"type": "PathPrefix", "value": "/api"}}],
                    "filters": [
                        {"type": "RequestMirror", "requestMirror": {"backendRef": {"name": "shadow-1", "port": 80}, "percent": 50}},
                        {"type": "RequestMirror", "requestMirror": {"backendRef": {"name": "shadow-2", "port": 80}, "percent": 100}}
                    ],
                    "backendRefs": [{"name": "main-svc", "port": 80}]
                }]
            }
        }))],
    );
    r.insert(
        "TLSRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TLSRoute",
            "metadata": {"name": "sni-route", "namespace": "app", "uid": "tls-1"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                "hostnames": ["db.pass.test"],
                "rules": [{"backendRefs": [{"name": "tls-backend", "port": 8443}]}]
            }
        }))],
    );
    r.insert(
        "TCPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TCPRoute",
            "metadata": {"name": "pg-route", "namespace": "app", "uid": "tcp-1"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tcp-pg"}],
                "rules": [{"backendRefs": [{"name": "pg-backend", "port": 5432}]}]
            }
        }))],
    );

    let (b, _) = build(&r, &opts, &shared, History::default());
    assert!(b.snapshot.ready, "gateway with L7+L4+mTLS must be ready");

    // 1. Verify Frontend mTLS was wired on the HTTPS listener certificate
    let tls_host = b
        .snapshot
        .certificates
        .iter()
        .find(|c| c.name == "secure.example.test")
        .expect("HTTPS listener TlsHost present");
    assert_eq!(
        tls_host.client_auth.mode,
        crate::security::mtls::Mode::Required
    );
    assert!(tls_host.client_auth.store.is_some());

    // 2. Verify multiple RequestMirror filters compiled onto HTTPRoute
    let gw_entries = &b.snapshot.gateway.as_ref().unwrap().listeners[0].entries;
    let route = &gw_entries[0].route;
    let gw_pol = route.settings.gateway.as_ref().unwrap();
    assert_eq!(gw_pol.mirrors.len(), 2);
    assert!(gw_pol.mirrors[0].backend.is_some());
    assert!(gw_pol.mirrors[1].backend.is_some());

    // 3. Verify TLSRoute & TCPRoute compiled into snapshot.l4
    let tls_match = b
        .snapshot
        .l4
        .match_tls("127.0.0.1:19443".parse().unwrap(), "db.pass.test")
        .expect("TLSRoute should match db.pass.test");
    assert_eq!(tls_match.backends.len(), 1);
    let tcp_match = b
        .snapshot
        .l4
        .match_tcp("127.0.0.1:15432".parse().unwrap())
        .expect("TCPRoute should attach to tcp-pg listener");
    assert_eq!(tcp_match.backends.len(), 1);

    // 4. Verify Gateway status reports all 4 listeners accepted with accurate attachedRoutes
    let gw_status = b.updates.iter().find(|u| u.kind == "Gateway").unwrap();
    let l_statuses = gw_status.status["listeners"].as_array().unwrap();
    assert_eq!(l_statuses.len(), 4);
    assert_eq!(l_statuses[2]["attachedRoutes"], 1);
    assert_eq!(l_statuses[3]["attachedRoutes"], 1);
}

#[test]
fn security_policy_group_empty_and_invalid_target_ref_and_shadow_route_fail_closed() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-sp"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r.insert("Service".into(), vec![service("app", "api", 8080)]);
    r.insert(
        "EndpointSlice".into(),
        vec![endpoint_slice("app", "api", "10.0.0.10", 8080)],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![
            http_route(
                "app",
                "rt-group-empty",
                "uid-ge",
                None,
                json!([{"matches": [{"path": {"type": "PathPrefix", "value": "/ge"}}], "backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
            http_route(
                "app",
                "rt-bad-ref",
                "uid-br",
                None,
                json!([{"matches": [{"path": {"type": "PathPrefix", "value": "/bad"}}], "backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
            http_route(
                "app",
                "rt-broken-script",
                "uid-bs",
                Some(json!({"rgnix.io/script": "missing-cm/missing.rgl"})),
                json!([{"matches": [{"path": {"type": "PathPrefix", "value": "/admin"}}], "backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
        ],
    );
    r.insert(
        crate::gateway::security_policy::SECURITY_POLICY_KIND.into(),
        vec![
            dyn_spec(
                crate::gateway::security_policy::SECURITY_POLICY_API_VERSION,
                crate::gateway::security_policy::SECURITY_POLICY_KIND,
                "app",
                "sp-group-empty",
                json!({
                    "targetRefs": [{"group": "", "kind": "HTTPRoute", "name": "rt-group-empty"}],
                    "mode": "enforce"
                }),
            ),
            dyn_spec(
                crate::gateway::security_policy::SECURITY_POLICY_API_VERSION,
                crate::gateway::security_policy::SECURITY_POLICY_KIND,
                "app",
                "sp-bad-section",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "rt-bad-ref", "sectionName": "http"}],
                    "mode": "enforce"
                }),
            ),
            dyn_spec(
                crate::gateway::security_policy::SECURITY_POLICY_API_VERSION,
                crate::gateway::security_policy::SECURITY_POLICY_KIND,
                "app",
                "sp-admin",
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "rt-broken-script"}],
                    "mode": "enforce"
                }),
            ),
        ],
    );

    let (b, _) = build(&r, &opts, &shared, History::default());
    let entries = &b.snapshot.gateway.as_ref().unwrap().listeners[0].entries;

    // 1. `group: ""` must be accepted and enforce SecurityPolicy.
    let ge_entry = entries
        .iter()
        .find(|e| e.route_id.starts_with("app/rt-group-empty:"))
        .expect("rt-group-empty programmed");
    assert!(
        ge_entry.route.settings.defense.is_some(),
        "SecurityPolicy with group: \"\" must attach defense"
    );

    // 2. Invalid targetRef (`sectionName` set) must fail closed, not open.
    let br_entry = entries
        .iter()
        .find(|e| e.route_id.starts_with("app/rt-bad-ref:"))
        .expect("rt-bad-ref shadow entry programmed");
    let br_backends = &br_entry.route.settings.gateway.as_ref().unwrap().backends;
    assert!(
        br_backends.iter().all(|(k, _)| k.is_none()),
        "invalid SecurityPolicy targetRef must fail closed with no upstream backend"
    );

    // 3. Route protected solely by SecurityPolicy whose script fails to resolve MUST still install a fail-closed shadow route.
    let bs_entry = entries
        .iter()
        .find(|e| e.route_id.starts_with("app/rt-broken-script:"))
        .expect("SecurityPolicy-protected route with broken script must install fail-closed shadow route");
    let bs_backends = &bs_entry.route.settings.gateway.as_ref().unwrap().backends;
    assert!(
        bs_backends.iter().all(|(k, _)| k.is_none()),
        "shadow route must fail closed"
    );
}

#[test]
fn gateway_tenancy_isolates_l7_first_claim_and_l4_routes_and_invalidates_l4_cache() {
    let mut init = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:18080", false)]);
    init.l4_ports.insert(
        (crate::proxy::l4::L4Mode::TlsPassthrough, 8443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    init.l4_ports.insert(
        (crate::proxy::l4::L4Mode::Tcp, 5432),
        "127.0.0.1:15432".parse().unwrap(),
    );
    let shared = Shared::for_test(init);
    let opts = test_opts(Default::default());

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-ten"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    {"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}},
                    {"name": "tls-pass", "protocol": "TLS", "port": 8443, "tls": {"mode": "Passthrough"}, "allowedRoutes": {"namespaces": {"from": "All"}}},
                    {"name": "tcp-db", "protocol": "TCP", "port": 5432, "allowedRoutes": {"namespaces": {"from": "All"}}}
                ]
            }
        }))],
    );
    for ns in ["team-a", "team-b", "rogue"] {
        r.insert(
            "Service".into(),
            [
                r.objects("Service").to_vec(),
                vec![
                    service(ns, "svc", 8080),
                    service(ns, "tls-svc", 8443),
                    service(ns, "tcp-svc", 5432),
                ],
            ]
            .concat(),
        );
        r.insert(
            "EndpointSlice".into(),
            [
                r.objects("EndpointSlice").to_vec(),
                vec![
                    endpoint_slice(ns, "svc", "10.0.0.10", 8080),
                    endpoint_slice(ns, "tls-svc", "10.0.0.11", 8443),
                    endpoint_slice(ns, "tcp-svc", "10.0.0.12", 5432),
                ],
            ]
            .concat(),
        );
    }
    r.insert(
        "HTTPRoute".into(),
        vec![
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": "a-shop", "namespace": "team-a", "uid": "u-a1", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["shop.example.com"],
                    "rules": [{"backendRefs": [{"name": "svc", "port": 8080}]}]
                }
            })),
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": "b-hijack", "namespace": "team-b", "uid": "u-b1", "creationTimestamp": "2026-01-02T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["shop.example.com"],
                    "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/login"}}], "backendRefs": [{"name": "svc", "port": 8080}]}]
                }
            })),
        ],
    );
    r.insert(
        "TLSRoute".into(),
        vec![
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "a-db", "namespace": "team-a", "uid": "u-t1", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                    "hostnames": ["db.example.com"],
                    "rules": [{"backendRefs": [{"name": "tls-svc", "port": 8443}]}]
                }
            })),
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "b-db-hijack", "namespace": "team-b", "uid": "u-t2", "creationTimestamp": "2026-01-02T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                    "hostnames": ["db.example.com"],
                    "rules": [{"backendRefs": [{"name": "tls-svc", "port": 8443}]}]
                }
            })),
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1alpha2",
                "kind": "TLSRoute",
                "metadata": {"name": "rogue-tls", "namespace": "rogue", "uid": "u-t3", "creationTimestamp": "2026-01-03T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tls-pass"}],
                    "hostnames": ["rogue.example.com"],
                    "rules": [{"backendRefs": [{"name": "tls-svc", "port": 8443}]}]
                }
            })),
        ],
    );
    r.insert(
        "TCPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TCPRoute",
            "metadata": {"name": "rogue-tcp", "namespace": "rogue", "uid": "u-tcp1"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "tcp-db"}],
                "rules": [{"backendRefs": [{"name": "tcp-svc", "port": 5432}]}]
            }
        }))],
    );

    // Build 1 (no tenant policy): rogue TLS/TCP routes are accepted and cached in L4Steady.
    let (b1, hist) = build(&r, &opts, &shared, History::default());
    assert!(
        b1.snapshot
            .l4
            .match_tls("127.0.0.1:19443".parse().unwrap(), "rogue.example.com")
            .is_some()
    );
    assert!(
        b1.snapshot
            .l4
            .match_tcp("127.0.0.1:15432".parse().unwrap())
            .is_some()
    );

    // Enable TenantPolicy (team-a + team-b allowed; rogue denied; explicit domain grant for shop.example.com to team-a only,
    // and check first-claim SNI ownership + quota + controls.digest cache invalidation on L4 routes).
    let mut tp = crate::tenancy::Policy::default();
    tp.namespaces.insert("team-a".into(), Default::default());
    tp.namespaces.insert(
        "team-b".into(),
        crate::tenancy::Quota {
            max_ingresses: 1,
            max_routes: 1,
            max_backends: 1,
            ..Default::default()
        },
    );
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: Some(tp.clone()),
            digest: "tenancy-v2".into(),
            metrics: Default::default(),
        }));

    // Build 2 (warm History): L4Steady must invalidate on controls.digest change!
    let (b2, hist2) = build(&r, &opts, &shared, hist);
    assert!(
        b2.snapshot
            .l4
            .match_tls("127.0.0.1:19443".parse().unwrap(), "db.example.com")
            .is_some_and(|m| m.id.starts_with("team-a/a-db:")),
        "team-a first-claim TLSRoute must own db.example.com"
    );
    let b_tls_status = b2
        .updates
        .iter()
        .find(|u| u.kind == "TLSRoute" && u.object.name_any() == "b-db-hijack")
        .unwrap();
    assert_eq!(
        b_tls_status.status["parents"][0]["conditions"][0]["status"],
        "False"
    );
    assert!(
        b2.snapshot
            .l4
            .match_tls("127.0.0.1:19443".parse().unwrap(), "rogue.example.com")
            .is_none(),
        "denied namespace rogue TLSRoute must be evicted on tenant policy reload"
    );
    assert!(
        b2.snapshot
            .l4
            .match_tcp("127.0.0.1:15432".parse().unwrap())
            .is_none(),
        "denied namespace rogue TCPRoute must be evicted on tenant policy reload"
    );

    // Build 3: explicit domain grants isolate BOTH L7 (shop.example.com) and L4 TLSRoute (db.example.com).
    tp.domains = Some(crate::tenancy::domains::Domains(BTreeMap::from([
        (
            "shop.example.com".into(),
            BTreeSet::from(["team-a".to_owned()]),
        ),
        (
            "db.example.com".into(),
            BTreeSet::from(["team-a".to_owned()]),
        ),
    ])));
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: Some(tp),
            digest: "tenancy-v3".into(),
            metrics: Default::default(),
        }));
    let (b3, _) = build(&r, &opts, &shared, hist2);
    let entries = &b3.snapshot.gateway.as_ref().unwrap().listeners[0].entries;
    assert!(
        entries
            .iter()
            .any(|e| e.route_id.starts_with("team-a/a-shop:")),
        "team-a HTTPRoute must be programmed when granted shop.example.com"
    );
    assert!(
        !entries
            .iter()
            .any(|e| e.route_id.starts_with("team-b/b-hijack:")),
        "team-b must NOT hijack shop.example.com when domain grant authorizes team-a only"
    );
    assert!(
        b3.snapshot
            .l4
            .match_tls("127.0.0.1:19443".parse().unwrap(), "db.example.com")
            .is_some_and(|m| m.id.starts_with("team-a/a-db:")),
        "team-a TLSRoute must remain programmed under explicit domain grants"
    );
}

#[test]
fn gateway_external_rate_limit_annotation_requires_same_ns_or_reference_grant() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-rls"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r.insert("Service".into(), vec![service("app", "api", 8080)]);
    r.insert(
        "EndpointSlice".into(),
        vec![endpoint_slice("app", "api", "10.0.0.10", 8080)],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![http_route(
            "app",
            "api",
            "uid-rls",
            Some(
                json!({"rgnix.io/external-rate-limit": "http://rls.platform.svc:8081 domain=api"}),
            ),
            json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
        )],
    );

    // Without ReferenceGrant (and even with tenant_policy = None), cross-ns RLS must be rejected.
    let (b1, _) = build(&r, &opts, &shared, History::default());
    let st1 = b1
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "api")
        .unwrap();
    assert_eq!(st1.status["parents"][0]["conditions"][0]["status"], "False");

    // With ReferenceGrant authorizing HTTPRoute in app -> Service/rls in platform, accepted.
    r.insert(
        "ReferenceGrant".into(),
        vec![dyn_spec(
            "gateway.networking.k8s.io/v1beta1",
            "ReferenceGrant",
            "platform",
            "allow-rls-route",
            json!({
                "from": [{"group": GROUP, "kind": "HTTPRoute", "namespace": "app"}],
                "to": [{"group": "", "kind": "Service", "name": "rls"}]
            }),
        )],
    );
    let (b2, _) = build(&r, &opts, &shared, History::default());
    let st2 = b2
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "api")
        .unwrap();
    assert_eq!(st2.status["parents"][0]["conditions"][0]["status"], "True");
}

#[test]
fn gateway_class_and_gateway_accept_gateway_proxy_config_parameters_ref() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let mut r = Resources::new();
    r.insert(
        "GatewayClass".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "rgnix"},
            "spec": {
                "controllerName": CONTROLLER,
                "parametersRef": {
                    "group": "rgnix.io",
                    "kind": "GatewayProxyConfig",
                    "namespace": "rgnix-system",
                    "name": "edge-defaults"
                }
            }
        }))],
    );
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-pc"},
            "spec": {
                "gatewayClassName": "rgnix",
                "infrastructure": {
                    "parametersRef": {
                        "group": "rgnix.io",
                        "kind": "GatewayProxyConfig",
                        "name": "edge-override"
                    }
                },
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]
            }
        }))],
    );
    let (built, _) = build(&r, &opts, &shared, History::default());
    assert!(
        built.snapshot.ready,
        "valid GatewayProxyConfig parametersRef must be accepted"
    );
    let gc = built
        .updates
        .iter()
        .find(|u| u.kind == "GatewayClass")
        .unwrap();
    assert_eq!(gc.status["conditions"][0]["status"], "True");
    let gw = built.updates.iter().find(|u| u.kind == "Gateway").unwrap();
    assert_eq!(gw.status["conditions"][0]["status"], "True");
}

#[test]
fn gateway_access_baseline_enforces_auth_tls_exceptions_and_deletion_guard() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let (_, _, jwks_bytes) = crate::security::jwt::test_rsa_jwks();
    let jwks_b64 = crate::crypto::base64_encode(&jwks_bytes);

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {
                "name": "edge",
                "namespace": "edge",
                "uid": "gw-ab",
                "annotations": {"rgnix.io/require-security-policy": "true"}
            },
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{
                    "name": "http",
                    "protocol": "HTTP",
                    "port": 80,
                    "allowedRoutes": {"namespaces": {"from": "All"}}
                }]
            }
        }))],
    );
    r.insert(
        "Secret".into(),
        vec![
            obj(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "platform-jwks", "namespace": "edge"},
                "data": {"jwks.json": jwks_b64}
            })),
            obj(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "evil-jwks", "namespace": "app"},
                "data": {"jwks.json": jwks_b64}
            })),
        ],
    );
    r.insert(
        "Service".into(),
        vec![
            service("app", "tls-api", 8443),
            service("app", "plain-api", 8080),
        ],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "tls-api", "10.0.0.10", 8443),
            endpoint_slice("app", "plain-api", "10.0.0.11", 8080),
        ],
    );
    r.insert(
        "BackendTLSPolicy".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "tls-api-btp", "namespace": "app"},
            "spec": {
                "targetRefs": [{"group": "", "kind": "Service", "name": "tls-api"}],
                "validation": {
                    "hostname": "tls-api.internal.example.com",
                    "wellKnownCACertificates": "System"
                }
            }
        }))],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![
            // 1. Compliant route: TLS upstream, omits auth -> inherits platform defaultJwt!
            http_route(
                "app",
                "secure-api",
                "uid-sec",
                None,
                json!([{"backendRefs": [{"name": "tls-api", "port": 8443}]}]),
            ),
            // 2. Non-compliant: plaintext upstream -> PolicyLocked!
            http_route(
                "app",
                "plain-api",
                "uid-plain",
                None,
                json!([{"backendRefs": [{"name": "plain-api", "port": 8080}]}]),
            ),
            // 3. Non-compliant: untrusted JWT issuer -> PolicyLocked!
            http_route(
                "app",
                "untrusted-jwt",
                "uid-badjwt",
                Some(json!({
                    "rgnix.io/jwt-secret": "evil-jwks",
                    "rgnix.io/jwt-issuer": "https://evil.example",
                    "rgnix.io/jwt-audience": "api"
                })),
                json!([{"backendRefs": [{"name": "tls-api", "port": 8443}]}]),
            ),
            // 4. Unexpired approvedException -> accepted without JWT & plaintext upstream!
            http_route(
                "app",
                "public-health",
                "uid-pub",
                None,
                json!([{"backendRefs": [{"name": "plain-api", "port": 8080}]}]),
            ),
            // 5. Expired approvedException -> fails closed with PolicyLocked!
            http_route(
                "app",
                "stale-exempt",
                "uid-stale",
                None,
                json!([{"backendRefs": [{"name": "plain-api", "port": 8080}]}]),
            ),
        ],
    );
    let gw_sec_pol = obj(json!({
        "apiVersion": "rgnix.io/v1beta1",
        "kind": "SecurityPolicy",
        "metadata": {"name": "platform-baseline", "namespace": "edge"},
        "spec": {
            "targetRefs": [{"group": GROUP, "kind": "Gateway", "name": "edge"}],
            "locked": true,
            "accessBaseline": {
                "requireAuth": "jwt",
                "defaultJwt": {
                    "secretName": "platform-jwks",
                    "issuer": "https://idp.platform.internal",
                    "audience": "api"
                },
                "trustedJwtIssuers": ["https://idp.platform.internal"],
                "requireUpstreamTls": true,
                "approvedExceptions": [
                    {
                        "namespace": "app",
                        "routeKind": "HTTPRoute",
                        "routeName": "public-health",
                        "allowUnauthenticated": true,
                        "allowPlaintextUpstream": true,
                        "reason": "public probe endpoint",
                        "expiresAt": "2099-01-01T00:00:00Z"
                    },
                    {
                        "namespace": "app",
                        "routeKind": "HTTPRoute",
                        "routeName": "stale-exempt",
                        "allowUnauthenticated": true,
                        "allowPlaintextUpstream": true,
                        "reason": "expired temporary exemption",
                        "expiresAt": "2020-01-01T00:00:00Z"
                    }
                ]
            }
        }
    }));
    // Also add an illegal route-level SecurityPolicy attempting to set accessBaseline.
    let bad_route_pol = obj(json!({
        "apiVersion": "rgnix.io/v1beta1",
        "kind": "SecurityPolicy",
        "metadata": {"name": "tenant-override", "namespace": "app"},
        "spec": {
            "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "stale-exempt"}],
            "accessBaseline": {"requireAuth": "none"}
        }
    }));
    r.insert("SecurityPolicy".into(), vec![gw_sec_pol, bad_route_pol]);

    let (b1, _) = build(&r, &opts, &shared, History::default());
    let find_rt = |b: &Built, name: &str| {
        b.updates
            .iter()
            .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == name)
            .unwrap()
            .status
            .clone()
    };

    // 1. secure-api accepted and inherited defaultJwt
    let st_sec = find_rt(&b1, "secure-api");
    assert_eq!(
        st_sec["parents"][0]["conditions"][0]["status"], "True",
        "{st_sec}"
    );
    let sec_entry = b1.snapshot.gateway.as_ref().unwrap().listeners[0]
        .entries
        .iter()
        .find(|e| e.route_id.starts_with("app/secure-api:"))
        .unwrap();
    assert_eq!(
        sec_entry
            .route
            .settings
            .security
            .jwt
            .as_ref()
            .map(|j| j.spec.issuer.as_str()),
        Some("https://idp.platform.internal"),
        "route omitting auth must inherit platform defaultJwt"
    );

    // 2. plain-api failed closed solely due to requireUpstreamTls -> PolicyLocked!
    let st_plain = find_rt(&b1, "plain-api");
    assert_eq!(
        st_plain["parents"][0]["conditions"][0]["status"], "False",
        "{st_plain}"
    );
    assert_eq!(
        st_plain["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
        "{st_plain}"
    );
    assert_eq!(
        st_plain["parents"][0]["conditions"][1]["reason"], "PolicyLocked",
        "{st_plain}"
    );

    // 3. untrusted-jwt rejected with PolicyLocked
    let st_badjwt = find_rt(&b1, "untrusted-jwt");
    assert_eq!(
        st_badjwt["parents"][0]["conditions"][0]["status"], "False",
        "{st_badjwt}"
    );
    assert_eq!(
        st_badjwt["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
        "{st_badjwt}"
    );

    // 4. public-health accepted via active approvedException
    let st_pub = find_rt(&b1, "public-health");
    assert_eq!(
        st_pub["parents"][0]["conditions"][0]["status"], "True",
        "{st_pub}"
    );

    // 5. stale-exempt rejected (invalid route SecurityPolicy in b1, then pure expired exception in b1b)
    let st_stale_invalid = find_rt(&b1, "stale-exempt");
    assert_eq!(
        st_stale_invalid["parents"][0]["conditions"][1]["status"], "False",
        "{st_stale_invalid}"
    );

    // 6. Route-level SecurityPolicy setting accessBaseline must be rejected as Invalid,
    // and Gateway SecurityPolicy status must report accessBaselineEnforced + counts.
    let sp_gw = b1
        .updates
        .iter()
        .find(|u| u.kind == "SecurityPolicy" && u.object.name_any() == "platform-baseline")
        .unwrap();
    assert_eq!(sp_gw.status["accessBaselineEnforced"], true);
    assert_eq!(sp_gw.status["activeExceptions"], 1);
    assert_eq!(sp_gw.status["expiredExceptions"], 1);
    let sp_bad = b1
        .updates
        .iter()
        .find(|u| u.kind == "SecurityPolicy" && u.object.name_any() == "tenant-override")
        .unwrap();
    assert_eq!(
        sp_bad.status["ancestors"][0]["conditions"][0]["reason"],
        "Invalid"
    );

    // 6b. Remove illegal route SecurityPolicy and verify stale-exempt fails closed purely due to expired exception.
    let gw_pol_only = r.objects("SecurityPolicy")[0].clone();
    r.insert("SecurityPolicy".into(), vec![gw_pol_only]);
    let (b1b, _) = build(&r, &opts, &shared, History::default());
    let st_stale = find_rt(&b1b, "stale-exempt");
    assert_eq!(
        st_stale["parents"][0]["conditions"][0]["status"], "False",
        "{st_stale}"
    );
    assert_eq!(
        st_stale["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
        "{st_stale}"
    );

    // 7. Deletion guard: removing Gateway SecurityPolicy while `rgnix.io/require-security-policy: true`
    // is set MUST fail closed ALL routes with PolicyLocked!
    r.insert("SecurityPolicy".into(), vec![]);
    let (b2, _) = build(&r, &opts, &shared, History::default());
    let st_sec_after_del = find_rt(&b2, "secure-api");
    assert_eq!(
        st_sec_after_del["parents"][0]["conditions"][0]["status"], "False",
        "{st_sec_after_del}"
    );
    assert_eq!(
        st_sec_after_del["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
        "{st_sec_after_del}"
    );
}

#[test]
fn gateway_platform_mirror_policy_governs_request_mirror_and_rejects_disallowed_targets() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-mp"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{
                    "name": "http",
                    "protocol": "HTTP",
                    "port": 80,
                    "allowedRoutes": {"namespaces": {"from": "All"}}
                }]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![
            service("app", "api", 8080),
            service("shadow", "query-v2", 8080),
            service("prod", "payments", 8080),
        ],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "api", "10.0.0.10", 8080),
            endpoint_slice("shadow", "query-v2", "10.0.0.20", 8080),
            endpoint_slice("prod", "payments", "10.0.0.30", 8080),
        ],
    );
    r.insert(
        "ReferenceGrant".into(),
        vec![
            dyn_spec(
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                "shadow",
                "allow-shadow",
                json!({
                    "from": [{"group": GROUP, "kind": "HTTPRoute", "namespace": "app"}],
                    "to": [{"group": "", "kind": "Service", "name": "query-v2"}]
                }),
            ),
            dyn_spec(
                "gateway.networking.k8s.io/v1beta1",
                "ReferenceGrant",
                "prod",
                "allow-prod",
                json!({
                    "from": [{"group": GROUP, "kind": "HTTPRoute", "namespace": "app"}],
                    "to": [{"group": "", "kind": "Service", "name": "payments"}]
                }),
            ),
        ],
    );
    r.insert(
        "SecurityPolicy".into(),
        vec![obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "mirror-baseline", "namespace": "edge"},
            "spec": {
                "targetRefs": [{"group": GROUP, "kind": "Gateway", "name": "edge"}],
                "mirrorBaseline": {
                    "dataClassification": "sanitized-shadow",
                    "allowedTargetNamespaces": ["shadow"],
                    "allowedTargetServices": ["shadow/query-*"],
                    "requireHeaderAllowlist": true,
                    "defaultAllowHeaders": ["content-type", "x-request-id"],
                    "mandatoryStripHeaders": ["authorization", "cookie"],
                    "redactQueryKeys": ["token"],
                    "redactJsonPointers": ["/password"],
                    "enforceOnGatewayApiMirrors": true
                }
            }
        }))],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![
            http_route(
                "app",
                "allowed-mirror",
                "uid-m-ok",
                None,
                json!([{
                    "backendRefs": [{"name": "api", "port": 8080}],
                    "filters": [{
                        "type": "RequestMirror",
                        "requestMirror": {
                            "backendRef": {"name": "query-v2", "namespace": "shadow", "port": 8080}
                        }
                    }]
                }]),
            ),
            http_route(
                "app",
                "blocked-mirror",
                "uid-m-bad",
                None,
                json!([{
                    "backendRefs": [{"name": "api", "port": 8080}],
                    "filters": [{
                        "type": "RequestMirror",
                        "requestMirror": {
                            "backendRef": {"name": "payments", "namespace": "prod", "port": 8080}
                        }
                    }]
                }]),
            ),
        ],
    );

    let (b, _) = build(&r, &opts, &shared, History::default());
    let st_ok = b
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "allowed-mirror")
        .unwrap();
    assert_eq!(
        st_ok.status["parents"][0]["conditions"][0]["status"], "True",
        "{}",
        st_ok.status
    );
    let entry = b.snapshot.gateway.as_ref().unwrap().listeners[0]
        .entries
        .iter()
        .find(|e| e.route_id.starts_with("app/allowed-mirror:"))
        .unwrap();
    let guard = entry
        .route
        .settings
        .experiment
        .mirror_guard
        .as_ref()
        .expect("RequestMirror route must inherit platform mirror_guard");
    assert_eq!(
        guard.data_classification.as_deref(),
        Some("sanitized-shadow")
    );
    assert_eq!(
        guard.mandatory_strip_headers,
        vec!["authorization", "cookie"]
    );
    assert_eq!(guard.redact_query_keys, vec!["token"]);
    assert_eq!(guard.redact_json_pointers, vec!["/password"]);
    assert!(guard.enforce_on_gateway_api_mirrors);

    let st_bad = b
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "blocked-mirror")
        .unwrap();
    assert_eq!(
        st_bad.status["parents"][0]["conditions"][0]["status"], "False",
        "{}",
        st_bad.status
    );
    assert_eq!(
        st_bad.status["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
        "{}",
        st_bad.status
    );

    let sp = b
        .updates
        .iter()
        .find(|u| u.kind == "SecurityPolicy")
        .unwrap();
    assert_eq!(sp.status["mirrorBaselineEnforced"], true);
}

#[test]
fn gateway_strict_tenancy_profile_and_gossip_degraded_condition() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let tp = crate::tenancy::Policy::parse_bytes(
        br#"{
            "profile": "strict",
            "domains": {
                "app.example.test": ["app"],
                "script.example.test": ["script-app"]
            },
            "namespaces": {
                "app": {},
                "script-app": { "allow_scripts": true }
            }
        }"#,
    )
    .unwrap();
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: Some(tp),
            digest: "strict-v1".into(),
            metrics: Default::default(),
        }));

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![
            service("app", "api", 8080),
            service("rogue", "api", 8080),
            service("script-app", "api", 8080),
        ],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "api", "10.0.0.10", 8080),
            endpoint_slice("rogue", "api", "10.0.0.11", 8080),
            endpoint_slice("script-app", "api", "10.0.0.12", 8080),
        ],
    );
    let rgl_cm = |ns: &str| {
        obj(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "rgl-cm", "namespace": ns, "uid": format!("cm-{ns}")},
            "data": {"route.rgl": "function on_request()\n  return route.pass()\nend\n"}
        }))
    };
    r.insert(
        "ConfigMap".into(),
        vec![rgl_cm("app"), rgl_cm("script-app")],
    );

    let route_with_host = |ns: &str, name: &str, host: &str, ann: Option<Value>| {
        let mut meta = json!({"name": name, "namespace": ns, "uid": format!("uid-{ns}-{name}")});
        if let Some(a) = ann {
            meta["annotations"] = a;
        }
        obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": meta,
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "hostnames": [host],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }
        }))
    };

    r.insert(
        "HTTPRoute".into(),
        vec![
            route_with_host("rogue", "unregistered", "rogue.example.test", None),
            route_with_host("app", "wrong-domain", "evil.example.test", None),
            route_with_host(
                "app",
                "script-denied",
                "app.example.test",
                Some(json!({"rgnix.io/script": "rgl-cm/route.rgl"})),
            ),
            route_with_host(
                "app",
                "gossip-ok",
                "app.example.test",
                Some(json!({"rgnix.io/limit-rate": "10 burst=20 scope=gossip"})),
            ),
            route_with_host(
                "script-app",
                "script-ok",
                "script.example.test",
                Some(json!({"rgnix.io/script": "rgl-cm/route.rgl"})),
            ),
        ],
    );

    let (b, _) = build(
        &r,
        &opts,
        &shared,
        History {
            strict: BTreeSet::from(["uid-script-app-script-ok".into()]),
            ..Default::default()
        },
    );
    let find_route_status = |ns: &str, name: &str| {
        &b.updates
            .iter()
            .find(|u| {
                u.kind == "HTTPRoute"
                    && u.object.namespace().as_deref() == Some(ns)
                    && u.object.name_any() == name
            })
            .unwrap()
            .status
    };

    // Unregistered namespace, wrong domain, and omitted allow_scripts in strict profile are rejected.
    assert_eq!(
        find_route_status("rogue", "unregistered")["parents"][0]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        find_route_status("app", "wrong-domain")["parents"][0]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        find_route_status("app", "script-denied")["parents"][0]["conditions"][0]["status"],
        "False"
    );

    // Authorized route with gossip rate limit is accepted AND surfaces RateLimitDegraded condition.
    let gossip_st = find_route_status("app", "gossip-ok");
    let conds = gossip_st["parents"][0]["conditions"].as_array().unwrap();
    assert_eq!(conds[0]["status"], "True");
    assert!(
        conds.iter().any(|c| {
            c["type"] == "rgnix.io/RateLimitDegraded"
                && c["status"] == "True"
                && c["reason"] == "GossipDisabled"
        }),
        "expected RateLimitDegraded condition in {gossip_st}"
    );

    // Explicitly opted-in script-app route is accepted.
    assert_eq!(
        find_route_status("script-app", "script-ok")["parents"][0]["conditions"][0]["status"],
        "True"
    );
}

#[test]
fn gateway_security_policy_freshness_lock_prevents_child_weakening() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let mut r = basic_gateway_resources("app", "api", "10.0.0.10");
    r.insert(
        "HTTPRoute".into(),
        vec![
            http_route(
                "app",
                "weaken-fresh",
                "uid-f-bad",
                None,
                json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
            http_route(
                "app",
                "tighten-fresh",
                "uid-f-ok",
                None,
                json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
        ],
    );
    r.insert(
        "SecurityPolicy".into(),
        vec![
            obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "gw-fresh", "namespace": "edge"},
                "spec": {
                    "targetRefs": [{"group": GROUP, "kind": "Gateway", "name": "edge"}],
                    "locked": true,
                    "mode": "enforce",
                    "freshness": { "maxStaleSeconds": 30, "onStale": "failClosed" }
                }
            })),
            obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "rt-weaken", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "weaken-fresh"}],
                    "mode": "enforce",
                    "freshness": { "maxStaleSeconds": 60, "onStale": "retain" }
                }
            })),
            obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": {"name": "rt-tighten", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "tighten-fresh"}],
                    "mode": "enforce",
                    "freshness": { "maxStaleSeconds": 15, "onStale": "failClosed" }
                }
            })),
        ],
    );

    let (b, _) = build(&r, &opts, &shared, History::default());
    let bad_sp = b
        .updates
        .iter()
        .find(|u| u.kind == "SecurityPolicy" && u.object.name_any() == "rt-weaken")
        .unwrap();
    assert_eq!(
        bad_sp.status["ancestors"][0]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        bad_sp.status["ancestors"][0]["conditions"][0]["reason"],
        "PolicyLocked"
    );
    assert!(
        bad_sp.status["ancestors"][0]["conditions"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("freshness"),
        "{}",
        bad_sp.status
    );

    let ok_sp = b
        .updates
        .iter()
        .find(|u| u.kind == "SecurityPolicy" && u.object.name_any() == "rt-tighten")
        .unwrap();
    assert_eq!(
        ok_sp.status["ancestors"][0]["conditions"][0]["status"],
        "True"
    );
    let entry = b.snapshot.gateway.as_ref().unwrap().listeners[0]
        .entries
        .iter()
        .find(|e| e.route_id.starts_with("app/tighten-fresh:"))
        .unwrap();
    let fresh = &entry
        .route
        .settings
        .defense
        .as_ref()
        .unwrap()
        .policy
        .freshness;
    assert_eq!(fresh.max_stale_seconds, 15);
    assert_eq!(fresh.on_stale, crate::defense::StaleAction::FailClosed);
}

#[test]
fn gateway_plugin_trust_policy_gates_configmap_and_evicts_revoked_checkpoints() {
    let shared = shared_listener("127.0.0.1:18080", false);
    let opts = test_opts(Default::default());
    let rgl_src = "function on_request()\n  return route.pass()\nend\n";
    let rgl_sha = format!("{:x}", Sha256::digest(rgl_src.as_bytes()));

    let mut policy = crate::script::trust::PluginTrustPolicy {
        allow_configmap_rgl: true,
        configmap_rgl_allowed_namespaces: vec!["app".into()],
        ..Default::default()
    };
    shared
        .controls
        .plugin_trust
        .store(Arc::new(Some(policy.clone())));

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![service("app", "api", 8080), service("other", "api", 8080)],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "api", "10.0.0.10", 8080),
            endpoint_slice("other", "api", "10.0.0.11", 8080),
        ],
    );
    r.insert(
        "ConfigMap".into(),
        vec![
            obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "rgl-cm", "namespace": "app", "uid": "cm-app"},
                "data": {"route.rgl": rgl_src}
            })),
            obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "rgl-cm", "namespace": "other", "uid": "cm-other"},
                "data": {"route.rgl": rgl_src}
            })),
        ],
    );
    r.insert(
        "HTTPRoute".into(),
        vec![
            http_route(
                "app",
                "ok-rgl",
                "uid-ok",
                Some(json!({"rgnix.io/script": "rgl-cm/route.rgl"})),
                json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
            http_route(
                "other",
                "denied-rgl",
                "uid-denied",
                Some(json!({"rgnix.io/script": "rgl-cm/route.rgl"})),
                json!([{"backendRefs": [{"name": "api", "port": 8080}]}]),
            ),
        ],
    );

    let (b1, mut history1) = build(
        &r,
        &opts,
        &shared,
        History {
            strict: BTreeSet::from(["uid-ok".into()]),
            ..Default::default()
        },
    );
    let st_ok1 = b1
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "ok-rgl")
        .unwrap();
    assert_eq!(
        st_ok1.status["parents"][0]["conditions"][0]["status"], "True",
        "{}",
        st_ok1.status
    );
    let st_denied = b1
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "denied-rgl")
        .unwrap();
    assert_eq!(
        st_denied.status["parents"][0]["conditions"][0]["status"], "False",
        "{}",
        st_denied.status
    );
    assert!(
        st_denied.status["parents"][0]["conditions"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("PluginProvenanceDenied"),
        "{}",
        st_denied.status
    );
    assert!(
        !history1.scripts.is_empty(),
        "first build must retain compiled script in history"
    );

    // Revoke the plugin SHA-256 via platform trust policy with non-strict history (retention enabled):
    // revocation must STILL fail closed and evict history.scripts!
    history1.strict.clear();
    policy.revoked_artifact_sha256.push(rgl_sha);
    shared.controls.plugin_trust.store(Arc::new(Some(policy)));
    let (b2, history2) = build(&r, &opts, &shared, history1);
    let st_revoked = b2
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "ok-rgl")
        .unwrap();
    assert_eq!(
        st_revoked.status["parents"][0]["conditions"][0]["status"],
        "False"
    );
    assert!(
        st_revoked.status["parents"][0]["conditions"][0]["message"]
            .as_str()
            .unwrap_or("")
            .contains("PluginRevoked"),
        "{}",
        st_revoked.status
    );
    assert!(
        history2.scripts.is_empty(),
        "revoked plugin must be evicted from retained history.scripts"
    );
}

#[test]
fn gateway_audit_fixes_domain_ownership_mirror_quota_baseline_and_rls() {
    let mut init = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:18080", false)]);
    init.l4_ports.insert(
        (crate::proxy::l4::L4Mode::TlsPassthrough, 8443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    let shared = Shared::for_test(init);
    let mut opts = test_opts(Default::default());
    opts.namespaces = vec![];

    // 1. Shared first-come domain_owners across L7 HTTPRoute and L4 TLSRoute when tenant_policy has no explicit domains.
    let tp = crate::tenancy::Policy::parse_bytes(
        br#"{
            "namespaces": {
                "team-a": { "allow_mirroring": false },
                "team-b": { "allow_mirroring": true }
            }
        }"#,
    )
    .unwrap();
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: Some(tp),
            digest: "shared-own-v1".into(),
            metrics: Default::default(),
        }));

    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-own"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    {"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}},
                    {"name": "tls-pass", "protocol": "TLS", "port": 8443, "tls": {"mode": "Passthrough"}, "allowedRoutes": {"namespaces": {"from": "All"}}}
                ]
            }
        }))],
    );
    r.insert(
        "Service".into(),
        vec![
            service("team-a", "api", 8080),
            service("team-a", "shadow", 8080),
            service("team-b", "api", 8080),
            obj(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "ext-rls", "namespace": "team-b"},
                "spec": {"type": "ExternalName", "externalName": "169.254.169.254"}
            })),
        ],
    );
    r.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("team-a", "api", "10.0.0.10", 8080),
            endpoint_slice("team-a", "shadow", "10.0.0.11", 8080),
            endpoint_slice("team-b", "api", "10.0.0.12", 8080),
        ],
    );
    r.insert(
        "ConfigMap".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "decl-params", "namespace": "team-a"},
            "data": {
                "params.json": r#"{"rules":[{"name":"m1","mirrors":["shadow:8080"]}]}"#
            }
        }))],
    );
    r.insert(
        "RoutePolicy".into(),
        vec![obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "RoutePolicy",
            "metadata": {"name": "decl-rp", "namespace": "team-a"},
            "spec": {
                "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "decl-mirror"}],
                "script": {
                    "configRef": {"configMapRef": "decl-params", "key": "params.json"}
                }
            }
        }))],
    );
    let mk_route = |ns: &str, name: &str, host: &str, ts: &str, ann: Option<Value>| {
        let mut meta = json!({
            "name": name,
            "namespace": ns,
            "uid": format!("uid-{ns}-{name}"),
            "creationTimestamp": ts
        });
        if let Some(a) = ann {
            meta["annotations"] = a;
        }
        obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": meta,
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "hostnames": [host],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}, {"name": "shadow", "port": 8080, "weight": 0}]}]
            }
        }))
    };
    r.insert(
        "HTTPRoute".into(),
        vec![
            mk_route("team-a", "owner-rt", "shared.example.test", "2026-01-01T00:00:01Z", None),
            mk_route("team-b", "hijack-rt", "shared.example.test", "2026-01-01T00:00:02Z", None),
            // team-a has allow_mirroring: false -> declarative mirror in RoutePolicy must be rejected!
            mk_route("team-a", "decl-mirror", "decl.example.test", "2026-01-01T00:00:03Z", None),
            // ExternalName Service for external-rate-limit must be rejected!
            mk_route(
                "team-b",
                "bad-rls",
                "badrls.example.test",
                "2026-01-01T00:00:04Z",
                Some(json!({"rgnix.io/external-rate-limit": "http://ext-rls.team-b:8081 domain=api"})),
            ),
            // Valid 2-label K8s Service DNS must normalize to canonical trailing-dot FQDN!
            mk_route(
                "team-b",
                "ok-rls",
                "okrls.example.test",
                "2026-01-01T00:00:05Z",
                Some(json!({"rgnix.io/external-rate-limit": "http://api.team-b:8081 domain=api"})),
            ),
        ],
    );
    r.insert(
        "TLSRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TLSRoute",
            "metadata": {
                "name": "hijack-tls",
                "namespace": "team-b",
                "uid": "uid-team-b-hijack-tls",
                "creationTimestamp": "2026-01-01T00:00:06Z"
            },
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "hostnames": ["shared.example.test"],
                "rules": [{"backendRefs": [{"name": "api", "port": 8080}]}]
            }
        }))],
    );

    let (built, _) = build(&r, &opts, &shared, History::default());
    let find_st = |kind: &str, name: &str| {
        built
            .updates
            .iter()
            .find(|u| u.kind == kind && u.object.name_any() == name)
            .unwrap()
            .status
            .clone()
    };

    assert_eq!(
        find_st("HTTPRoute", "owner-rt")["parents"][0]["conditions"][0]["status"],
        "True"
    );
    // In Shared profile (domains: None), L7 HTTPRoutes follow Gateway allowedRoutes,
    // while non-multiplexable L4 TLSRoute cannot hijack an L7-owned hostname.
    assert_eq!(
        find_st("HTTPRoute", "hijack-rt")["parents"][0]["conditions"][0]["status"],
        "True",
        "Shared profile L7 routes respect Gateway allowedRoutes"
    );
    assert_eq!(
        find_st("TLSRoute", "hijack-tls")["parents"][0]["conditions"][0]["status"],
        "False",
        "second namespace TLSRoute must not hijack L7 HTTPRoute domain owner"
    );
    assert_eq!(
        find_st("HTTPRoute", "decl-mirror")["parents"][0]["conditions"][0]["status"],
        "False",
        "declarative params.json mirror must be rejected when allow_mirroring=false"
    );
    assert_eq!(
        find_st("HTTPRoute", "bad-rls")["parents"][0]["conditions"][0]["status"],
        "False",
        "ExternalName Service must be rejected for external-rate-limit"
    );
    assert_eq!(
        find_st("HTTPRoute", "ok-rls")["parents"][0]["conditions"][0]["status"],
        "True"
    );
    let ok_rls_entry = built.snapshot.gateway.as_ref().unwrap().listeners[0]
        .entries
        .iter()
        .find(|e| e.route_id.starts_with("team-b/ok-rls:"))
        .unwrap();
    assert_eq!(
        ok_rls_entry
            .route
            .settings
            .traffic
            .external_rate
            .as_ref()
            .map(|e| e.endpoint.as_str()),
        Some("http://api.team-b.svc.cluster.local.:8081"),
        "2-label K8s RLS endpoint must normalize to trailing-dot cluster FQDN"
    );

    // 2. AccessBaseline enforces requireUpstreamTls on RequestMirror shadow backends and
    //    blocks forged-key JWT overrides even when issuer string matches defaultJwt.
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: None,
            digest: "empty".into(),
            metrics: Default::default(),
        }));
    let (_, _, jwks_bytes) = crate::security::jwt::test_rsa_jwks();
    let jwks_b64 = crate::crypto::base64_encode(&jwks_bytes);
    let mut r2 = Resources::new();
    r2.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r2.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-ab2"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r2.insert(
        "Secret".into(),
        vec![
            obj(json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "platform-jwks", "namespace": "edge"}, "data": {"jwks.json": jwks_b64}})),
            obj(json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "forged-jwks", "namespace": "app"}, "data": {"jwks.json": jwks_b64}})),
        ],
    );
    r2.insert(
        "Service".into(),
        vec![
            service("app", "tls-api", 8443),
            service("app", "plain-shadow", 8080),
        ],
    );
    r2.insert(
        "EndpointSlice".into(),
        vec![
            endpoint_slice("app", "tls-api", "10.0.0.10", 8443),
            endpoint_slice("app", "plain-shadow", "10.0.0.11", 8080),
        ],
    );
    r2.insert(
        "BackendTLSPolicy".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "BackendTLSPolicy",
            "metadata": {"name": "tls-api-btp", "namespace": "app"},
            "spec": {
                "targetRefs": [{"group": "", "kind": "Service", "name": "tls-api"}],
                "validation": {"hostname": "tls-api.internal", "wellKnownCACertificates": "System"}
            }
        }))],
    );
    r2.insert(
        "SecurityPolicy".into(),
        vec![obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "ab", "namespace": "edge"},
            "spec": {
                "targetRefs": [{"group": GROUP, "kind": "Gateway", "name": "edge"}],
                "locked": true,
                "accessBaseline": {
                    "requireAuth": "jwt",
                    "defaultJwt": {
                        "secretName": "platform-jwks",
                        "issuer": "https://idp.platform.internal",
                        "audience": "api"
                    },
                    "requireUpstreamTls": true
                }
            }
        }))],
    );
    r2.insert(
        "HTTPRoute".into(),
        vec![
            // Primary backend is TLS, but RequestMirror shadow target is plaintext -> PolicyLocked!
            http_route(
                "app",
                "plain-mirror",
                "uid-pm",
                None,
                json!([{
                    "backendRefs": [{"name": "tls-api", "port": 8443}],
                    "filters": [{"type": "RequestMirror", "requestMirror": {"backendRef": {"name": "plain-shadow", "port": 8080}}}]
                }]),
            ),
            // Same issuer string as defaultJwt, but forged tenant Secret -> PolicyLocked!
            http_route(
                "app",
                "forged-jwt",
                "uid-fj",
                Some(json!({
                    "rgnix.io/jwt-secret": "forged-jwks",
                    "rgnix.io/jwt-issuer": "https://idp.platform.internal",
                    "rgnix.io/jwt-audience": "api"
                })),
                json!([{"backendRefs": [{"name": "tls-api", "port": 8443}]}]),
            ),
        ],
    );
    let (b2, _) = build(&r2, &opts, &shared, History::default());
    for name in ["plain-mirror", "forged-jwt"] {
        let st = b2
            .updates
            .iter()
            .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == name)
            .unwrap()
            .status
            .clone();
        assert_eq!(
            st["parents"][0]["conditions"][0]["reason"], "PolicyLocked",
            "{name} must be PolicyLocked: {st}"
        );
    }
}

#[test]
fn gateway_conformance_v161_status_reasons_and_cert_selection() {
    use crate::crypto::base64_encode as encode_block;

    // 1. HTTPS listener accepts a valid TLS Secret whose SAN does not literally match hostname
    // (e.g. conformance wildcard-all "*" cert) and reports NoValidCACertificate + InvalidCACertificateKind / RefNotPermitted.
    let (cert_x509, key_pkey, _) =
        crate::certificates::test_self_signed("other.org", &["other.org"], &[], 7);
    let cert_pem = cert_x509.to_pem().unwrap();
    let key_pem = key_pkey.private_key_to_pem_pkcs8().unwrap();
    let tls_secret = obj(json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "gw-tls", "namespace": "edge"},
        "type": "kubernetes.io/tls",
        "data": {
            "tls.crt": encode_block(&cert_pem),
            "tls.key": encode_block(&key_pem),
        }
    }));
    let mut r = Resources::new();
    r.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r.insert("Secret".into(), vec![tls_secret]);
    r.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "tls": {
                    "frontend": {
                        "perPort": [
                            {"port": 7443, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "missing-ca"}]}}},
                            {"port": 8443, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "Service", "name": "svc-not-ca"}]}}},
                            {"port": 6443, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "xns-ca", "namespace": "other"}]}}}
                        ]
                    }
                },
                "listeners": [
                    {"name": "https-ok", "port": 443, "protocol": "HTTPS", "hostname": "secure.test.com", "tls": {"certificateRefs": [{"name": "gw-tls"}]}},
                    {"name": "https-unresolved", "port": 7443, "protocol": "HTTPS", "hostname": "a.org", "tls": {"certificateRefs": [{"name": "gw-tls"}]}},
                    {"name": "https-invalid-kind", "port": 8443, "protocol": "HTTPS", "hostname": "b.org", "tls": {"certificateRefs": [{"name": "gw-tls"}]}},
                    {"name": "https-grant-missing", "port": 6443, "protocol": "HTTPS", "hostname": "c.org", "tls": {"certificateRefs": [{"name": "gw-tls"}]}}
                ]
            }
        }))],
    );
    let mut snap = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:18443", true),
        Listener::for_test("127.0.0.1:17443", true),
        Listener::for_test("127.0.0.1:18444", true),
        Listener::for_test("127.0.0.1:16443", true),
    ]);
    snap.gateway_ports
        .insert((true, 443), "127.0.0.1:18443".parse().unwrap());
    snap.gateway_ports
        .insert((true, 7443), "127.0.0.1:17443".parse().unwrap());
    snap.gateway_ports
        .insert((true, 8443), "127.0.0.1:18444".parse().unwrap());
    snap.gateway_ports
        .insert((true, 6443), "127.0.0.1:16443".parse().unwrap());
    let shared = Shared::for_test(snap);
    let opts = test_opts(Default::default());
    let (built, _) = build(&r, &opts, &shared, History::default());
    let gw_st = &built
        .updates
        .iter()
        .find(|u| u.kind == "Gateway")
        .unwrap()
        .status;
    let ls = gw_st["listeners"].as_array().unwrap();
    assert_eq!(
        ls[0]["conditions"][0]["status"], "True",
        "valid cert accepted: {}",
        ls[0]
    );
    assert_eq!(ls[1]["conditions"][0]["reason"], "NoValidCACertificate");
    assert_eq!(ls[1]["conditions"][1]["reason"], "InvalidCACertificateRef");
    assert_eq!(ls[2]["conditions"][0]["reason"], "NoValidCACertificate");
    assert_eq!(ls[2]["conditions"][1]["reason"], "InvalidCACertificateKind");
    assert_eq!(ls[3]["conditions"][0]["reason"], "NoValidCACertificate");
    assert_eq!(ls[3]["conditions"][1]["reason"], "RefNotPermitted");

    // 2. HTTPRoute on TLS-only Gateway -> NotAllowedByListeners; TLSRoute/TCPRoute on HTTP-only Gateway -> NotAllowedByListeners,
    // while non-matching sectionName -> NoMatchingParent.
    let mut r_http = Resources::new();
    r_http.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r_http.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
    r_http.insert(
        "TLSRoute".into(),
        vec![
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TLSRoute",
                "metadata": {"name": "tls-on-http", "namespace": "edge"},
                "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}], "rules": [{"backendRefs": [{"name": "svc", "port": 443}]}]}
            })),
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "TLSRoute",
                "metadata": {"name": "tls-bad-section", "namespace": "edge"},
                "spec": {"parentRefs": [{"name": "edge", "namespace": "edge", "sectionName": "nope"}], "rules": [{"backendRefs": [{"name": "svc", "port": 443}]}]}
            })),
        ],
    );
    r_http.insert(
        "TCPRoute".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "TCPRoute",
            "metadata": {"name": "tcp-on-http", "namespace": "edge"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}], "rules": [{"backendRefs": [{"name": "svc", "port": 80}]}]}
        }))],
    );
    let (b_http, _) = build(
        &r_http,
        &opts,
        &shared_listener("127.0.0.1:18080", false),
        History::default(),
    );
    let find_reason = |kind: &str, name: &str| {
        b_http
            .updates
            .iter()
            .find(|u| u.kind == kind && u.object.name_any() == name)
            .unwrap()
            .status["parents"][0]["conditions"][0]["reason"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        find_reason("TLSRoute", "tls-on-http"),
        "NotAllowedByListeners"
    );
    assert_eq!(
        find_reason("TLSRoute", "tls-bad-section"),
        "NoMatchingParent"
    );
    assert_eq!(
        find_reason("TCPRoute", "tcp-on-http"),
        "NotAllowedByListeners"
    );

    let mut r_tls = Resources::new();
    r_tls.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r_tls.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{"name": "tls", "port": 443, "protocol": "TLS", "tls": {"mode": "Passthrough"}, "allowedRoutes": {"namespaces": {"from": "All"}, "kinds": [{"kind": "TLSRoute"}]}}]
            }
        }))],
    );
    r_tls.insert(
        "HTTPRoute".into(),
        vec![http_route(
            "edge",
            "http-on-tls",
            "uid-hot",
            None,
            json!([{"backendRefs": [{"name": "svc", "port": 80}]}]),
        )],
    );
    let mut tls_snap = RuntimeSnapshot::empty(vec![]);
    tls_snap.l4_ports.insert(
        (crate::proxy::l4::L4Mode::TlsPassthrough, 443),
        "127.0.0.1:19443".parse().unwrap(),
    );
    let (b_tls, _) = build(
        &r_tls,
        &opts,
        &Shared::for_test(tls_snap),
        History::default(),
    );
    let http_on_tls = b_tls
        .updates
        .iter()
        .find(|u| u.kind == "HTTPRoute" && u.object.name_any() == "http-on-tls")
        .unwrap();
    assert_eq!(
        http_on_tls.status["parents"][0]["conditions"][0]["reason"],
        "NotAllowedByListeners"
    );

    // 3. Invalid tls.frontend.default + perPort targeting HTTP port 80 impacts only HTTPS listener, not HTTP listener.
    let mut r_def = Resources::new();
    r_def.insert("GatewayClass".into(), vec![gateway_class("rgnix")]);
    r_def.insert("Secret".into(), r.objects("Secret").to_vec());
    r_def.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "edge", "namespace": "edge", "generation": 1},
            "spec": {
                "gatewayClassName": "rgnix",
                "tls": {
                    "frontend": {
                        "default": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "does-not-exist"}]}},
                        "perPort": [{"port": 80, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca-80"}]}}}]
                    }
                },
                "listeners": [
                    {"name": "https", "port": 443, "protocol": "HTTPS", "tls": {"certificateRefs": [{"name": "gw-tls"}]}},
                    {"name": "http", "port": 80, "protocol": "HTTP"}
                ]
            }
        }))],
    );
    let mut def_snap = RuntimeSnapshot::empty(vec![
        Listener::for_test("127.0.0.1:18080", false),
        Listener::for_test("127.0.0.1:18443", true),
    ]);
    def_snap
        .gateway_ports
        .insert((false, 80), "127.0.0.1:18080".parse().unwrap());
    def_snap
        .gateway_ports
        .insert((true, 443), "127.0.0.1:18443".parse().unwrap());
    let (b_def, _) = build(
        &r_def,
        &opts,
        &Shared::for_test(def_snap),
        History::default(),
    );
    let def_ls = b_def
        .updates
        .iter()
        .find(|u| u.kind == "Gateway")
        .unwrap()
        .status["listeners"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(def_ls[0]["conditions"][0]["reason"], "NoValidCACertificate");
    assert_eq!(
        def_ls[0]["conditions"][1]["reason"],
        "InvalidCACertificateRef"
    );
    assert_eq!(def_ls[1]["conditions"][0]["status"], "True");
    assert_eq!(def_ls[1]["conditions"][1]["status"], "True");
    assert_eq!(def_ls[1]["conditions"][2]["status"], "True");
    assert!(b_def.snapshot.ready);
}
