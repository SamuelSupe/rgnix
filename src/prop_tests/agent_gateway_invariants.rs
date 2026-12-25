//! Deterministic property tests for all 12 fixed Agent Traffic Gateway bugs (B1–B12)
//! and formal implicit invariants (INV-1..INV-10).

use super::{Rng, cases};
use crate::{
    admission::Admission,
    backend::{Backend, BackendTags},
    gateway::{
        PreviewInput,
        build::{self, History},
        controller::{Options, Resources},
    },
    model::{
        Action, Endpoint, ExperimentPolicy, Listener, PathMatch, Route, RuntimeSnapshot,
        ScriptCapabilities, ScriptErrorMode, ScriptPolicy, Settings, VirtualHost,
    },
    otlp::{propagation, trace::Trace},
    rollout::{CohortHash, Policy as RolloutPolicy, Rollouts, cohort_bucket},
    runtime::Shared,
    script::{
        CompileOptions, Compiler, HeaderOp, PluginConfig, RequestData, RequestHeaders,
        RequestOutcome,
        agent::{BackendContract, RouteContract, VerifyInput, verify_rgl},
        compile_with_options, extract_diagnostic,
        fast::FastRequestPlan,
    },
};
use http::{HeaderMap, HeaderValue};
use kube::core::DynamicObject;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALPHANUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";

fn dyn_obj(val: serde_json::Value) -> Arc<DynamicObject> {
    Arc::new(serde_json::from_value(val).expect("valid dynamic object"))
}

// ===========================================================================
// B1 + INV-8: Response plugin protected headers, onError: failOpen, & bypass
// ===========================================================================
#[tokio::test]
async fn prop_b01_response_plugin_protected_headers_failopen_and_bypass() {
    let mut rng = Rng::from_env(0xB001);
    let n = cases(128);
    for _ in 0..n {
        let prefix = rng.ascii_string(b"abcdef", 2, 6);
        let suffix = rng.ascii_string(b"abcdef0123", 1, 8);
        let caps = ScriptCapabilities {
            protected_headers: vec![format!("{prefix}-*"), "Set-Cookie".into()],
            ..Default::default()
        };
        // Hardcoded x-rgnix-* protection must hold under arbitrary ASCII casing.
        let rgnix_hdr = if rng.bool() {
            format!("X-RGNIX-{suffix}")
        } else {
            format!("x-rgnix-{suffix}")
        };
        assert!(caps.is_header_protected(&rgnix_hdr));
        assert!(caps.is_header_protected(&format!("{prefix}-{suffix}").to_ascii_uppercase()));
        assert!(caps.is_header_protected("set-cookie"));
        assert!(!caps.is_header_protected(&format!("x-safe-{suffix}")));
    }

    // Live proxy verification of B1: dynamic on_response modifying protected header OR trapping
    // MUST fail-closed (500) under FailClosed and fail-open (200, header untouched) under FailOpen,
    // and MUST be bypassed completely when experiments_disabled=true.
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = up.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nX-Upstream: yes\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });

    // Dynamic protected header write in on_response bypasses static literal guard, testing runtime B1 fix.
    let bad_resp_src = r#"
function on_request() return route.pass() end
function on_response()
    local name = "x-" .. "rgnix-variant"
    resp.set_header(name, "spoofed")
end
"#;
    let compiler = Compiler::new().unwrap();
    let script = compiler.from_bytes(bad_resp_src.as_bytes(), false).unwrap();

    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let proxy_addr = sock.local_addr().unwrap();
    let listener_cfg = Listener {
        address: proxy_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let gw = || {
        Some(crate::gateway::Policy {
            backends: vec![(Some("b1".into()), 100)],
            ..Default::default()
        })
    };
    let mk_route = |id: &str, path: &str, mode: ScriptErrorMode, disabled: bool| {
        Arc::new(Route {
            metrics: Default::default(),
            id: id.into(),
            namespace: Some("app".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayPrefix(path.into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: gw(),
                script_policy: ScriptPolicy {
                    on_error: mode,
                    ..Default::default()
                },
                experiment: ExperimentPolicy {
                    experiments_disabled: disabled,
                    ..Default::default()
                },
                ..Default::default()
            },
            script: Some(script.clone()),
            plugin_config: None,
            allowed_backends: BTreeMap::from([("up:80".into(), "b1".into())]),
        })
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends.insert(
        "b1".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: up_addr,
                weight: 1,
            }],
            false,
            "up".into(),
            "up:80".into(),
        )),
    );
    snap.hosts.push(VirtualHost {
        listener: proxy_addr,
        names: vec!["resp.test".into()],
        default: true,
        ingress: false,
        routes: vec![
            mk_route("app/closed", "/closed", ScriptErrorMode::FailClosed, false),
            mk_route("app/open", "/open", ScriptErrorMode::FailOpen, false),
            mk_route("app/bypass", "/bypass", ScriptErrorMode::FailClosed, true),
        ],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, listener_cfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(proxy_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let get = |path: &'static str| async move {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: resp.test\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };
    let r_closed = get("/closed").await;
    assert!(
        r_closed.starts_with("HTTP/1.1 500"),
        "FailClosed must reject protected resp header write: {r_closed}"
    );
    let r_open = get("/open").await;
    assert!(
        r_open.starts_with("HTTP/1.1 200")
            && !r_open.to_ascii_lowercase().contains("x-rgnix-variant"),
        "FailOpen must pass 200 without spoofed header: {r_open}"
    );
    let r_bypass = get("/bypass").await;
    assert!(
        r_bypass.starts_with("HTTP/1.1 200")
            && !r_bypass.to_ascii_lowercase().contains("x-rgnix-variant"),
        "experiments_disabled must bypass on_response: {r_bypass}"
    );
    let _ = tx.send(true);
    let _ = srv.await;
}

// ===========================================================================
// B2: forceTraceSample without OTLP exporter (absent / -00 / -01 / new_trace_id)
// ===========================================================================
#[test]
fn prop_b02_force_trace_sample_without_otlp_exporter() {
    let mut rng = Rng::from_env(0xB002);
    let hex_chars = b"0123456789abcdef";
    for i in 0..cases(256) {
        let mut hdrs = HeaderMap::new();
        let incoming_tid = match i % 4 {
            0 => None,
            1 => {
                let mut tid = rng.ascii_string(hex_chars, 32, 32);
                if tid.bytes().all(|b| b == b'0') {
                    tid.replace_range(0..1, "1");
                }
                let mut sid = rng.ascii_string(hex_chars, 16, 16);
                if sid.bytes().all(|b| b == b'0') {
                    sid.replace_range(0..1, "1");
                }
                hdrs.insert(
                    "traceparent",
                    HeaderValue::from_str(&format!("00-{tid}-{sid}-00")).unwrap(),
                );
                Some(tid)
            }
            2 => {
                hdrs.insert("traceparent", HeaderValue::from_static("not-a-traceparent"));
                None
            }
            _ => {
                let tid = "4bf92f3577b34da6a3ce929d0e0e4736".to_owned();
                hdrs.insert(
                    "traceparent",
                    HeaderValue::from_str(&format!("00-{tid}-00f067aa0ba902b7-01")).unwrap(),
                );
                Some(tid)
            }
        };
        // No OTLP exporter configured -> ratio = None (enabled = false).
        let mut trace = Trace::new(&hdrs, None).unwrap_or_else(Trace::new_forced_sample);
        trace.upstream = Some(trace.client("POST", "b-v1", "proxy"));
        trace.force_sample();
        assert!(trace.should_inject());
        let mut out_primary = HeaderMap::new();
        trace.upstream.as_ref().unwrap().inject(&mut out_primary);
        let tp_primary = out_primary["traceparent"].to_str().unwrap();
        assert!(
            tp_primary.len() == 55 && tp_primary.ends_with("-01"),
            "primary traceparent must be sampled: {tp_primary}"
        );
        if let Some(tid) = &incoming_tid {
            assert_eq!(&tp_primary[3..35], tid.as_str());
        }
        // Mirror with new_trace_id=true must have a distinct non-zero trace_id and sampled -01.
        let mirror_span = trace.client_with_options("POST", "b-v2", "mirror", true, true, &[]);
        let mut out_mirror = HeaderMap::new();
        mirror_span.inject(&mut out_mirror);
        let tp_mirror = out_mirror["traceparent"].to_str().unwrap();
        assert!(tp_mirror.len() == 55 && tp_mirror.ends_with("-01"));
        assert_ne!(&tp_mirror[3..35], &tp_primary[3..35]);
    }
}

// ===========================================================================
// B3 + INV-3: Anti-spoofing multi-header baggage & RGL header stripping
// ===========================================================================
#[test]
fn prop_b03_anti_spoofing_multi_baggage_and_staining_invariants() {
    let mut rng = Rng::from_env(0xB003);
    for i in 0..cases(256) {
        let mut raw_headers = Vec::new();
        let mut expected_user = Vec::new();
        for h in 0..rng.range_usize(1, 3) {
            let mut parts = Vec::new();
            let uk = format!("usr_{}_{}", h, rng.ascii_string(ALPHANUM, 2, 6));
            let uv = rng.ascii_string(ALPHANUM, 1, 10);
            parts.push(format!("{uk}={uv}"));
            expected_user.push(format!("{uk}={uv}"));
            let spoof_key = match (i + h) % 4 {
                0 => "rgnix.variant",
                1 => "RGNIX.EXP_ID",
                2 => "rgnix.pair_id",
                _ => "rgnix",
            };
            parts.push(format!("{spoof_key}=spoofed_val_{i}"));
            raw_headers.push(parts.join(", "));
        }
        let entries: Vec<(&str, &str)> = if i % 5 == 0 {
            vec![] // Empty entries must STILL strip spoofed rgnix.*!
        } else {
            vec![
                ("rgnix.traffic_type", "primary"),
                ("rgnix.variant", "v1;bad,val\\x"),
            ]
        };
        let merged =
            propagation::merge_baggage_all(raw_headers.iter().map(String::as_str), &entries);
        if let Some(m) = merged {
            assert!(m.len() <= 8192);
            assert!(
                !m.contains("spoofed_val"),
                "client spoofed rgnix baggage leaked: {m}"
            );
            for u in &expected_user {
                assert!(m.contains(u), "legitimate client baggage {u} lost in {m}");
            }
            if !entries.is_empty() {
                assert!(m.contains("rgnix.traffic_type=primary"));
                assert!(m.contains("rgnix.variant=v1badvalx"));
            }
        }
    }
}

// ===========================================================================
// B4 + INV-7: maxExperimentTtl never bypassed by missing or over-cap expires_at
// ===========================================================================
#[test]
fn prop_b04_max_experiment_ttl_never_unbounded() {
    let mut rng = Rng::from_env(0xB004);
    let now = chrono::Utc::now();
    for _ in 0..cases(128) {
        let max_ttl = rng.range_u64(60, 86_400);
        let within = (now + chrono::Duration::seconds((max_ttl / 2) as i64)).to_rfc3339();
        let over = (now + chrono::Duration::seconds((max_ttl + 120) as i64)).to_rfc3339();
        assert!(ExperimentPolicy::validate_expires_at(&within, Some(max_ttl)).is_ok());
        assert!(ExperimentPolicy::validate_expires_at(&over, Some(max_ttl)).is_err());

        // Missing expires_at with active params (enabled != false) MUST be rejected by verify_rgl.
        let contract = RouteContract {
            route: "app/q".into(),
            namespace: "app".into(),
            allowed_backends: vec![BackendContract {
                alias: "v1:8080".into(),
                backend_key: None,
                variant: None,
                version: None,
                commit: None,
                healthy: true,
            }],
            strict_null_check: true,
            on_error: "failOpen".into(),
            fallback_backend: None,
            capabilities: ScriptCapabilities::default(),
            fuel_limit: crate::script::FUEL,
            body_mode: "off".into(),
            body_max_bytes: 0,
            max_experiment_ttl_secs: Some(max_ttl),
            rgl_builtins: vec![],
            current_script: None,
            current_params: None,
            ..Default::default()
        };
        let rep_missing = verify_rgl(VerifyInput {
            source: "function on_request() return route.pass() end".into(),
            params: Some(json!({"enabled": true})),
            contract: Some(contract.clone()),
            strict: true,
            tests: None,
            fuzz_cases: 0,
            max_fuel_pct: 50.0,
            before_source: None,
            before_params: None,
            corpus: None,
            validate_admin_url: None,
            validate_token_file: None,
            validate_ca_file: None,
            validate_manifest_yaml: None,
        })
        .unwrap();
        assert!(!rep_missing.ok);
        assert!(
            rep_missing
                .diagnostics
                .iter()
                .any(|d| d.error_code == "RGL_TTL_REQUIRED")
        );

        // Explicitly disabled (enabled: false) is allowed without expires_at.
        let rep_disabled = verify_rgl(VerifyInput {
            source: "function on_request() return route.pass() end".into(),
            params: Some(json!({"enabled": false})),
            contract: Some(contract),
            strict: true,
            tests: None,
            fuzz_cases: 0,
            max_fuel_pct: 50.0,
            before_source: None,
            before_params: None,
            corpus: None,
            validate_admin_url: None,
            validate_token_file: None,
            validate_ca_file: None,
            validate_manifest_yaml: None,
        })
        .unwrap();
        assert!(
            rep_disabled.ok,
            "disabled experiment should pass: {rep_disabled:?}"
        );
    }
}

// ===========================================================================
// B5 + INV-6: Multi-route ConfigMap admission strictly validates ALL routes
// ===========================================================================
#[tokio::test]
async fn prop_b05_multi_route_configmap_admission_strict_completeness() {
    let listeners = vec![Listener {
        address: "127.0.0.1:8080".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }];
    let mut resources = Resources::default();
    resources.insert("GatewayClass".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "edge", "uid": "gc-1"}, "spec": {"controllerName": "rgnix.io/gateway-controller"}
    }))]);
    resources.insert("Gateway".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
        "spec": {"gatewayClassName": "edge", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}
    }))]);
    for (name, uid, ip) in [("v1", "s1", "10.0.0.1"), ("v2", "s2", "10.0.0.2")] {
        resources.upsert("Service", dyn_obj(json!({
            "apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": "app", "uid": uid},
            "spec": {"ports": [{"port": 8080, "targetPort": 8080}]}
        })));
        resources.upsert("EndpointSlice", dyn_obj(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": format!("{name}-ep"), "namespace": "app", "labels": {"kubernetes.io/service-name": name},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": name, "uid": uid}]},
            "addressType": "IPv4", "ports": [{"port": 8080}],
            "endpoints": [{"addresses": [ip], "conditions": {"ready": true}}]
        })));
    }
    // Route 1 declares [v1, v2]; Route 2 declares ONLY [v1]; BOTH reference ConfigMap/shared-rgl!
    resources.insert("HTTPRoute".into(), vec![
        dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "r1", "namespace": "app", "uid": "uid-r1"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/r1"}}],
                    "backendRefs": [{"name": "v1", "port": 8080, "weight": 100}, {"name": "v2", "port": 8080, "weight": 0}]}]}
        })),
        dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "r2", "namespace": "app", "uid": "uid-r2"},
            "spec": {"parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/r2"}}],
                    "backendRefs": [{"name": "v1", "port": 8080, "weight": 100}]}]}
        })),
    ]);
    resources.insert("RoutePolicy".into(), vec![
        dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
            "metadata": {"name": "p1", "namespace": "app", "uid": "uid-p1"},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "r1"}],
                "script": {"configMapRef": "shared-rgl", "key": "route.rgl", "strictNullCheck": true}}
        })),
        dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
            "metadata": {"name": "p2", "namespace": "app", "uid": "uid-p2"},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "r2"}],
                "script": {"configMapRef": "shared-rgl", "key": "route.rgl", "strictNullCheck": true}}
        })),
    ]);
    let good_cm = json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "shared-rgl", "namespace": "app", "uid": "cm-shared"},
        "data": {"route.rgl": "function on_request() return route.pass() end"}
    });
    resources.insert("ConfigMap".into(), vec![dyn_obj(good_cm)]);

    let options = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "rgnix-test".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
    let shared = Shared::for_test(RuntimeSnapshot::empty(listeners));
    // Prime History with accepted scripts on BOTH r1 and r2 so non-strict would silently retain old r2!
    let mut init_hist = History::default();
    init_hist.strict = BTreeSet::from(["uid-r1".into(), "uid-r2".into()]);
    let (_, primed_hist) = build::build(&resources, &options, &shared, init_hist);
    let mut preview = PreviewInput::for_test(options, resources);
    preview.history = Arc::new(primed_hist);
    *shared.gateway_preview.lock().unwrap() = Some(preview);

    let admission = Admission {
        shared,
        controller_user: None,
    };
    // Update ConfigMap to proxy to v2:8080 -> valid for r1, INVALID for r2! MUST return 422!
    let bad_update = json!({
        "uid": "cm-bad-r2", "kind": {"group": "", "version": "v1", "kind": "ConfigMap"},
        "operation": "UPDATE", "namespace": "app",
        "object": {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "shared-rgl", "namespace": "app", "uid": "cm-shared"},
            "data": {"route.rgl": "function on_request() return route.proxy(\"v2:8080\") end"}
        }
    });
    let err = admission
        .validate("/admission/gateway", &bad_update)
        .await
        .unwrap_err();
    assert_eq!(err.0, 422);
    assert!(err.1.contains("RGL_UNKNOWN_BACKEND"), "err={}", err.1);
}

// ===========================================================================
// B6 + INV-5: Kill Switch & expiry halt rollout canary weights completely
// ===========================================================================
#[tokio::test]
async fn prop_b06_kill_switch_and_expiry_halt_canary_rollout() {
    let spawn = |tag: &'static str| async move {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 512];
                    let _ = s.read(&mut b).await;
                    let _ = s
                        .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}", tag.len()).as_bytes())
                        .await;
                });
            }
        });
        addr
    };
    let (v1_addr, v2_addr) = (spawn("v1").await, spawn("v2").await);
    let policy = RolloutPolicy::parse(
        &json!({
            "revision": "canary-100",
            "backends": [{"service": "v1:80", "weight": 0}, {"service": "v2:80", "weight": 100}],
            "rollback": {"fallback": "v1:80", "min_requests": 10, "error_percent": 5, "window_seconds": 60}
        })
        .to_string(),
    )
    .unwrap();
    let rollout = Rollouts::default().get_for(
        "HTTPRoute",
        "app/canary",
        "u1",
        policy,
        BTreeMap::from([("v1:80".into(), "b1".into()), ("v2:80".into(), "b2".into())]),
    );
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let paddr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: paddr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mk_route = |id: &str, path: &str, exp: ExperimentPolicy| {
        Arc::new(Route {
            metrics: Default::default(),
            id: id.into(),
            namespace: Some("app".into()),
            tenant: None,
            rollout: Some(rollout.clone()),
            matcher: PathMatch::GatewayPrefix(path.into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: Some(crate::gateway::Policy {
                    backends: vec![(Some("b1".into()), 100)],
                    ..Default::default()
                }),
                experiment: exp,
                ..Default::default()
            },
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::new(),
        })
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snap.backends.insert(
        "b1".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: v1_addr,
                weight: 1,
            }],
            false,
            "v1".into(),
            "v1:80".into(),
        )),
    );
    snap.backends.insert(
        "b2".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: v2_addr,
                weight: 1,
            }],
            false,
            "v2".into(),
            "v2:80".into(),
        )),
    );
    snap.hosts.push(VirtualHost {
        listener: paddr,
        names: vec!["k.test".into()],
        default: true,
        ingress: false,
        routes: vec![
            mk_route("app/active", "/active", ExperimentPolicy::default()),
            mk_route(
                "app/killed",
                "/killed",
                ExperimentPolicy {
                    experiments_disabled: true,
                    ..Default::default()
                },
            ),
            mk_route(
                "app/expired",
                "/expired",
                ExperimentPolicy {
                    expires_at_unix: Some(1_000_000_000),
                    ..Default::default()
                },
            ),
        ],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(paddr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let fetch = |path: &'static str| async move {
        let mut s = tokio::net::TcpStream::connect(paddr).await.unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: k.test\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };
    assert!(fetch("/active").await.ends_with("v2"));
    for _ in 0..16 {
        assert!(
            fetch("/killed").await.ends_with("v1"),
            "kill switch MUST revert 100% to baseline"
        );
        assert!(
            fetch("/expired").await.ends_with("v1"),
            "expired experiment MUST revert 100% to baseline"
        );
    }
    let _ = tx.send(true);
    let _ = srv.await;
}

// ===========================================================================
// B7 + INV-1: Strict null-safety soundness, return unification & static guards
// ===========================================================================
#[test]
fn prop_b07_and_inv1_strict_null_safety_and_static_guards() {
    let strict = CompileOptions {
        strict_null_check: true,
        allowed_backends: Some(BTreeSet::from(["v1:8080".into()])),
        capabilities: Some(ScriptCapabilities::default()),
    };
    // Helper returning String on one branch and nil on another compiles & yields OptionalString.
    let helper_good = r#"
function get_tag()
    if req.method() == "POST" then return "post" end
    return nil
end
function on_request()
    local t = get_tag()
    if t == nil then return route.pass() end
    if str.starts_with(t, "p") then return route.proxy("v1:8080") end
    return route.pass()
end
"#;
    assert!(compile_with_options(helper_good, &strict).is_ok());

    // Calling helper without narrowing MUST fail with RGL_NULLABLE_USE.
    let helper_bad = r#"
function get_tag()
    if req.method() == "POST" then return "post" end
    return nil
end
function on_request()
    local t = get_tag()
    if str.starts_with(t, "p") then return route.pass() end
    return route.pass()
end
"#;
    assert_eq!(
        extract_diagnostic(&compile_with_options(helper_bad, &strict).unwrap_err()).error_code,
        "RGL_NULLABLE_USE"
    );

    // Every nullable builtin in strict mode MUST reject unguarded str.len(x) and accept guarded forms.
    let nullable_calls = [
        r#"req.header("x-missing")"#,
        r#"req.arg("missing")"#,
        r#"req.cookie("missing")"#,
        r#"req.claim("missing")"#,
        r#"req.body()"#,
        r#"req.json_string("/missing")"#,
        r#"config.get("missing")"#,
    ];
    for call in nullable_calls {
        let bad = format!(
            "function on_request()\n local v = {call}\n local n = str.len(v)\n return route.pass()\nend"
        );
        assert_eq!(
            extract_diagnostic(&compile_with_options(&bad, &strict).unwrap_err()).error_code,
            "RGL_NULLABLE_USE",
            "unguarded {call} must fail strict mode"
        );
        let good_guard = format!(
            "function on_request()\n local v = {call}\n if v == nil then return route.pass() end\n local n = str.len(v)\n return route.pass()\nend"
        );
        assert!(compile_with_options(&good_guard, &strict).is_ok());
        let good_or = format!(
            "function on_request()\n local v = {call}\n if v == nil or str.len(v) > 0 then return route.pass() end\n return route.pass()\nend"
        );
        assert!(compile_with_options(&good_or, &strict).is_ok());
    }

    // Even with strict_null_check=false & default capabilities, x-rgnix-* & undeclared backends are rejected statically.
    let non_strict = CompileOptions {
        strict_null_check: false,
        allowed_backends: Some(BTreeSet::from(["v1:8080".into()])),
        capabilities: Some(ScriptCapabilities::default()),
    };
    assert_eq!(
        extract_diagnostic(&compile_with_options(
            r#"function on_request() req.set_header("X-Rgnix-Exp-Id", "fake") return route.pass() end"#,
            &non_strict
        ).unwrap_err()).error_code,
        "RGL_PROTECTED_HEADER"
    );
    assert_eq!(
        extract_diagnostic(
            &compile_with_options(
                r#"function on_request() return route.proxy("unknown:8080") end"#,
                &non_strict
            )
            .unwrap_err()
        )
        .error_code,
        "RGL_UNKNOWN_BACKEND"
    );
}

// ===========================================================================
// B8 + B9: Mirror idempotency, capability parity, & verify_rgl on_response fuzz
// ===========================================================================
#[test]
fn prop_b08_and_b09_mirror_idempotency_caps_and_verify_on_response() {
    let compiler = Compiler::new().unwrap();
    // 4 unique mirrors + idempotent repeat of mirror #1 must succeed in BOTH Wasmtime & FastRequestPlan.
    let idemp_src = r#"
function on_request()
    route.add_mirror("m1:80")
    route.add_mirror("m2:80")
    route.add_mirror("m3:80")
    route.add_mirror("m4:80")
    route.add_mirror("m1:80")
    return route.pass()
end
"#;
    let compiled = compiler.from_bytes(idemp_src.as_bytes(), false).unwrap();
    let req = Arc::new(RequestData::default());
    let w_out = compiled.eval_request_fast(req.clone(), None).unwrap();
    let f_out = compiled
        .fast_request
        .as_deref()
        .unwrap()
        .eval_request_data(&req)
        .unwrap();
    assert_eq!(w_out.mirrors, vec!["m1:80", "m2:80", "m3:80", "m4:80"]);
    assert_eq!(f_out.mirrors, w_out.mirrors);

    // 5th distinct mirror MUST error in both engines.
    let five_src = r#"
function on_request()
    route.add_mirror("m1:80")
    route.add_mirror("m2:80")
    route.add_mirror("m3:80")
    route.add_mirror("m4:80")
    route.add_mirror("m5:80")
    return route.pass()
end
"#;
    let c5 = compiler.from_bytes(five_src.as_bytes(), false).unwrap();
    assert!(c5.eval_request_fast(req.clone(), None).is_err());
    assert!(
        c5.fast_request
            .as_deref()
            .unwrap()
            .eval_request_data(&req)
            .is_err()
    );

    // Capability parity: max_mirrors_per_request=2 rejects 3 mirrors.
    let caps = ScriptCapabilities {
        max_mirrors_per_request: 2,
        ..Default::default()
    };
    let out3 = RequestOutcome {
        mirrors: vec!["m1:80".into(), "m2:80".into(), "m3:80".into()],
        ..Default::default()
    };
    assert!(caps.validate_request_outcome(&out3, |_| true).is_err());

    // B9: verify_rgl fuzzing catches on_response runtime nil-trap & protected header violation!
    let trap_resp = r#"
function on_request() return route.pass() end
function on_response()
    local h = resp.header("x-missing")
    resp.set_header("x-out", str.lower(h))
end
"#;
    let rep = verify_rgl(VerifyInput {
        source: trap_resp.into(),
        params: None,
        contract: None,
        strict: false,
        tests: None,
        fuzz_cases: 10,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(!rep.ok && rep.fuzz.as_ref().unwrap().traps > 0);

    // B9: verify_rgl catches dynamic protected header mutation in on_response!
    let spoof_resp = r#"
function on_request() return route.pass() end
function on_response()
    resp.set_header("x-" .. "rgnix-variant", "evil")
end
"#;
    let rep2 = verify_rgl(VerifyInput {
        source: spoof_resp.into(),
        params: None,
        contract: Some(RouteContract {
            route: "app/r".into(),
            namespace: "app".into(),
            allowed_backends: vec![],
            strict_null_check: true,
            on_error: "failOpen".into(),
            fallback_backend: None,
            capabilities: ScriptCapabilities::default(),
            fuel_limit: crate::script::FUEL,
            body_mode: "off".into(),
            body_max_bytes: 0,
            max_experiment_ttl_secs: None,
            rgl_builtins: vec![],
            current_script: None,
            current_params: None,
            ..Default::default()
        }),
        strict: true,
        tests: None,
        fuzz_cases: 10,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(!rep2.ok && rep2.fuzz.as_ref().unwrap().capability_violations > 0);

    // B9: NaN max_fuel_pct is rejected with diagnostic.
    let rep_nan = verify_rgl(VerifyInput {
        source: "function on_request() return route.pass() end".into(),
        params: None,
        contract: None,
        strict: true,
        tests: None,
        fuzz_cases: 0,
        max_fuel_pct: f64::NAN,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(!rep_nan.ok);
}

// ===========================================================================
// B10 + B11 + INV-9: Pooled mirror client & exact lock-free health cache oracle
// ===========================================================================
#[test]
fn prop_b10_b11_lockfree_atomic_health_exact_oracle_and_mirror_client() {
    let mut rng = Rng::from_env(0xB011);
    let addrs: Vec<SocketAddr> = (0..6u16)
        .map(|i| format!("10.9.0.{}:8080", i + 1).parse().unwrap())
        .collect();
    let endpoints: Vec<Endpoint> = addrs
        .iter()
        .enumerate()
        .map(|(i, &address)| Endpoint {
            address,
            weight: if i == 5 { 0 } else { 1 }, // include weight=0 endpoint!
        })
        .collect();
    let mut backend = Backend::new(endpoints, false, "svc".into(), "svc:8080".into());
    backend.options.max_inflight = 4;
    backend.tags = BackendTags {
        variant: Some("v2".into()),
        ..Default::default()
    };
    let backend = Arc::new(backend);

    // B10: pooled mirror client succeeds repeatedly for HTTP & TLS.
    let transport = crate::upstream::Transport::default();
    for _ in 0..16 {
        assert!(backend.mirror_client(&transport, None, addrs[0]).is_ok());
    }

    // B11 + INV-9: 500-step randomized state machine asserting lock-free == full observation()!
    let mut leases = Vec::new();
    for _ in 0..cases(500) {
        match rng.next_usize(6) {
            0 => {
                // Passive failure / ejection with very short cooldown
                let addr = *rng.pick(&addrs);
                backend.record_result(addr, true, 1, Duration::from_millis(2));
            }
            1 => {
                // Passive recovery
                let addr = *rng.pick(&addrs);
                backend.record_result(addr, false, 1, Duration::from_millis(2));
            }
            2 => {
                // Acquire lease up to max_inflight
                if let Some(l) = backend.select("") {
                    leases.push(l);
                }
            }
            3 => {
                // Drop a lease
                if !leases.is_empty() {
                    leases.pop();
                }
            }
            4 => {
                // Allow short cooldowns to expire
                std::thread::sleep(Duration::from_millis(3));
            }
            _ => {
                // Eject every positive-weight endpoint simultaneously
                for &a in &addrs[..5] {
                    backend.record_result(a, true, 1, Duration::from_millis(5));
                }
            }
        }
        let fast = backend.is_healthy_for_routing();
        let obs = backend.observation();
        let oracle = obs.eligible > 0
            && (backend.options.max_inflight == 0 || obs.active < backend.options.max_inflight);
        assert_eq!(
            fast, oracle,
            "lock-free health diverged from observation oracle: eligible={}, active={}, ejected={}",
            obs.eligible, obs.active, obs.ejected
        );
    }
}

// ===========================================================================
// B12 + INV-2 + INV-10: FastRequestPlan ≅ Wasmtime differential oracle & cohort invariants
// ===========================================================================
#[test]
fn prop_b12_fast_request_plan_wasmtime_differential_oracle_and_cohort() {
    let mut rng = Rng::from_env(0xB012);
    let compiler = Compiler::new().unwrap();
    let scripts = [
        // 1. Full GuanceDB Agent pilot script
        r#"function on_request()
            if not req.body_complete() then return route.pass() end
            if req.json_string_or("/query_type", "") ~= "dql_readonly" then return route.pass() end
            local ws = req.header_or("x-workspace-uuid", "anon")
            local salt = config.get_or("salt", "exp001")
            local b = cohort.bucket(ws, salt, 10000)
            local limit = config.int("mirror_bps", 500)
            if req.arg_or("mode", "n") == "force" or b < limit then
                if backend.healthy("v2:80") then route.add_mirror("v2:80") end
                if backend.healthy("v3:80") then route.add_mirror("v3:80") end
                exp.set_reason("dql_shadow")
            end
            return route.pass()
        end"#,
        // 2. Integer arithmetic edge cases (wrapping, neg, div, mod, comparisons, int_to_str)
        r#"function on_request()
            local a = config.int("a", 10)
            local b = config.int("b", 3)
            local c = (a + b) * 2 - (-a)
            local q = a / b
            local r = a % b
            req.set_header("x-calc", str.int_to_str(c + q + r))
            if q >= 0 and r <= 5 then return route.proxy("v2:80") end
            return route.pass()
        end"#,
        // 3. Header mutation + cookie + arg + body_contains + json_int/bool + str ops
        r#"function on_request()
            if req.body_contains("needle") and req.json_bool("/flag", false) then
                local n = req.json_int("/n", -1)
                local ck = req.cookie("sid")
                local cl = req.claim("sub")
                if ck ~= nil and cl ~= nil and n > 0 then
                    req.set_header("x-user", str.lower(str.trim(ck)) .. ":" .. cl)
                    exp.set_reason("vip_match")
                    return route.proxy("v2:80")
                end
            end
            return route.pass()
        end"#,
        // 4. Dynamic header_or fallback + hash + query rewrite
        r#"function on_request()
            local h = req.header_or("x-a", req.header_or("x-b", "fallback"))
            local hv = str.hash(h)
            if hv >= 0 and str.ends_with(h, "ok") then
                req.set_header("x-h", h)
                return resp.reply(202, "accepted")
            end
            return route.pass()
        end"#,
    ];

    let compiled: Vec<_> = scripts
        .iter()
        .map(|s| {
            let c = compiler.from_bytes(s.as_bytes(), false).unwrap();
            let f = c
                .fast_request
                .as_deref()
                .expect("script must compile to FastRequestPlan");
            assert!(
                !f.is_plain_eligible(),
                "extended script must not enter plain.rs"
            );
            c
        })
        .collect();

    // Plain-only script MUST remain plain-eligible.
    let plain_script = FastRequestPlan::compile(
        r#"function on_request() if req.header("x-k") == "1" then return route.proxy("v1:80") end return route.pass() end"#,
    )
    .unwrap();
    assert!(plain_script.is_plain_eligible());

    let bodies = [
        None,
        Some((
            br#"{"query_type":"dql_readonly","flag":true,"n":42}"#.as_slice(),
            true,
        )),
        Some((
            br#"{"query_type":"dql_readonly","flag":true,"n":42}"#.as_slice(),
            false,
        )),
        Some((
            br#"{"query_type":"dql\"escaped","needle":1,"flag":true,"n":7}"#.as_slice(),
            true,
        )),
        Some((
            br#"{"query_type":"write","needle":true,"flag":false,"n":0}"#.as_slice(),
            true,
        )),
        Some((b"{corrupt".as_slice(), true)),
    ];
    let int_vals = [
        "0",
        "1",
        "-1",
        "3",
        "10",
        "-9223372036854775808",
        "9223372036854775807",
        "bad",
    ];

    for i in 0..cases(256) {
        let mut hdrs = BTreeMap::new();
        if rng.bool() {
            hdrs.insert(
                "x-workspace-uuid".into(),
                vec![format!("ws-{}", rng.next_usize(1000))],
            );
        }
        if rng.bool() {
            hdrs.insert(
                "cookie".into(),
                vec![format!("sid= User{} ; k=v", rng.next_usize(50))],
            );
        }
        if rng.bool() {
            hdrs.insert(
                "x-a".into(),
                vec![if rng.bool() {
                    "val-ok".into()
                } else {
                    "no".into()
                }],
            );
        }
        if rng.bool() {
            hdrs.insert(
                "x-b".into(),
                vec![if rng.bool() {
                    "b-ok".into()
                } else {
                    "b-no".into()
                }],
            );
        }
        let body =
            bodies[rng.next_usize(bodies.len())].map(|(b, complete)| crate::body::BodyView {
                bytes: bytes::Bytes::copy_from_slice(b),
                complete,
            });
        let req = Arc::new(RequestData {
            method: (*rng.pick(&["GET", "POST", "PUT"])).into(),
            path: "/api/v1/query".into(),
            query: (*rng.pick(&["", "mode=force", "mode=normal&x=1%202", "mode=for+ce"])).into(),
            host: "query.test".into(),
            remote_addr: "10.0.0.1".into(),
            scheme: "http".into(),
            now_ms: 1_766_000_000_000 + i as u64,
            headers: RequestHeaders::from_multi(hdrs),
            claims: if rng.bool() {
                BTreeMap::from([("sub".into(), "u1".into())]).into()
            } else {
                Default::default()
            },
            body,
            backend_health: BTreeMap::from([
                ("v2:80".into(), rng.bool()),
                ("v3:80".into(), rng.bool()),
            ]),
            defense: Default::default(),
        });
        let cfg = Arc::new(
            PluginConfig::from_value(
                &json!({
                    "salt": format!("s{}", i % 5),
                    "mirror_bps": (rng.next_usize(10001)).to_string(),
                    "a": *rng.pick(&int_vals),
                    "b": *rng.pick(&int_vals),
                }),
                None,
            )
            .unwrap(),
        );
        for c in &compiled {
            let w_res = c.eval_request_fast(req.clone(), Some(cfg.clone()));
            let f_res =
                c.fast_request
                    .as_deref()
                    .unwrap()
                    .eval_request_with_config(&req, Some(&cfg), None);
            assert_eq!(
                w_res.is_ok(),
                f_res.is_ok(),
                "Ok/Err mismatch: wasm={w_res:?} fast={f_res:?}"
            );
            if let (Ok(w), Ok(f)) = (w_res, f_res) {
                assert_eq!(w.decision, f.decision);
                assert_eq!(w.edits.path, f.edits.path);
                assert_eq!(w.edits.query, f.edits.query);
                assert_eq!(w.edits.headers, f.edits.headers);
                assert_eq!(w.mirrors, f.mirrors);
                assert_eq!(w.trace_attrs, f.trace_attrs);
            }
        }
    }

    // INV-2: cohort.bucket range [0, B), determinism, and NUL domain separation ("ab","c") != ("a","bc").
    let bucket_script = compiler
        .from_bytes(
            br#"function on_request()
                local b = cohort.bucket(req.header_or("x-k", ""), req.header_or("x-s", ""), config.int("B", 100))
                req.set_header("x-b", str.int_to_str(b))
                return route.pass()
            end"#,
            false,
        )
        .unwrap();
    let eval_b = |k: &str, s: &str, buckets: i64| -> i64 {
        let req = RequestData {
            headers: RequestHeaders::from(BTreeMap::from([
                ("x-k".into(), k.into()),
                ("x-s".into(), s.into()),
            ])),
            ..Default::default()
        };
        let cfg = PluginConfig::from_value(&json!({"B": buckets.to_string()}), None).unwrap();
        let out = bucket_script
            .fast_request
            .as_deref()
            .unwrap()
            .eval_request_with_config(&req, Some(&cfg), None)
            .unwrap();
        match &out.edits.headers[0] {
            HeaderOp::Set(_, v) => v.parse().unwrap(),
            _ => unreachable!(),
        }
    };
    for _ in 0..cases(256) {
        let k = rng.ascii_string(ALPHANUM, 0, 24);
        let s = rng.ascii_string(ALPHANUM, 0, 12);
        let buckets = rng.range_u64(1, 1_000_000) as i64;
        let b1 = eval_b(&k, &s, buckets);
        let b2 = eval_b(&k, &s, buckets);
        assert_eq!(b1, b2);
        assert!((0..buckets).contains(&b1));
        let mut d = Sha256::new();
        d.update(s.as_bytes());
        d.update([0]);
        d.update(k.as_bytes());
        let raw = u64::from_be_bytes(d.finalize()[..8].try_into().unwrap());
        assert_eq!(
            b1 as u64,
            cohort_bucket(raw, buckets as u64, CohortHash::Full64)
        );
    }
    assert_ne!(eval_b("c", "ab", 1_000_000), eval_b("bc", "a", 1_000_000));
}

// ===========================================================================
// E2E Stability 1: Hanging & failing mirror isolation + MirrorGuard budget recovery
// ===========================================================================
#[tokio::test]
async fn e2e_stability_mirror_dead_hang_and_budget_recovery() {
    // Fast primary upstream (< 2ms)
    let p_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_addr = p_up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = p_up.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    // Hanging mirror upstream: accepts socket and holds it silently until client times out.
    let hang_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_addr = hang_up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = hang_up.accept().await {
            tokio::spawn(async move {
                let _keep = s;
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    // Healthy recovery mirror upstream
    let ok_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ok_hits_bg = ok_hits.clone();
    let ok_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_addr = ok_up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ok_up.accept().await {
            let hits = ok_hits_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let compiler = Compiler::new().unwrap();
    let script = compiler
        .from_bytes(
            br#"function on_request()
                if req.header_or("x-target", "hang") == "ok" then
                    route.add_mirror("ok-m:80")
                else
                    route.add_mirror("hang-m:80")
                end
                return route.pass()
            end"#,
            false,
        )
        .unwrap();

    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let proxy_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: proxy_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snap.backends.insert(
        "b-p".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: p_addr,
                weight: 1,
            }],
            false,
            "primary".into(),
            "primary:80".into(),
        )),
    );
    snap.backends.insert(
        "b-hang".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: hang_addr,
                weight: 1,
            }],
            false,
            "hang".into(),
            "hang:80".into(),
        )),
    );
    snap.backends.insert(
        "b-ok".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: ok_addr,
                weight: 1,
            }],
            false,
            "ok".into(),
            "ok:80".into(),
        )),
    );
    snap.hosts.push(VirtualHost {
        listener: proxy_addr,
        names: vec!["hang.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(Route {
            metrics: Default::default(),
            id: "app/hang-iso".into(),
            namespace: Some("app".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayPrefix("/".into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: Some(crate::gateway::Policy {
                    backends: vec![(Some("b-p".into()), 100)],
                    ..Default::default()
                }),
                experiment: ExperimentPolicy {
                    mirror_guard: Some(crate::model::MirrorGuard {
                        max_qps: Some(100),
                        max_concurrency: Some(2),
                        max_body_bytes: 4096,
                        timeout_ms: 80,
                        new_trace_id: false,
                        strip_headers: vec![],
                        replace_headers: vec![],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            script: Some(script),
            plugin_config: None,
            allowed_backends: BTreeMap::from([
                ("hang-m:80".into(), "b-hang".into()),
                ("ok-m:80".into(), "b-ok".into()),
            ]),
        })],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared.clone(), lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(proxy_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Blast 16 concurrent requests hitting the hanging mirror: ALL 16 primary replies MUST succeed fast!
    let t0 = std::time::Instant::now();
    let mut joins = Vec::new();
    for _ in 0..16 {
        joins.push(tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
            s.write_all(b"GET /q HTTP/1.1\r\nHost: hang.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        }));
    }
    for j in joins {
        let resp = j.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
    }
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "hanging mirror must never block primary path (took {:?})",
        t0.elapsed()
    );
    // Excess concurrent mirrors beyond max_concurrency=2 must have been dropped by MirrorGuard.
    assert!(
        shared
            .telemetry
            .mirror_results
            .with_label_values(&["budget_dropped"])
            .get()
            >= 1,
        "expected MirrorGuard max_concurrency=2 to drop excess mirrors"
    );

    // Wait for the 80ms hanging mirror timeout to release its permits, then verify full recovery!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(b"GET /q HTTP/1.1\r\nHost: hang.test\r\nX-Target: ok\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK"));
    for _ in 0..40 {
        if ok_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        ok_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "MirrorGuard concurrency permits must recover after timeout"
    );
    let _ = tx.send(true);
    let _ = srv.await;
}

// ===========================================================================
// E2E Stability 2: Live HTTP chunked trailer smuggling & RGL anti-spoofing
// ===========================================================================
#[tokio::test]
async fn e2e_stability_live_trailer_smuggling_and_rgl_anti_spoofing() {
    let raw_wire = Arc::new(std::sync::Mutex::new(String::new()));
    let raw_wire_bg = raw_wire.clone();
    let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = up.accept().await {
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        acc.extend_from_slice(&buf[..n]);
                        if acc.windows(5).any(|w| w == b"0\r\n\r\n")
                            || acc.windows(4).next_back() == Some(b"\r\n\r\n")
                        {
                            // Wait briefly for any trailing chunked lines
                            if let Ok(Ok(m)) =
                                tokio::time::timeout(Duration::from_millis(30), s.read(&mut buf))
                                    .await
                            {
                                acc.extend_from_slice(&buf[..m]);
                            }
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                }
            }
            *raw_wire_bg.lock().unwrap() = String::from_utf8_lossy(&acc).into_owned();
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let compiler = Compiler::new().unwrap();
    let script = compiler
        .from_bytes(
            br#"function on_request()
                local seen = req.header_or("x-rgnix-variant", "NONE")
                req.set_header("x-seen-by-script", seen)
                return route.pass()
            end"#,
            false,
        )
        .unwrap();

    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let proxy_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: proxy_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut b1 = Backend::new(
        vec![Endpoint {
            address: up_addr,
            weight: 1,
        }],
        false,
        "v1".into(),
        "v1:80".into(),
    );
    b1.tags = BackendTags {
        variant: Some("baseline".into()),
        version: Some("v1.0.0".into()),
        commit: None,
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snap.backends.insert("b1".into(), Arc::new(b1));
    snap.hosts.push(VirtualHost {
        listener: proxy_addr,
        names: vec!["smuggle.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(Route {
            metrics: Default::default(),
            id: "app/smuggle".into(),
            namespace: Some("app".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayPrefix("/".into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: Some(crate::gateway::Policy {
                    backends: vec![(Some("b1".into()), 100)],
                    ..Default::default()
                }),
                experiment: ExperimentPolicy {
                    experiment_id: Some("exp-real".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
            script: Some(script),
            plugin_config: None,
            allowed_backends: BTreeMap::from([("v1:80".into(), "b1".into())]),
        })],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(proxy_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let payload = concat!(
        "POST /submit HTTP/1.1\r\n",
        "Host: smuggle.test\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Trailer: X-Rgnix-Variant, X-Rgnix-Exp-Id, Baggage, X-Safe-Trailer\r\n",
        "X-Rgnix-Variant: hdr-spoof\r\n",
        "Baggage: rgnix.exp_id=hdr-spoof, user=legit\r\n",
        "Connection: close\r\n\r\n",
        "5\r\nhello\r\n",
        "0\r\n",
        "X-Rgnix-Variant: trailer-spoof\r\n",
        "X-Rgnix-Exp-Id: trailer-spoof\r\n",
        "Baggage: rgnix.variant=trailer-spoof\r\n",
        "X-Safe-Trailer: keep-me\r\n\r\n"
    );
    s.write_all(payload.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));

    let wire = raw_wire.lock().unwrap().to_ascii_lowercase();
    assert!(
        wire.contains("x-seen-by-script: none"),
        "RGL must never observe spoofed x-rgnix-variant: {wire}"
    );
    assert!(
        wire.contains("x-rgnix-variant: baseline"),
        "upstream must receive authoritative baseline variant: {wire}"
    );
    assert!(
        !wire.contains("hdr-spoof") && !wire.contains("trailer-spoof"),
        "spoofed header/trailer leaked to upstream: {wire}"
    );
    assert!(
        wire.contains("user=legit"),
        "legitimate client baggage lost: {wire}"
    );
    let _ = tx.send(true);
    let _ = srv.await;
}

// ===========================================================================
// E2E Stability 3: Multi-threaded concurrent FastRequestPlan + lock-free Backend stress
// ===========================================================================
#[test]
fn e2e_stability_concurrent_fast_plan_and_atomic_health_stress() {
    let compiler = Compiler::new().unwrap();
    let compiled = compiler
        .from_bytes(
            br#"function on_request()
                local b = cohort.bucket(req.header_or("x-ws", "a"), config.get_or("salt", "s"), 100)
                if b < config.int("pct", 50) and backend.healthy("v2:80") then
                    route.add_mirror("v2:80")
                    exp.set_reason("mt_stress")
                end
                return route.pass()
            end"#,
            false,
        )
        .unwrap();
    let fast = compiled.fast_request.clone().unwrap();
    let cfg =
        Arc::new(PluginConfig::from_value(&json!({"salt": "s1", "pct": "50"}), None).unwrap());
    let endpoints: Vec<Endpoint> = (0..16u16)
        .map(|i| Endpoint {
            address: format!("10.20.0.{}:8080", i + 1).parse().unwrap(),
            weight: 1,
        })
        .collect();
    let backend = Arc::new(Backend::new(
        endpoints.clone(),
        false,
        "v2".into(),
        "v2:80".into(),
    ));

    std::thread::scope(|s| {
        for tid in 0..8usize {
            let fast = fast.clone();
            let cfg = cfg.clone();
            let backend = backend.clone();
            let endpoints = endpoints.clone();
            s.spawn(move || {
                let mut rng = Rng::from_env(0x57E5 + tid as u64);
                let health_fn = |_: &str| backend.is_healthy_for_routing();
                for i in 0..600usize {
                    if i % 7 == 0 {
                        let addr = endpoints[rng.next_usize(endpoints.len())].address;
                        backend.record_result(addr, rng.bool(), 1, Duration::from_millis(2));
                    }
                    let lease = backend.select("");
                    let req = RequestData {
                        headers: RequestHeaders::from(BTreeMap::from([(
                            "x-ws".into(),
                            format!("t{tid}-u{i}"),
                        )])),
                        ..Default::default()
                    };
                    let out = fast
                        .eval_request_with_config(&req, Some(&cfg), Some(&health_fn))
                        .unwrap();
                    assert_eq!(out.decision, crate::script::Decision::Pass);
                    drop(lease);
                }
            });
        }
    });
    assert_eq!(
        backend.active(),
        0,
        "all concurrent leases must be released"
    );
}

// ===========================================================================
// E2E Stability 4: MCP malformed-input resilience + real examples/agent-experiment-gateway.yaml build
// ===========================================================================
#[test]
fn e2e_stability_mcp_resilience_and_example_manifest_builds_cleanly() {
    use crate::script::agent::{inspect_route_from_yaml, parse_k8s_yaml_docs, run_mcp_io};

    // 1. MCP stdio resilience: malformed JSON + mixed-case Content-Type/CONTENT-LENGTH framing + notifications
    let lsp_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let stream = format!(
        "{{not-valid-json\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\nCONTENT-LENGTH: {}\r\n\r\n{}\n{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}}\n{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"unknown/method\"}}\n",
        lsp_body.len(),
        lsp_body
    );
    let mut reader = std::io::Cursor::new(stream.into_bytes());
    let mut out = Vec::new();
    run_mcp_io(&mut reader, &mut out).unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4, "expected 4 JSON-RPC responses: {lines:?}");
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[1]["id"], 1);
    assert_eq!(lines[1]["result"]["serverInfo"]["name"], "rgnix-mcp");
    assert_eq!(lines[2]["id"], 2);
    assert_eq!(lines[2]["result"]["tools"].as_array().unwrap().len(), 8);
    assert_eq!(lines[3]["id"], 3);
    assert_eq!(lines[3]["error"]["code"], -32601);

    // 2. Real examples/agent-experiment-gateway.yaml must inspect, verify, AND pass full Gateway build!
    let yaml_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples/agent-experiment-gateway.yaml");
    let raw_yaml = std::fs::read_to_string(&yaml_path).unwrap();
    let contract = inspect_route_from_yaml(&raw_yaml, Some("guancedb/query-node")).unwrap();
    assert_eq!(contract.allowed_backends.len(), 3);
    let verify_rep = verify_rgl(VerifyInput {
        source: contract.current_script.clone().unwrap(),
        params: contract.current_params.clone(),
        contract: Some(contract),
        strict: true,
        tests: None,
        fuzz_cases: 100,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(
        verify_rep.ok,
        "example pilot YAML must verify cleanly: {verify_rep:?}"
    );

    let listeners = vec![Listener {
        address: "127.0.0.1:8080".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }];
    let mut resources = Resources::default();
    resources.insert("GatewayClass".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "edge", "uid": "gc-1"}, "spec": {"controllerName": "rgnix.io/gateway-controller"}
    }))]);
    resources.insert("Gateway".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
        "spec": {"gatewayClassName": "edge", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}
    }))]);
    for mut doc in parse_k8s_yaml_docs(&raw_yaml).unwrap() {
        let kind = doc["kind"].as_str().unwrap_or("").to_owned();
        if matches!(
            kind.as_str(),
            "Service" | "Secret" | "HTTPRoute" | "RoutePolicy" | "ConfigMap"
        ) {
            let name = doc["metadata"]["name"].as_str().unwrap_or("x").to_owned();
            doc["metadata"]["uid"] = json!(format!("uid-{kind}-{name}"));
            resources.upsert(&kind, dyn_obj(doc));
            if kind == "Service" {
                resources.upsert("EndpointSlice", dyn_obj(json!({
                    "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                    "metadata": {"name": format!("{name}-ep"), "namespace": "guancedb",
                        "labels": {"kubernetes.io/service-name": name},
                        "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": name, "uid": format!("uid-Service-{name}")}]},
                    "addressType": "IPv4", "ports": [{"port": 8080}],
                    "endpoints": [{"addresses": ["10.99.0.1"], "conditions": {"ready": true}}]
                })));
            }
        }
    }
    let options = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "rgnix-test".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
    let shared = Shared::for_test(RuntimeSnapshot::empty(listeners));
    let mut hist = History::default();
    hist.strict.insert("uid-HTTPRoute-query-node".into());
    let (built, _) = build::build(&resources, &options, &shared, hist);
    let route = built
        .snapshot
        .hosts
        .iter()
        .flat_map(|h| &h.routes)
        .find(|r| r.id.starts_with("guancedb/query-node:"))
        .expect("example HTTPRoute must build into active snapshot");
    for key in [
        "query-v1:8080",
        "query-v2:8080",
        "query-v3:8080",
        "guancedb/query-v1:8080",
        "guancedb/query-v2:8080",
        "guancedb/query-v3:8080",
    ] {
        assert!(
            route.allowed_backends.contains_key(key),
            "missing expected allowed_backend key {key}"
        );
    }
    assert_eq!(route.allowed_backends.len(), 6);
    assert!(
        route.script.is_some(),
        "example RoutePolicy RGL must compile and attach to HTTPRoute"
    );
    assert!(
        route.plugin_config.is_some(),
        "example RoutePolicy params.json must parse and attach to HTTPRoute"
    );
    assert!(
        route
            .settings
            .experiment
            .mirror_guard
            .as_ref()
            .is_some_and(|g| g.replace_headers.len() == 1),
        "replaceHeaderFromSecret must resolve Secret/guancedb-readonly-sa"
    );
    assert!(
        !route.settings.script_policy.capabilities.allow_proxy,
        "example pilot manifest must lock allowProxy=false"
    );
}

// ===========================================================================
// P0-1: allowProxy=false blocks static RGL, runtime outcome, and declarative rules
// ===========================================================================
#[test]
fn prop_p0_allow_proxy_false_blocks_static_runtime_and_declarative() {
    let caps_no_proxy = ScriptCapabilities {
        allow_proxy: false,
        allow_mirror: true,
        ..Default::default()
    };
    let opts = CompileOptions {
        strict_null_check: true,
        allowed_backends: Some(BTreeSet::from(["v1:8080".into(), "v2:8080".into()])),
        capabilities: Some(caps_no_proxy.clone()),
    };
    // Static RGL compile MUST reject route.proxy when allowProxy=false.
    let err = compile_with_options(
        r#"function on_request() return route.proxy("v2:8080") end"#,
        &opts,
    )
    .expect_err("route.proxy must be rejected when allowProxy=false");
    assert!(
        format!("{err:#}").contains("allowProxy=false"),
        "unexpected error: {err:#}"
    );
    // Pass + add_mirror MUST remain allowed.
    compile_with_options(
        r#"function on_request() route.add_mirror("v2:8080") return route.pass() end"#,
        &opts,
    )
    .expect("pass + add_mirror must succeed under allowProxy=false");

    // Runtime capability gate MUST reject Decision::Proxy under allowProxy=false.
    let proxy_outcome = crate::script::RequestOutcome {
        decision: crate::script::Decision::Proxy("v2:8080".into()),
        edits: Default::default(),
        logs: vec![],
        dropped_logs: 0,
        trace_attrs: vec![],
        metrics: vec![],
        phase_ctx: None,
        mirrors: vec![],
        fuel_used: 0,
    };
    assert!(
        caps_no_proxy
            .validate_request_outcome(&proxy_outcome, |_| true)
            .is_err()
    );

    // Declarative params.json with `proxy` MUST be rejected under allowProxy=false, allowed when true.
    let decl_val = json!({
        "enabled": true,
        "rules": [{
            "name": "hijack",
            "mirror_bps": 10000,
            "proxy": "v2:8080"
        }]
    });
    let decl = crate::model::DeclarativeExperiment::from_params_value(&decl_val)
        .unwrap()
        .unwrap();
    assert!(
        decl.validate_against(&caps_no_proxy, |b| b == "v2:8080")
            .is_err()
    );
    assert!(
        decl.validate_against(&ScriptCapabilities::default(), |b| b == "v2:8080")
            .is_ok()
    );
}

// ===========================================================================
// P0-1 + P1-4 + P1-5 Live E2E: Anti-self-mirror, allowHeaders allowlist,
// method/path lock, x-rgnix-mirror-readonly, and warmup_until propagation
// ===========================================================================
#[tokio::test]
async fn e2e_p0_anti_self_mirror_and_p1_allowlist_method_path_readonly_warmup() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_capture_upstream() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log_bg = log.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let log_req = log_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    let mut acc = Vec::new();
                    loop {
                        match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf))
                            .await
                        {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => {
                                acc.extend_from_slice(&buf[..n]);
                                if acc.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    log_req
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&acc).into_owned());
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        (addr, log)
    }

    let (v1_addr, v1_log) = spawn_capture_upstream().await;
    let (v2_addr, v2_log) = spawn_capture_upstream().await;

    // Script mirrors BOTH v1:80 (same as primary -> must be skipped!) and v2:80.
    let compiler = Compiler::new().unwrap();
    let script = compiler
        .from_bytes(
            br#"function on_request()
                route.add_mirror("v1:80")
                route.add_mirror("v2:80")
                return route.pass()
            end"#,
            false,
        )
        .unwrap();

    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let listen_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    let mut b1 = Backend::new(
        vec![Endpoint {
            address: v1_addr,
            weight: 1,
        }],
        false,
        "v1".into(),
        "v1:80".into(),
    );
    b1.tags.variant = Some("baseline".into());
    let mut b2 = Backend::new(
        vec![Endpoint {
            address: v2_addr,
            weight: 1,
        }],
        false,
        "v2".into(),
        "v2:80".into(),
    );
    b2.tags.variant = Some("candidate-v2".into());
    snap.backends.insert("b-v1".into(), Arc::new(b1));
    snap.backends.insert("b-v2".into(), Arc::new(b2));
    let future_warmup = (chrono::Utc::now() + chrono::Duration::seconds(300)).timestamp();
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["q.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(Route {
            metrics: Default::default(),
            id: "guancedb/query-node".into(),
            namespace: Some("guancedb".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayPrefix("/".into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: Some(crate::gateway::Policy {
                    backends: vec![(Some("b-v1".into()), 100)],
                    ..Default::default()
                }),
                experiment: ExperimentPolicy {
                    experiment_id: Some("exp-p1".into()),
                    warmup_until_unix: Some(future_warmup),
                    mirror_guard: Some(crate::model::MirrorGuard {
                        allow_self_mirror: false,
                        allow_headers: vec!["content-type".into(), "x-workspace-uuid".into()],
                        allowed_methods: vec!["POST".into()],
                        allowed_path_prefixes: vec!["/api/v1/query".into()],
                        replace_headers: vec![("authorization".into(), "Bearer ro-sa".into())],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
            script: Some(script),
            plugin_config: None,
            allowed_backends: BTreeMap::from([
                ("v1:80".into(), "b-v1".into()),
                ("v2:80".into(), "b-v2".into()),
            ]),
        })],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(listen_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    async fn send_raw(addr: SocketAddr, req: &str) -> String {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp)).await;
        String::from_utf8_lossy(&resp).into_owned()
    }

    // 1. Allowed POST /api/v1/query with sensitive headers + spoofed x-rgnix headers.
    let r1 = send_raw(
        listen_addr,
        "POST /api/v1/query HTTP/1.1\r\nHost: q.test\r\nContent-Type: application/json\r\nX-Workspace-Uuid: ws-99\r\nCookie: session=topsecret\r\nX-Internal-Auth: root-key\r\nX-Rgnix-Warmup: false\r\nX-Rgnix-Mirror-ReadOnly: false\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 2. Disallowed method DELETE /api/v1/query -> must NOT mirror to V2.
    let r2 = send_raw(
        listen_addr,
        "DELETE /api/v1/query HTTP/1.1\r\nHost: q.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 200"));

    // 3. Disallowed path POST /api/v1/write -> must NOT mirror to V2.
    let r3 = send_raw(
        listen_addr,
        "POST /api/v1/write HTTP/1.1\r\nHost: q.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(r3.starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let v1_reqs = v1_log.lock().unwrap().clone();
    let v2_reqs = v2_log.lock().unwrap().clone();
    // V1 must see exactly the 3 primary requests (ZERO self-mirror!).
    assert_eq!(
        v1_reqs.len(),
        3,
        "self-mirror to primary V1 must be suppressed"
    );
    let v1_first_lower = v1_reqs[0].to_ascii_lowercase();
    assert!(
        v1_first_lower.contains("x-rgnix-warmup: true")
            && v1_first_lower.contains("rgnix.warmup=true"),
        "primary request during warmup window must carry X-Rgnix-Warmup: true and baggage: {}",
        v1_reqs[0]
    );
    assert!(
        !v1_first_lower.contains("x-rgnix-mirror-readonly:"),
        "spoofed x-rgnix-mirror-readonly must be stripped from primary: {}",
        v1_reqs[0]
    );

    // V2 must see ONLY 1 mirror (from POST /api/v1/query; DELETE and /api/v1/write blocked).
    assert_eq!(
        v2_reqs.len(),
        1,
        "only POST /api/v1/query may mirror; got {}",
        v2_reqs.len()
    );
    let v2_lower = v2_reqs[0].to_ascii_lowercase();
    assert!(
        v2_lower.contains("x-workspace-uuid: ws-99"),
        "allowlisted header must pass to mirror: {}",
        v2_reqs[0]
    );
    assert!(
        !v2_lower.contains("cookie:") && !v2_lower.contains("x-internal-auth:"),
        "non-allowlisted sensitive headers must be dropped from mirror: {}",
        v2_reqs[0]
    );
    assert!(
        v2_lower.contains("authorization: bearer ro-sa"),
        "readonly Secret replacement header must be applied: {}",
        v2_reqs[0]
    );
    assert!(
        v2_lower.contains("x-rgnix-mirror-readonly: true"),
        "mirror must inject x-rgnix-mirror-readonly: true: {}",
        v2_reqs[0]
    );
    assert!(
        v2_lower.contains("x-rgnix-warmup: true") && v2_lower.contains("rgnix.warmup=true"),
        "mirror must propagate warmup tag: {}",
        v2_reqs[0]
    );

    let _ = tx.send(true);
    let _ = srv.await;
}

// ===========================================================================
// P0-2 + P0-3 + P1-5: Replica-aware cluster budget scaling, RoutePolicy.status
// convergence/rollback surfacing, and RoutePolicy.experimentsDisabled override
// ===========================================================================
#[test]
fn prop_p0_replica_aware_budget_scaling_and_k8s_status_convergence_and_rollback() {
    use crate::gateway::{build, build::History, controller::Options, controller::Resources};

    let listeners = vec![Listener {
        address: "127.0.0.1:80".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }];
    let mut resources = Resources::default();
    resources.insert("GatewayClass".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "edge", "uid": "gc-1"}, "spec": {"controllerName": "rgnix.io/gateway-controller"}
    }))]);
    resources.insert("Gateway".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
        "spec": {"gatewayClassName": "edge", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}
    }))]);
    // 4 Ready Gateway replicas in publish_service EndpointSlice (+ 1 not-ready replica ignored).
    resources.upsert("EndpointSlice", dyn_obj(json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {"name": "edge-gw-ep", "namespace": "edge", "labels": {"kubernetes.io/service-name": "edge"}},
        "addressType": "IPv4", "ports": [{"port": 80}],
        "endpoints": [
            {"addresses": ["10.0.0.1"], "conditions": {"ready": true}, "targetRef": {"kind":"Pod","uid":"pod-1"}},
            {"addresses": ["10.0.0.2"], "conditions": {"ready": true}},
            {"addresses": ["10.0.0.3"], "conditions": {"ready": true}},
            {"addresses": ["10.0.0.4"], "conditions": {"ready": true}},
            {"addresses": ["10.0.0.5"], "conditions": {"ready": false}}
        ]
    })));
    resources.upsert("EndpointSlice", dyn_obj(json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {"name": "edge-gw-v6", "namespace": "edge", "labels": {"kubernetes.io/service-name": "edge"}},
        "addressType": "IPv6", "ports": [{"port": 80}],
        "endpoints": [
            {"addresses": ["fd00::1"], "conditions": {"ready": true}, "targetRef": {"kind":"Pod","uid":"pod-1"}},
            {"addresses": ["fd00::6"], "conditions": {"ready": true, "terminating": true}}
        ]
    })));
    for svc in ["v1", "v2"] {
        resources.upsert(
            "Service",
            dyn_obj(json!({
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": svc, "namespace": "app", "uid": format!("uid-svc-{svc}")},
                "spec": {"ports": [{"port": 8080}]}
            })),
        );
        resources.upsert("EndpointSlice", dyn_obj(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": format!("{svc}-ep"), "namespace": "app",
                "labels": {"kubernetes.io/service-name": svc},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": svc, "uid": format!("uid-svc-{svc}")}]},
            "addressType": "IPv4", "ports": [{"port": 8080}],
            "endpoints": [{"addresses": ["10.10.0.1"], "conditions": {"ready": true}}]
        })));
    }
    resources.upsert("HTTPRoute", dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
        "metadata": {"name": "api", "namespace": "app", "uid": "uid-rt-api"},
        "spec": {
            "parentRefs": [{"name": "edge", "namespace": "edge"}],
            "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                       "backendRefs": [{"name": "v1", "port": 8080, "weight": 80}, {"name": "v2", "port": 8080, "weight": 20}]}]
        }
    })));
    let exp = (chrono::Utc::now() + chrono::Duration::seconds(1800)).to_rfc3339();
    resources.upsert(
        "ConfigMap",
        dyn_obj(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "api-rgl", "namespace": "app", "uid": "uid-cm-rgl"},
            "data": {"route.rgl": "function on_request() return route.pass() end"}
        })),
    );
    resources.upsert(
        "ConfigMap",
        dyn_obj(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "api-params", "namespace": "app", "uid": "uid-cm-params"},
            "data": {"params.json": json!({"enabled": true, "expires_at": exp}).to_string()}
        })),
    );
    resources.upsert("RoutePolicy", dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
        "metadata": {"name": "api-policy", "namespace": "app", "uid": "uid-rp-api"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api"}],
            "traffic": {
                "revision": "rev-1",
                "maxExperimentTtl": "2h",
                "backends": [{"service": "v1:8080", "weight": 80}, {"service": "v2:8080", "weight": 20}],
                "rollback": {"fallback": "v1:8080", "minRequests": 2, "errorPercent": 50, "windowSeconds": 60},
                "mirrorGuard": {"maxQps": 100, "maxConcurrency": 20, "budgetScope": "cluster"}
            },
            "script": {
                "configMapRef": "api-rgl",
                "key": "route.rgl",
                "configRef": {"configMapRef": "api-params", "key": "params.json"}
            }
        }
    })));

    let options = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "rgnix-test".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
    let shared = Shared::for_test(RuntimeSnapshot::empty(listeners));
    let mut init_hist = History::default();
    init_hist.strict.insert("uid-rt-api".into());
    let (built, hist) = build::build(&resources, &options, &shared, init_hist);
    let route = built
        .snapshot
        .hosts
        .iter()
        .flat_map(|h| &h.routes)
        .find(|r| r.id.starts_with("app/api:"))
        .expect("route built");
    let guard = route
        .settings
        .experiment
        .mirror_guard
        .as_ref()
        .expect("mirrorGuard");
    // 100 / 4 = 25 QPS per replica; 20 / 4 = 5 concurrency per replica.
    assert_eq!(guard.max_qps, Some(25));
    assert_eq!(guard.max_concurrency, Some(5));

    // Four Pods share the budget, but only the local publication is confirmed.
    let mut updates = built.updates;
    assert!(
        updates
            .iter()
            .filter(|u| u.kind == "RoutePolicy")
            .all(|u| u.status.get("readyReplicas").is_none())
    );
    crate::gateway::status::record_publication(
        &mut updates,
        shared.fleet.confirmed_replicas("local", ""),
    );
    let rp_update = updates
        .iter()
        .find(|u| u.kind == "RoutePolicy")
        .expect("RoutePolicy status update");
    assert_eq!(rp_update.status["readyReplicas"], json!(1));
    assert_eq!(rp_update.status["rollbackActive"], json!(false));
    let digest = rp_update.status["observedScriptDigest"]
        .as_str()
        .expect("observedScriptDigest")
        .to_owned();
    assert!(
        crate::script::agent::check_policy_status_converged(&rp_update.status, &digest, 1).unwrap()
    );
    assert!(
        !crate::script::agent::check_policy_status_converged(&rp_update.status, &digest, 2)
            .unwrap()
    );

    // A successfully parsed target can have no matching listener. Another
    // Gateway watching the same namespace must not claim the policy either.
    for (parent, owned) in [
        (
            json!({"name":"edge", "namespace":"edge", "sectionName":"removed"}),
            true,
        ),
        (json!({"name":"other", "namespace":"edge"}), false),
    ] {
        let mut detached = resources.clone();
        let mut target = (**resources.find("HTTPRoute", "app", "api").unwrap()).clone();
        target.data["spec"]["parentRefs"] = json!([parent]);
        detached.upsert("HTTPRoute", Arc::new(target));
        let (mut candidate, _) = build::build(&detached, &options, &shared, hist.clone());
        crate::gateway::status::record_publication(&mut candidate.updates, 2);
        let policy = candidate.updates.iter().find(|u| u.kind == "RoutePolicy");
        assert_eq!(policy.is_some(), owned);
        if let Some(policy) = policy {
            assert!(
                !crate::script::agent::check_policy_status_converged(&policy.status, &digest, 1)
                    .unwrap()
            );
        }
    }

    // Trigger real auto-rollback on v2 and verify RoutePolicy.status surfaces it immediately.
    let rollout = route.rollout.as_ref().expect("rollout state");
    let v2_key = rollout.backends.get("v2:8080").unwrap();
    let (stage, epoch) = rollout.observation_window();
    let _ = rollout.completed_in_window(v2_key, true, Duration::from_millis(10), stage, epoch);
    assert!(rollout.completed_in_window(v2_key, true, Duration::from_millis(10), stage, epoch));

    let (built2, hist2) = build::build(&resources, &options, &shared, hist);
    let rp_update2 = built2
        .updates
        .iter()
        .find(|u| u.kind == "RoutePolicy")
        .expect("RoutePolicy status update after rollback");
    assert_eq!(rp_update2.status["rollbackActive"], json!(true));
    assert_eq!(
        rp_update2.status["rollbackReason"],
        json!("error threshold")
    );
    assert!(
        crate::script::agent::check_policy_status_converged(&rp_update2.status, &digest, 4)
            .is_err(),
        "wait_ready convergence must fail fast when auto-rollback triggers"
    );

    // RoutePolicy.spec.traffic.experimentsDisabled=true must override params.json enabled=true.
    resources.upsert("RoutePolicy", dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
        "metadata": {"name": "api-policy", "namespace": "app", "uid": "uid-rp-api"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api"}],
            "traffic": {
                "revision": "rev-1",
                "experimentsDisabled": true,
                "backends": [{"service": "v1:8080", "weight": 100}, {"service": "v2:8080", "weight": 0}]
            },
            "script": {
                "configMapRef": "api-rgl",
                "key": "route.rgl",
                "configRef": {"configMapRef": "api-params", "key": "params.json"}
            }
        }
    })));
    let (built3, _) = build::build(&resources, &options, &shared, hist2);
    let route3 = built3
        .snapshot
        .hosts
        .iter()
        .flat_map(|h| &h.routes)
        .find(|r| r.id.starts_with("app/api:"))
        .expect("route3 built");
    assert!(
        route3.settings.experiment.experiments_disabled,
        "RoutePolicy experimentsDisabled must override params.json enabled=true"
    );
}

// ===========================================================================
// P2-6 End-to-End: Scriptless declarative params.json without any route.rgl
// (Gateway build + live proxy + verify_rgl + MCP)
// ===========================================================================
#[tokio::test]
async fn e2e_p2_scriptless_declarative_params_without_rgl_end_to_end() {
    use crate::gateway::{build, build::History, controller::Options, controller::Resources};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let v1_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let v2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    async fn spawn_counter(counter: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let c = counter.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ =
                        tokio::time::timeout(Duration::from_millis(100), s.read(&mut buf)).await;
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        addr
    }
    let v1_addr = spawn_counter(v1_hits.clone()).await;
    let v2_addr = spawn_counter(v2_hits.clone()).await;

    let exp = (chrono::Utc::now() + chrono::Duration::seconds(1800)).to_rfc3339();
    let decl_params = json!({
        "enabled": true,
        "expires_at": exp,
        "experiment_id": "decl-exp-001",
        "rules": [{
            "name": "readonly-shadow",
            "match": {
                "methods": ["POST"],
                "path_prefix": "/api/v1/query",
                "json_eq": {"/query_type": "dql_readonly"}
            },
            "sampling": "request",
            "mirror_bps": 10000,
            "mirrors": ["query-v2:8080"],
            "require_healthy": true,
            "reason": "decl_readonly_shadow"
        }]
    });

    // 1. Verify full K8s Gateway build with NO route.rgl (only configRef -> params.json).
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let listen_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut resources = Resources::default();
    resources.insert("GatewayClass".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "edge", "uid": "gc-1"}, "spec": {"controllerName": "rgnix.io/gateway-controller"}
    }))]);
    resources.insert("Gateway".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
        "spec": {"gatewayClassName": "edge", "listeners": [{"name": "http", "protocol": "HTTP", "port": listen_addr.port(), "allowedRoutes": {"namespaces": {"from": "All"}}}]}
    }))]);
    for (name, addr) in [("query-v1", v1_addr), ("query-v2", v2_addr)] {
        resources.upsert("Service", dyn_obj(json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": name, "namespace": "guancedb", "uid": format!("uid-svc-{name}")},
            "spec": {"ports": [{"port": 8080, "targetPort": addr.port()}]}
        })));
        resources.upsert("EndpointSlice", dyn_obj(json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "metadata": {"name": format!("{name}-ep"), "namespace": "guancedb",
                "labels": {"kubernetes.io/service-name": name},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": name, "uid": format!("uid-svc-{name}")}]},
            "addressType": "IPv4", "ports": [{"port": addr.port()}],
            "endpoints": [{"addresses": ["127.0.0.1"], "conditions": {"ready": true}}]
        })));
    }
    resources.upsert(
        "HTTPRoute",
        dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "query-node", "namespace": "guancedb", "uid": "uid-rt-q"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                           "backendRefs": [
                               {"name": "query-v1", "port": 8080, "weight": 100},
                               {"name": "query-v2", "port": 8080, "weight": 0}
                           ]}]
            }
        })),
    );
    resources.upsert(
        "ConfigMap",
        dyn_obj(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "query-params", "namespace": "guancedb", "uid": "uid-cm-p"},
            "data": {"params.json": decl_params.to_string()}
        })),
    );
    resources.upsert(
        "SecurityPolicy",
        dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy",
            "metadata": {"name": "observe", "namespace": "guancedb", "uid": "uid-sp-q"},
            "spec": {"targetRefs": [{"kind": "HTTPRoute", "name": "query-node"}], "mode": "observe"}
        })),
    );
    resources.upsert("RoutePolicy", dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
        "metadata": {"name": "query-policy", "namespace": "guancedb", "uid": "uid-rp-q"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "query-node"}],
            "body": {"mode": "prefix", "maxSize": "32"},
            "traffic": {
                "revision": "rev-decl",
                "maxExperimentTtl": "2h",
                "backends": [{"service": "query-v1:8080", "weight": 100}, {"service": "query-v2:8080", "weight": 0}],
                "mirrorGuard": {"maxQps": 100, "maxConcurrency": 10}
            },
            "script": {
                "configRef": {"configMapRef": "query-params", "key": "params.json"},
                "capabilities": {"allowProxy": false, "allowMirror": true, "maxMirrorsPerRequest": 2}
            }
        }
    })));
    let options = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "rgnix-test".into(),
        http_port: listen_addr.port(),
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
    let mut initial = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    initial.reindex();
    let shared = Shared::for_test(initial);
    let (mut built, _) = build::build(&resources, &options, &shared, History::default());
    // Bind listener address to actual bound test socket.
    built.snapshot.listeners = vec![lcfg.clone()];
    for h in &mut built.snapshot.hosts {
        h.listener = listen_addr;
    }
    if let Some(gw) = built.snapshot.gateway.as_mut() {
        for l in &mut gw.listeners {
            l.address = listen_addr;
        }
    }
    built.snapshot.reindex();
    let route = built
        .snapshot
        .hosts
        .iter()
        .flat_map(|h| &h.routes)
        .find(|r| r.id.starts_with("guancedb/query-node:"))
        .expect("scriptless declarative route must build cleanly");
    assert!(
        route.script.is_none(),
        "scriptless declarative route needs zero Wasm script"
    );
    assert!(route.settings.experiment.declarative.is_some());
    assert!(
        route
            .settings
            .defense
            .as_ref()
            .is_some_and(|d| d.is_active())
    );
    assert!(route.allowed_backends.contains_key("query-v2:8080"));
    shared.publish(built.snapshot).unwrap();

    // 2. Drive live HTTP traffic through scriptless declarative route.
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(listen_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    for body in [
        r#"{"query_type":"dql_readonly"}"#,
        r#"{"query_type":"write"}"#,
        // The WAF can read this entire object, but the rule's 32-byte view is incomplete.
        r#"{"query_type":"dql_readonly","extra":true}"#,
    ] {
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: q.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut c = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp)).await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(v1_hits.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert_eq!(
        v2_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "only a complete matching json_eq request inside the rule's prefix should mirror to V2"
    );
    let _ = tx.send(true);
    let _ = srv.await;

    // 3. Verify scriptless declarative params via verify_rgl & MCP (with corpus diff + allowProxy=false).
    let contract = RouteContract {
        route: "guancedb/query-node".into(),
        namespace: "guancedb".into(),
        allowed_backends: vec![
            BackendContract {
                alias: "query-v1:8080".into(),
                backend_key: None,
                variant: None,
                version: None,
                commit: None,
                healthy: true,
            },
            BackendContract {
                alias: "query-v2:8080".into(),
                backend_key: None,
                variant: None,
                version: None,
                commit: None,
                healthy: true,
            },
        ],
        capabilities: ScriptCapabilities {
            allow_proxy: false,
            allow_mirror: true,
            max_mirrors_per_request: 2,
            ..Default::default()
        },
        body_mode: "full".into(),
        max_experiment_ttl_secs: Some(7200),
        ..Default::default()
    };
    let corpus = vec![
        crate::script::tools::TestRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            body: Some(r#"{"query_type":"dql_readonly"}"#.into()),
            body_complete: true,
            ..Default::default()
        },
        crate::script::tools::TestRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            body: Some(r#"{"query_type":"write"}"#.into()),
            body_complete: true,
            ..Default::default()
        },
    ];
    let rep = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(decl_params.clone()),
        contract: Some(contract.clone()),
        strict: true,
        tests: None,
        fuzz_cases: 50,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: Some(json!({"enabled": true, "rules": []})),
        corpus: Some(corpus),
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(rep.ok, "declarative verify failed: {:?}", rep.diagnostics);
    assert_eq!(rep.wasm_bytes, Some(0));
    assert_eq!(rep.fuzz.as_ref().unwrap().traps, 0);
    assert_eq!(rep.diff.as_ref().unwrap().changed, 1);

    // MCP rgnix_verify_rgl must accept omitted `source` with declarative `params.rules`.
    let mcp_req = json!({
        "jsonrpc": "2.0", "id": 99, "method": "tools/call",
        "params": {
            "name": "rgnix_verify_rgl",
            "arguments": {"params": decl_params, "contract": contract, "fuzz_cases": 20}
        }
    });
    let mcp_reply = crate::script::agent::handle_mcp_message(&mcp_req).unwrap();
    assert_eq!(mcp_reply["result"]["isError"], json!(false));
}

// ===========================================================================
// Red-Team Adversarial Security & Stability Regression Suite (R1-R7)
// ===========================================================================
#[tokio::test]
async fn adversarial_security_and_stability_r1_through_r7() {
    use crate::gateway::{build, build::History, controller::Options, controller::Resources};

    // R1: replaceHeaderFromSecret MUST reject framing, trace, and x-rgnix-* header overrides.
    for forbidden in [
        "host",
        "Content-Length",
        "Transfer-Encoding",
        "x-rgnix-variant",
        "x-rgnix-mirror-readonly",
        "baggage",
        "traceparent",
    ] {
        let mut res = Resources::default();
        res.upsert(
            "HTTPRoute",
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"name": "q", "namespace": "app", "uid": "rt-1"},
                "spec": {"rules": [{"backendRefs": [{"name": "v1", "port": 80}]}]}
            })),
        );
        res.upsert("RoutePolicy", dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
            "metadata": {"name": "rp-bad", "namespace": "app", "uid": "rp-1"},
            "spec": {
                "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "q"}],
                "traffic": {
                    "revision": "r1",
                    "backends": [{"service": "v1:80", "weight": 100}],
                    "mirrorGuard": {
                        "replaceHeaderFromSecret": {
                            "header": forbidden,
                            "secretRef": "ro-sa",
                            "key": "tok"
                        }
                    }
                }
            }
        })));
        let opts = Options {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec![],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "t".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
        };
        let mut updates = Vec::new();
        let _ = crate::gateway::route_policy::Policies::build(&res, &opts, &mut updates);
        let cond = &updates[0].status["ancestors"][0]["conditions"][0];
        assert_eq!(
            cond["status"],
            json!("False"),
            "replaceHeaderFromSecret must reject forbidden header {forbidden}"
        );
    }

    // R2: MirrorGuard.allows_request must block URL-rewrite and percent-encoded traversal bypasses.
    let guard = crate::model::MirrorGuard {
        allowed_methods: vec!["POST".into()],
        allowed_path_prefixes: vec!["/api/v1/query".into()],
        ..Default::default()
    };
    assert!(guard.allows_request("POST", "/api/v1/query", "/api/v1/query"));
    assert!(guard.allows_request("POST", "/api/v1/query/sub", "/api/v1/query/sub"));
    assert!(
        !guard.allows_request("POST", "/api/v1/query", "/api/v1/write"),
        "URL rewrite to disallowed path must block mirror"
    );
    assert!(
        !guard.allows_request("POST", "/api/v1/query", "/api/v1/query/%2e%2e/write"),
        "percent-encoded dot traversal must block mirror"
    );
    assert!(
        !guard.allows_request("POST", "/api/v1/query", "/api/v1/query/%2E%2E%2Fwrite"),
        "uppercase percent-encoded traversal must block mirror"
    );
    assert!(
        !guard.allows_request("POST", "/api/v1/query", "/api/v1/query/..\\write"),
        "backslash traversal must block mirror"
    );
    assert!(
        !guard.allows_request("POST", "/api/v1/query2", "/api/v1/query2"),
        "segment prefix boundary must hold"
    );

    // R3: DeclarativeExperiment strict bounds, duplicate mirrors, body.mode=off, and RGL+params co-check.
    assert!(
        crate::model::DeclarativeExperiment::from_params_value(&json!({
            "rules": [{"name": "ok", "reason": "bad\r\ninjected", "mirrors": ["v2:80"]}]
        }))
        .is_err()
    );
    assert!(
        crate::model::DeclarativeExperiment::from_params_value(&json!({
            "rules": [{"name": "dup", "mirrors": ["v2:80", "v2:80"]}]
        }))
        .is_err()
    );
    let base_contract = RouteContract {
        route: "app/q".into(),
        namespace: "app".into(),
        allowed_backends: vec![BackendContract {
            alias: "v2:80".into(),
            backend_key: None,
            variant: None,
            version: None,
            commit: None,
            healthy: true,
        }],
        body_mode: "off".into(),
        capabilities: ScriptCapabilities {
            allow_proxy: false,
            allow_mirror: true,
            ..Default::default()
        },
        ..Default::default()
    };
    // json_eq with body.mode=off MUST fail verify_rgl.
    let rep_body_off = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(json!({
            "rules": [{
                "name": "needs-body",
                "match": {"json_eq": {"/query_type": "dql_readonly"}},
                "mirrors": ["v2:80"]
            }]
        })),
        contract: Some(base_contract.clone()),
        strict: true,
        tests: None,
        fuzz_cases: 0,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(
        !rep_body_off.ok,
        "json_eq with body.mode=off must fail verify"
    );

    // Non-empty RGL source + params.json violating allowProxy=false MUST ALSO fail verify_rgl.
    let rep_co = verify_rgl(VerifyInput {
        source: "function on_request() return route.pass() end".into(),
        params: Some(json!({
            "rules": [{"name": "hijack", "proxy": "v2:80"}]
        })),
        contract: Some(base_contract),
        strict: true,
        tests: None,
        fuzz_cases: 0,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(
        !rep_co.ok,
        "invalid declarative rules in params.json must fail verify even with valid RGL source"
    );

    // R4: Conflicted RoutePolicy must NOT receive Converged/observedScriptDigest,
    // and check_policy_status_converged must fail fast on Accepted=False & reject prefix matches.
    let listeners = vec![Listener {
        address: "127.0.0.1:80".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }];
    let mut resources = Resources::default();
    resources.insert("GatewayClass".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
        "metadata": {"name": "edge", "uid": "gc-1"}, "spec": {"controllerName": "rgnix.io/gateway-controller"}
    }))]);
    resources.insert("Gateway".into(), vec![dyn_obj(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
        "metadata": {"name": "edge", "namespace": "edge", "uid": "gw-1"},
        "spec": {"gatewayClassName": "edge", "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]}
    }))]);
    resources.upsert(
        "Service",
        dyn_obj(json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": "v1", "namespace": "app", "uid": "uid-svc-v1"},
            "spec": {"ports": [{"port": 8080}]}
        })),
    );
    resources.upsert("EndpointSlice", dyn_obj(json!({
        "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {"name": "v1-ep", "namespace": "app", "labels": {"kubernetes.io/service-name": "v1"},
            "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "v1", "uid": "uid-svc-v1"}]},
        "addressType": "IPv4", "ports": [{"port": 8080}],
        "endpoints": [{"addresses": ["10.1.0.1"], "conditions": {"ready": true}}]
    })));
    resources.upsert(
        "HTTPRoute",
        dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "app", "uid": "uid-rt-api"},
            "spec": {
                "parentRefs": [{"name": "edge", "namespace": "edge"}],
                "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                           "backendRefs": [{"name": "v1", "port": 8080, "weight": 100}]}]
            }
        })),
    );
    resources.upsert(
        "ConfigMap",
        dyn_obj(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "p-win", "namespace": "app", "uid": "uid-cm-win"},
            "data": {"params.json": json!({"enabled": true, "rules": []}).to_string()}
        })),
    );
    resources.upsert("RoutePolicy", dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
        "metadata": {"name": "a-winner", "namespace": "app", "uid": "uid-rp-a", "creationTimestamp": "2026-01-01T00:00:00Z"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api"}],
            "script": {"configRef": {"configMapRef": "p-win", "key": "params.json"}}
        }
    })));
    resources.upsert("RoutePolicy", dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1", "kind": "RoutePolicy",
        "metadata": {"name": "b-loser", "namespace": "app", "uid": "uid-rp-b", "creationTimestamp": "2026-01-02T00:00:00Z"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api"}],
            "script": {"configRef": {"configMapRef": "p-win", "key": "params.json"}}
        }
    })));
    let opts = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "t".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };
    let shared = Shared::for_test(RuntimeSnapshot::empty(listeners));
    let (built, _) = build::build(&resources, &opts, &shared, History::default());
    let win_upd = built
        .updates
        .iter()
        .find(|u| u.kind == "RoutePolicy" && u.object.metadata.name.as_deref() == Some("a-winner"))
        .unwrap();
    let lose_upd = built
        .updates
        .iter()
        .find(|u| u.kind == "RoutePolicy" && u.object.metadata.name.as_deref() == Some("b-loser"))
        .unwrap();
    let digest = win_upd.status["observedScriptDigest"].as_str().unwrap();
    assert!(lose_upd.status.get("observedScriptDigest").is_none());
    assert!(
        crate::script::agent::check_policy_status_converged(&lose_upd.status, digest, 1).is_err(),
        "Conflicted RoutePolicy must fail fast in check_policy_status_converged"
    );
    assert!(crate::script::agent::check_policy_status_converged(&win_upd.status, "", 1).is_err());
    let cond_only = json!({
        "readyReplicas": 1,
        "ancestors": [{"conditions": [
            {"type": "Accepted", "status": "True"},
            {"type": "rgnix.io/Converged", "status": "True", "message": "digest=abcdef0123456789 replicas=1"}
        ]}]
    });
    assert!(
        !crate::script::agent::check_policy_status_converged(&cond_only, "abc", 1).unwrap(),
        "short prefix must not false-match digest token"
    );
    assert!(
        crate::script::agent::check_policy_status_converged(&cond_only, "abcdef0123456789", 1)
            .unwrap()
    );

    // R5: Invalid namespace rejected cleanly inside async runtime without nested-runtime panic.
    assert!(crate::script::agent::inspect_route_from_k8s("../bad", "api").is_err());
    assert!(crate::script::agent::wait_ready_from_k8s("../bad", "rp", "sha", 1, 1).is_err());

    // R6: MCP broken BufRead exits cleanly (zero spin loop), conflicting Content-Length,
    // >16 headers, and >4MiB single line all rejected cleanly without OOM or hang.
    struct FailingReader;
    impl std::io::Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe broken",
            ))
        }
    }
    impl std::io::BufRead for FailingReader {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "pipe broken",
            ))
        }
        fn consume(&mut self, _amt: usize) {}
    }
    let mut out_err = Vec::new();
    assert!(
        crate::script::agent::run_mcp_io(&mut FailingReader, &mut out_err).is_err(),
        "broken pipe must return Err immediately instead of spinning"
    );

    let mut payload = Vec::new();
    // 1. Conflicting Content-Length headers.
    payload.extend_from_slice(b"Content-Length: 10\r\nContent-Length: 20\r\n\r\n");
    // 2. Too many header lines (> 16).
    for _ in 0..18 {
        payload.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    payload.extend_from_slice(b"\r\n");
    // 3. Oversized > 4 MiB single line without OOM.
    payload.extend(std::iter::repeat_n(b'a', 4 * 1024 * 1024 + 64));
    payload.push(b'\n');
    // 4. Valid ping afterwards must still succeed!
    payload.extend_from_slice(br#"{"jsonrpc":"2.0","id":77,"method":"ping"}"#);
    payload.push(b'\n');
    let mut cursor = std::io::Cursor::new(payload);
    let mut out = Vec::new();
    crate::script::agent::run_mcp_io(&mut cursor, &mut out).unwrap();
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        lines
            .iter()
            .any(|m| m["id"] == 77 && m["result"] == json!({})),
        "MCP server must recover after conflicting CL, header flood, and >4MiB line: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .filter(|m| m["error"]["code"] == -32700)
            .count()
            >= 3
    );

    // R7: max_fuel_pct NaN/Inf/out-of-range rejected; already-expired expires_at loads cleanly on restart.
    for bad_pct in [f64::NAN, f64::INFINITY, -1.0, 150.0] {
        let rep = verify_rgl(VerifyInput {
            source: "function on_request() return route.pass() end".into(),
            params: None,
            contract: None,
            strict: true,
            tests: None,
            fuzz_cases: 0,
            max_fuel_pct: bad_pct,
            before_source: None,
            before_params: None,
            corpus: None,
            validate_admin_url: None,
            validate_token_file: None,
            validate_ca_file: None,
            validate_manifest_yaml: None,
        })
        .unwrap();
        assert!(!rep.ok, "bad max_fuel_pct {bad_pct} must fail verify");
    }
    let past_exp = (chrono::Utc::now() - chrono::Duration::seconds(3600)).to_rfc3339();
    assert!(
        ExperimentPolicy::validate_expires_at(&past_exp, Some(7200)).is_ok(),
        "already-expired expires_at must still load on pod restart without 503 bricking route"
    );
}

// ===========================================================================
// Red-Team Adversarial Security & Stability Regression Suite 2 (T1-T6)
// ===========================================================================
#[tokio::test]
async fn adversarial_security_and_stability_t1_through_t6() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // T1: Baggage starvation/eviction attack — 10 KiB client junk baggage MUST NOT evict
    // authoritative rgnix.* entries, and spoofed rgnix.* must remain stripped.
    let junk = format!(
        "rgnix.variant=evil,junk1={},junk2={},keep=yes",
        "x".repeat(5000),
        "y".repeat(5000)
    );
    let merged = crate::otlp::propagation::merge_baggage(
        Some(&junk),
        &[
            ("rgnix.traffic_type", "primary"),
            ("rgnix.variant", "baseline"),
            ("rgnix.exp_id", "exp-safe"),
        ],
    )
    .expect("merged baggage");
    assert!(merged.len() <= 8192, "baggage must stay within W3C 8 KiB");
    assert!(merged.contains("rgnix.traffic_type=primary"));
    assert!(merged.contains("rgnix.variant=baseline"));
    assert!(merged.contains("rgnix.exp_id=exp-safe"));
    assert!(!merged.contains("rgnix.variant=evil"));
    assert!(merged.contains("keep=yes"));

    // T2: Bit-for-bit unbiased cohort.bucket parity across Wasmtime, FastRequestPlan, and P2 declarative.
    let compiler = Compiler::new().unwrap();
    let bucket_rgl = r#"function on_request()
        local b = cohort.bucket(req.header_or("x-ws", "anon"), config.get_or("salt", "s1"), 10000)
        if b < 5000 then
            route.add_mirror("v2:80")
        end
        return route.pass()
    end"#;
    let wasm = compile_with_options(bucket_rgl, &CompileOptions::default()).unwrap();
    let compiled = compiler.from_bytes(&wasm, true).unwrap();
    let fast = crate::script::fast::FastRequestPlan::compile(bucket_rgl).unwrap();
    let cfg =
        Arc::new(PluginConfig::from_value(&json!({"salt": "parity-salt-2026"}), None).unwrap());
    let decl = crate::model::DeclarativeExperiment::from_params_value(&json!({
        "rules": [{
            "name": "cohort-parity",
            "sampling": "cohort",
            "cohort_header": "x-ws",
            "salt": "parity-salt-2026",
            "mirror_bps": 5000,
            "mirrors": ["v2:80"],
            "require_healthy": false
        }]
    }))
    .unwrap()
    .unwrap();
    for i in 0..200 {
        let ws = format!("workspace-tenant-{i}");
        let mut h = http::HeaderMap::new();
        h.insert("x-ws", ws.parse().unwrap());
        let req = Arc::new(RequestData {
            method: "GET".into(),
            path: "/".into(),
            headers: RequestHeaders::from_gateway(&h),
            ..Default::default()
        });
        let w_out = compiled
            .eval_request_fast(req.clone(), Some(cfg.clone()))
            .unwrap();
        let f_out = fast
            .eval_request_with_config(&req, Some(&cfg), None)
            .unwrap();
        let d_out = decl.evaluate(&req, |_| true, || 9999);
        assert_eq!(
            w_out.mirrors, f_out.mirrors,
            "Wasm vs Fast mismatch on {ws}"
        );
        assert_eq!(
            w_out.mirrors, d_out.mirrors,
            "Wasm vs Declarative cohort mismatch on {ws}"
        );
    }

    // T3: Admin URL scheme/userinfo rejection + YAML document bomb cap (> 256 docs).
    assert!(
        crate::script::agent::inspect_route_from_admin("file:///etc/passwd", None, None, "a/b")
            .is_err()
    );
    assert!(
        crate::script::agent::inspect_route_from_admin(
            "http://admin:secret@127.0.0.1:9443",
            None,
            None,
            "a/b"
        )
        .is_err()
    );
    let yaml_bomb = "---\nkind: ConfigMap\n".repeat(300);
    assert!(
        crate::script::agent::parse_k8s_yaml_docs(&yaml_bomb).is_err(),
        "YAML manifest with > 256 docs must be rejected"
    );

    // T4: Multi-RoutePolicy tie-breaking in inspect_route_from_yaml must pick oldest timestamp winner.
    let multi_rp_yaml = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api
  namespace: app
spec:
  rules:
    - backendRefs:
        - name: v1
          port: 8080
        - name: v2
          port: 8080
---
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata:
  name: z-newer-conflicted
  namespace: app
  creationTimestamp: "2026-02-01T00:00:00Z"
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: api
  script:
    config:
      enabled: true
    capabilities:
      allowProxy: true
---
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata:
  name: a-older-winner
  namespace: app
  creationTimestamp: "2026-01-01T00:00:00Z"
spec:
  targetRefs:
    - group: gateway.networking.k8s.io
      kind: HTTPRoute
      name: api
  script:
    config:
      enabled: true
    capabilities:
      allowProxy: false
"#;
    let inspected =
        crate::script::agent::inspect_route_from_yaml(multi_rp_yaml, Some("app/api")).unwrap();
    assert!(
        !inspected.capabilities.allow_proxy,
        "inspect_route_from_yaml must select oldest winning RoutePolicy (allowProxy=false), not conflicted newer one"
    );

    // T5 & T6: Live proxy — Auto-Rollback immediately bypasses RGL & clears stale Exp-Id/Warmup;
    // inbound X-Rgnix-Mirror: true prevents mirror loops.
    let v1_reqs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let v2_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v1_addr = l1.local_addr().unwrap();
    let v1_bg = v1_reqs.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l1.accept().await {
            let log = v1_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await
                {
                    log.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v2_addr = l2.local_addr().unwrap();
    let v2_bg = v2_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l2.accept().await {
            v2_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let script = compiler
        .from_bytes(
            br#"function on_request()
                req.set_header("x-script-ran", "yes")
                route.add_mirror("v2:80")
                return route.pass()
            end"#,
            false,
        )
        .unwrap();
    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let listen_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let rollouts = crate::rollout::Rollouts::default();
    let rpol = crate::rollout::Policy::parse(
        &json!({
            "revision": "rev-t5",
            "backends": [{"service": "v1:80", "weight": 80}, {"service": "v2:80", "weight": 20}],
            "rollback": {"fallback": "v1:80", "min_requests": 1, "error_percent": 50, "window_seconds": 60}
        })
        .to_string(),
    )
    .unwrap();
    let rollout_state = rollouts.get_for(
        "HTTPRoute",
        "app/t5",
        "uid-t5",
        rpol,
        BTreeMap::from([
            ("v1:80".into(), "b-v1".into()),
            ("v2:80".into(), "b-v2".into()),
        ]),
    );

    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    let mut b1 = Backend::new(
        vec![Endpoint {
            address: v1_addr,
            weight: 1,
        }],
        false,
        "v1".into(),
        "v1:80".into(),
    );
    b1.tags.variant = Some("baseline".into());
    let mut b2 = Backend::new(
        vec![Endpoint {
            address: v2_addr,
            weight: 1,
        }],
        false,
        "v2".into(),
        "v2:80".into(),
    );
    b2.tags.variant = Some("candidate-v2".into());
    snap.backends.insert("b-v1".into(), Arc::new(b1));
    snap.backends.insert("b-v2".into(), Arc::new(b2));
    let future_warmup = (chrono::Utc::now() + chrono::Duration::seconds(300)).timestamp();
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["t5.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(Route {
            metrics: Default::default(),
            id: "app/t5".into(),
            namespace: Some("app".into()),
            tenant: None,
            rollout: Some(rollout_state.clone()),
            matcher: PathMatch::GatewayPrefix("/".into()),
            action: Action::Unavailable,
            settings: Settings {
                gateway: Some(crate::gateway::Policy {
                    backends: vec![(Some("b-v1".into()), 100)],
                    ..Default::default()
                }),
                experiment: ExperimentPolicy {
                    experiment_id: Some("exp-t5".into()),
                    warmup_until_unix: Some(future_warmup),
                    ..Default::default()
                },
                ..Default::default()
            },
            script: Some(script),
            plugin_config: None,
            allowed_backends: BTreeMap::from([
                ("v1:80".into(), "b-v1".into()),
                ("v2:80".into(), "b-v2".into()),
            ]),
        })],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(listen_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // T6: Before rollback, inbound X-Rgnix-Mirror: true must skip mirroring (anti-loop).
    {
        let mut c = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
        c.write_all(
            b"GET / HTTP/1.1\r\nHost: t5.test\r\nX-Rgnix-Mirror: true\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut out)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Note: rollout might have routed this 1 request to v1 or v2; ensure no extra mirror loop fired!
    let hits_before_rb = v2_hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        hits_before_rb <= 1,
        "X-Rgnix-Mirror: true must prevent mirror fanout"
    );

    // T5: Trigger Auto-Rollback on rollout_state -> subsequent request MUST bypass script,
    // route to v1 fallback, send ZERO mirror to v2, and omit stale Exp-Id & Warmup!
    let (stage, epoch) = rollout_state.observation_window();
    assert!(rollout_state.completed_in_window(
        "b-v2",
        true,
        Duration::from_millis(5),
        stage,
        epoch
    ));
    v1_reqs.lock().unwrap().clear();
    {
        let mut c = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
        c.write_all(b"GET /after-rb HTTP/1.1\r\nHost: t5.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut out)).await;
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    }
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        v2_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before_rb,
        "after auto-rollback, zero traffic or mirrors may hit v2"
    );
    let post_rb = v1_reqs.lock().unwrap().clone();
    assert_eq!(post_rb.len(), 1);
    let lower = post_rb[0].to_ascii_lowercase();
    assert!(
        !lower.contains("x-script-ran:"),
        "RGL script must be bypassed after auto-rollback: {}",
        post_rb[0]
    );
    assert!(
        !lower.contains("x-rgnix-exp-id:") && !lower.contains("x-rgnix-warmup:"),
        "stale exp_id and warmup headers must not be injected after auto-rollback: {}",
        post_rb[0]
    );
    assert!(lower.contains("x-rgnix-traffic-type: primary"));
    assert!(lower.contains("x-rgnix-variant: baseline"));

    let _ = tx.send(true);
    let _ = srv.await;
}

/// Regression E1 + E2: When a pre-provisioned RoutePolicy attaches BOTH an RGL script
/// (`configMapRef`) and declarative `rules` inside `params.json` (`configRef`), declarative
/// `params.json` rules MUST take precedence at request time (zero Wasm execution), and
/// `RoutePolicy.status.observedParamsDigest` must match `decl.digest` returned by `verify_rgl`.
#[tokio::test]
async fn live_e1_e2_declarative_precedence_over_rgl_and_status_digest() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_backend(
        tag: &'static str,
    ) -> (
        SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reqs = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hits_c = hits.clone();
        let reqs_c = reqs.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let hits_c = hits_c.clone();
                let reqs_c = reqs_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        reqs_c
                            .lock()
                            .unwrap()
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        let body = format!("ok-{tag}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });
        (addr, hits, reqs)
    }

    let (v1_addr, _, v1_reqs) = spawn_backend("v1").await;
    let (v2_addr, v2_hits, _) = spawn_backend("v2").await;

    // RGL script marks X-Rgl-Ran: yes if it executes.
    let rgl = r#"
function on_request()
    req.set_header("x-rgl-ran", "yes")
    return route.pass()
end
"#;
    let compiled = Compiler::new()
        .unwrap()
        .from_bytes(rgl.as_bytes(), false)
        .unwrap();

    let params_val = json!({
        "enabled": true,
        "experiment_id": "exp-e1-e2",
        "rules": [{
            "name": "decl-shadow-v2",
            "match": { "methods": ["GET"], "path_prefix": "/api" },
            "sampling": "request",
            "mirror_bps": 10000,
            "mirrors": ["v2:80"],
            "require_healthy": true,
            "reason": "decl_wins"
        }]
    });
    let decl = crate::model::DeclarativeExperiment::from_params_value(&params_val)
        .unwrap()
        .unwrap();
    let decl_digest = decl.digest.clone();

    let verify_rep = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(params_val),
        contract: Some(RouteContract {
            route: "ns/r".into(),
            namespace: "ns".into(),
            allowed_backends: vec![
                BackendContract {
                    alias: "v1:80".into(),
                    backend_key: Some("b-v1".into()),
                    variant: Some("baseline".into()),
                    version: Some("v1".into()),
                    commit: None,
                    healthy: true,
                },
                BackendContract {
                    alias: "v2:80".into(),
                    backend_key: Some("b-v2".into()),
                    variant: Some("candidate-v2".into()),
                    version: Some("v2".into()),
                    commit: None,
                    healthy: true,
                },
            ],
            capabilities: ScriptCapabilities {
                allow_proxy: false,
                allow_mirror: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        strict: true,
        tests: None,
        fuzz_cases: 10,
        max_fuel_pct: 50.0,
        before_source: None,
        before_params: None,
        corpus: None,
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    assert!(verify_rep.ok);
    assert_eq!(verify_rep.sha256.as_deref(), Some(decl_digest.as_str()));
    assert!(
        crate::script::agent::check_policy_status_converged(
            &json!({
                "readyReplicas": 1,
                "observedScriptDigest": compiled.digest,
                "observedParamsDigest": decl_digest,
                "ancestors": [{"conditions": [{"type": "Accepted", "status": "True"}]}]
            }),
            &decl_digest,
            1
        )
        .unwrap()
    );

    let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sock.set_nonblocking(true).unwrap();
    let listen_addr = sock.local_addr().unwrap();
    let lcfg = Listener {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snap.ready = true;
    let mut b1 = Backend::new(
        vec![Endpoint {
            address: v1_addr,
            weight: 1,
        }],
        false,
        "v1".into(),
        "v1:80".into(),
    );
    b1.tags.variant = Some("baseline".into());
    b1.tags.version = Some("v1".into());
    let mut b2 = Backend::new(
        vec![Endpoint {
            address: v2_addr,
            weight: 1,
        }],
        false,
        "v2".into(),
        "v2:80".into(),
    );
    b2.tags.variant = Some("candidate-v2".into());
    b2.tags.version = Some("v2".into());
    snap.backends.insert("b-v1".into(), Arc::new(b1));
    snap.backends.insert("b-v2".into(), Arc::new(b2));
    let settings = Settings {
        gateway: Some(crate::gateway::Policy {
            backends: vec![(Some("b-v1".into()), 100), (Some("b-v2".into()), 0)],
            ..Default::default()
        }),
        experiment: ExperimentPolicy {
            experiment_id: Some("exp-e1-e2".into()),
            declarative: Some(Arc::new(decl)),
            ..Default::default()
        },
        ..Default::default()
    };
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["e1.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(Route {
            metrics: Default::default(),
            id: "r-e1".into(),
            namespace: Some("ns".into()),
            matcher: PathMatch::GatewayPrefix("/api".into()),
            action: Action::Proxy {
                backend: "b-v1".into(),
                uri: None,
            },
            settings,
            script: Some(compiled),
            tenant: None,
            rollout: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([
                ("v1:80".into(), "b-v1".into()),
                ("v2:80".into(), "b-v2".into()),
            ]),
        })],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, lcfg, sock);
    let srv = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(rx).await;
    });
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(listen_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let mut c = tokio::net::TcpStream::connect(listen_addr).await.unwrap();
    c.write_all(b"GET /api/test HTTP/1.1\r\nHost: e1.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut out)).await;
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    for _ in 0..40 {
        if v2_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        v2_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "declarative rule must mirror to v2 even when route.script is also attached"
    );
    let captured = v1_reqs.lock().unwrap().join("\n").to_ascii_lowercase();
    assert!(
        !captured.contains("x-rgl-ran:"),
        "RGL script must not execute when declarative params.json rules are active: {captured}"
    );

    let _ = tx.send(true);
    let _ = srv.await;
}
