use super::{
    CompileOptions, Compiler, Decision, PluginConfig, RequestData, RequestHeaders,
    agent::{
        VerifyInput, handle_mcp_message, inspect_route_from_yaml, parse_corpus_bytes, verify_rgl,
    },
    compile_with_options, extract_diagnostic,
};
use crate::model::{
    Action, ExperimentPolicy, MirrorGuard, PathMatch, Route, RuntimeSnapshot, ScriptCapabilities,
    ScriptErrorMode, ScriptPolicy, Settings,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn future_rfc3339(secs: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(secs)).to_rfc3339()
}

#[test]
fn iter1_baggage_merge_strips_spoofed_rgnix_and_preserves_user_baggage() {
    let merged = crate::otlp::propagation::merge_baggage(
        Some("user=42, rgnix.variant=spoofed, rgnix.exp_id=evil, trace_tier=gold"),
        &[
            ("rgnix.traffic_type", "primary"),
            ("rgnix.variant", "query-v1"),
            ("rgnix.exp_id", "exp-001"),
        ],
    )
    .expect("non-empty baggage");
    for present in [
        "user=42",
        "trace_tier=gold",
        "rgnix.traffic_type=primary",
        "rgnix.variant=query-v1",
        "rgnix.exp_id=exp-001",
    ] {
        assert!(merged.contains(present), "missing {present} in {merged}");
    }
    assert!(!merged.contains("spoofed") && !merged.contains("evil"));
}

#[test]
fn iter2_rollout_expires_at_reverts_enforce_and_select_to_fallback() -> Result<()> {
    let policy = crate::rollout::Policy::parse(
        &json!({
            "revision": "exp-expired",
            "backends": [{"service": "query-v1:8080", "weight": 0}, {"service": "query-v2:8080", "weight": 100}],
            "mirrors": [
                {"service": "query-v2:8080", "percent": 50, "max_body_bytes": 65536, "timeout_ms": 1000},
                {"service": "query-v3:8080", "percent": 50, "max_body_bytes": 65536, "timeout_ms": 1000}
            ],
            "rollback": {"fallback": "query-v1:8080", "min_requests": 10, "error_percent": 5, "window_seconds": 60},
            "expires_at": "2020-01-01T00:00:00Z",
            "force_trace_sample": true
        })
        .to_string(),
    )?;
    assert_eq!(policy.all_mirrors().len(), 2);
    let backends = BTreeMap::from([
        ("query-v1:8080".into(), "b-v1".into()),
        ("query-v2:8080".into(), "b-v2".into()),
        ("query-v3:8080".into(), "b-v3".into()),
    ]);
    let state = crate::rollout::Rollouts::default().get_for(
        "HTTPRoute",
        "guancedb/query-node",
        "uid-1",
        policy,
        backends,
    );
    assert!(state.is_expired());
    assert_eq!(state.enforce("b-v2".into()), "b-v1");
    assert_eq!(state.select(&RequestData::default()), "b-v1");
    Ok(())
}

#[test]
fn iter3_rgl_builtins_strict_null_safety_and_capability_guards() -> Result<()> {
    let src = r#"
function on_request()
    if not req.body_complete() then return route.pass() end
    if req.json_string_or("/query_type", "") ~= "dql_readonly" then return route.pass() end
    local ws = req.header_or("x-workspace-uuid", "anon")
    local bucket = cohort.bucket(ws, config.get_or("salt", "exp001"), 10000)
    if req.arg_or("mode", "default") == "force" or bucket < config.int("mirror_bps", 500) then
        if backend.healthy("query-v2:8080") then route.add_mirror("query-v2:8080") end
        if backend.healthy("query-v3:8080") then route.add_mirror("query-v3:8080") end
        exp.set_reason("dql_readonly_shadow")
    end
    return route.pass()
end
"#;
    let opts = CompileOptions {
        strict_null_check: true,
        allowed_backends: Some(BTreeSet::from([
            "query-v1:8080".into(),
            "query-v2:8080".into(),
            "query-v3:8080".into(),
        ])),
        capabilities: Some(ScriptCapabilities {
            allow_reply: false,
            allow_path_rewrite: false,
            allow_mirror: true,
            max_mirrors_per_request: 2,
            protected_headers: vec!["authorization".into()],
            ..Default::default()
        }),
    };
    let script = Compiler::new()?.from_bytes(&compile_with_options(src, &opts)?, true)?;
    let cfg = Arc::new(PluginConfig::from_value(
        &json!({"salt": "exp001", "mirror_bps": 10000}),
        None,
    )?);
    let req = Arc::new(RequestData {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: "mode=force".into(),
        headers: RequestHeaders::from(BTreeMap::from([(
            "x-workspace-uuid".into(),
            "ws-123".into(),
        )])),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"dql_readonly"}"#),
            complete: true,
        }),
        backend_health: BTreeMap::from([
            ("query-v2:8080".into(), true),
            ("query-v3:8080".into(), false),
        ]),
        ..Default::default()
    });
    let outcome = script.eval_request_fast(req, Some(cfg))?;
    assert_eq!(outcome.decision, Decision::Pass);
    assert_eq!(outcome.mirrors, vec!["query-v2:8080"]);
    assert!(outcome.fuel_used > 0 && outcome.fuel_used < 20_000);
    assert!(
        outcome
            .trace_attrs
            .iter()
            .any(|(k, v)| k == "rgnix.plugin.reason" && v == "dql_readonly_shadow")
    );

    // Narrowing OK cases
    for good in [
        "function on_request()\n local h = req.header(\"x\")\n if h == nil then return route.pass() end\n if str.starts_with(h, \"vip\") then return route.proxy(\"query-v1:8080\") end\n return route.pass()\nend",
        "function on_request()\n local h = req.header(\"x\")\n if h ~= nil and str.starts_with(h, \"vip\") then return route.proxy(\"query-v1:8080\") end\n return route.pass()\nend",
    ] {
        assert!(compile_with_options(good, &opts).is_ok());
    }
    // Static rejection matrix
    for (bad, code) in [
        (
            "function on_request()\n local h = req.header(\"x\")\n if str.starts_with(h, \"a\") then return route.pass() end\n return route.pass()\nend",
            "RGL_NULLABLE_USE",
        ),
        (
            "function on_request() return route.proxy(\"typo:8080\") end",
            "RGL_UNKNOWN_BACKEND",
        ),
        (
            "function on_request() return resp.reply(403, \"no\") end",
            "RGL_CAPABILITY_FORBIDDEN",
        ),
        (
            "function on_request() req.set_header(\"x-rgnix-variant\", \"s\") return route.pass() end",
            "RGL_PROTECTED_HEADER",
        ),
        (
            "function on_request() if str.regex_match(req.path(), \"[bad\") then return route.pass() end return route.pass() end",
            "RGL_INVALID_REGEX",
        ),
    ] {
        assert_eq!(
            extract_diagnostic(&compile_with_options(bad, &opts).unwrap_err()).error_code,
            code
        );
    }
    Ok(())
}

type CapturedRequests = Arc<Mutex<Vec<(BTreeMap<String, String>, String)>>>;

async fn spawn_capture_server(body_reply: &'static str) -> (SocketAddr, CapturedRequests) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = cap_clone.clone();
            tokio::spawn(async move {
                let (mut buf, mut tmp, mut end, mut clen) = (Vec::new(), [0u8; 4096], None, 0usize);
                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if end.is_none()
                        && let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        end = Some(p + 4);
                        for line in String::from_utf8_lossy(&buf[..p]).lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                clen = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if end.is_some_and(|e| buf.len() >= e + clen) {
                        break;
                    }
                }
                if let Some(e) = end {
                    let mut hdrs = BTreeMap::new();
                    for line in String::from_utf8_lossy(&buf[..e - 4]).lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[e..buf.len().min(e + clen)]).into();
                    cap.lock().unwrap().push((hdrs, body));
                }
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_reply}",
                            body_reply.len()
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (addr, captured)
}

async fn send_raw_http(addr: SocketAddr, raw: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

fn tagged_backend(
    addr: SocketAddr,
    name: &str,
    variant: &str,
    ver: &str,
    sha: &str,
) -> Arc<crate::backend::Backend> {
    let mut b = crate::backend::Backend::new(
        vec![crate::model::Endpoint {
            address: addr,
            weight: 1,
        }],
        false,
        name.into(),
        format!("{name}:8080"),
    );
    b.tags = crate::backend::BackendTags {
        variant: Some(variant.into()),
        version: Some(ver.into()),
        commit: Some(sha.into()),
    };
    Arc::new(b)
}

#[tokio::test]
async fn iter1_iter2_iter3_live_proxy_staining_multi_mirror_fail_open_and_bypass() -> Result<()> {
    let (v1_addr, v1_cap) = spawn_capture_server("v1-ok").await;
    let (v2_addr, v2_cap) = spawn_capture_server("v2-ok").await;
    let (v3_addr, v3_cap) = spawn_capture_server("v3-ok").await;
    let compiler = Compiler::new()?;
    let mirror_script = compiler.from_bytes(
        br#"function on_request()
            if req.json_string_or("/query_type", "") == "dql_readonly" then
                if backend.healthy("query-v2:8080") then route.add_mirror("query-v2:8080") end
                if backend.healthy("query-v3:8080") then route.add_mirror("query-v3:8080") end
                exp.set_reason("dql_readonly_shadow")
            end
            return route.pass()
        end"#,
        false,
    )?;
    let trap_script = compiler.from_bytes(
        b"function on_request() local x = 1 / 0 return route.pass() end",
        false,
    )?;
    let reply_script = compiler.from_bytes(
        b"function on_request() return resp.reply(403, \"no\") end",
        false,
    )?;

    let std_sock = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_sock.set_nonblocking(true)?;
    let proxy_addr = std_sock.local_addr()?;
    let allowed = BTreeMap::from([
        ("query-v1:8080".into(), "b-v1".into()),
        ("query-v2:8080".into(), "b-v2".into()),
        ("query-v3:8080".into(), "b-v3".into()),
    ]);
    let gw = || {
        Some(crate::gateway::Policy {
            backends: vec![(Some("b-v1".into()), 100)],
            ..Default::default()
        })
    };
    let mk_route = |id: &str, path: &str, settings: Settings, script, plugin_config| {
        Arc::new(Route {
            metrics: Default::default(),
            id: id.into(),
            namespace: Some("guancedb".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayPrefix(path.into()),
            action: Action::Unavailable,
            settings,
            script,
            plugin_config,
            allowed_backends: allowed.clone(),
        })
    };
    let listener_cfg = crate::model::Listener {
        address: proxy_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends.insert(
        "b-v1".into(),
        tagged_backend(v1_addr, "query-v1", "baseline-v1", "v1.59.1", "4f38c28"),
    );
    snap.backends.insert(
        "b-v2".into(),
        tagged_backend(v2_addr, "query-v2", "candidate-v2", "v1.59.2", "a82b37f"),
    );
    snap.backends.insert(
        "b-v3".into(),
        tagged_backend(v3_addr, "query-v3", "candidate-v3", "v1.59.3", "9c12e4b"),
    );
    snap.hosts.push(crate::model::VirtualHost {
        listener: proxy_addr,
        names: vec!["query.test".into()],
        default: true,
        ingress: false,
        routes: vec![
            mk_route(
                "guancedb/plain-stain",
                "/plain",
                Settings {
                    gateway: gw(),
                    experiment: ExperimentPolicy {
                        experiment_id: Some("exp-stain-001".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                None,
                None,
            ),
            mk_route(
                "guancedb/mirror",
                "/api/v1/query",
                Settings {
                    gateway: gw(),
                    body_policy: crate::body::BodyPolicy {
                        inspection: crate::body::Inspection::Full(64 * 1024),
                        timeout: std::time::Duration::from_secs(5),
                    },
                    experiment: ExperimentPolicy {
                        experiment_id: Some("exp-mirror-001".into()),
                        force_trace_sample: true,
                        mirror_guard: Some(MirrorGuard {
                            max_qps: Some(100),
                            max_concurrency: Some(10),
                            max_body_bytes: 64 * 1024,
                            timeout_ms: 5000,
                            new_trace_id: false,
                            strip_headers: vec!["cookie".into(), "authorization".into()],
                            replace_headers: vec![(
                                "authorization".into(),
                                "Bearer readonly-sa".into(),
                            )],
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(mirror_script),
                None,
            ),
            mk_route(
                "guancedb/failopen",
                "/failopen",
                Settings {
                    gateway: gw(),
                    script_policy: ScriptPolicy {
                        on_error: ScriptErrorMode::FailOpen,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some(trap_script),
                None,
            ),
            mk_route(
                "guancedb/bypass",
                "/bypass",
                Settings {
                    gateway: gw(),
                    ..Default::default()
                },
                Some(reply_script),
                Some(Arc::new(PluginConfig::from_value(
                    &json!({"enabled": false}),
                    None,
                )?)),
            ),
        ],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = crate::runtime::Shared::for_test(snap);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let listener =
        crate::proxy::hyper::Listener::for_test_bound(shared.clone(), listener_cfg, std_sock);
    let server = tokio::spawn(async move {
        use crate::runtime::BackgroundService;
        listener.start(shutdown_rx).await;
    });
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(proxy_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // 1. Zero-RGL staining + anti-spoofing
    let resp = send_raw_http(proxy_addr, "GET /plain HTTP/1.1\r\nHost: query.test\r\nX-Rgnix-Variant: spoofed\r\nX-Rgnix-Traffic-Type: shadow\r\nBaggage: rgnix.variant=evil,tenant=t1\r\nConnection: close\r\n\r\n").await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    {
        let caps = v1_cap.lock().unwrap();
        let (h, _) = caps.last().unwrap();
        assert_eq!(
            h.get("x-rgnix-traffic-type").map(String::as_str),
            Some("primary")
        );
        assert_eq!(
            h.get("x-rgnix-variant").map(String::as_str),
            Some("baseline-v1")
        );
        assert_eq!(
            h.get("x-rgnix-service-version").map(String::as_str),
            Some("v1.59.1")
        );
        assert_eq!(
            h.get("x-rgnix-exp-id").map(String::as_str),
            Some("exp-stain-001")
        );
        let bag = h.get("baggage").map(String::as_str).unwrap_or("");
        assert!(
            bag.contains("tenant=t1")
                && !bag.contains("evil")
                && bag.contains("rgnix.variant=baseline-v1")
        );
    }

    // 2. Multi-candidate mirror + shared pair_id + scrubbing + forceTraceSample (even with no OTLP exporter!)
    let body = r#"{"query_type":"dql_readonly"}"#;
    let raw = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: query.test\r\nContent-Length: {}\r\nAuthorization: Bearer user-secret\r\nCookie: sid=secret\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert!(
        send_raw_http(proxy_addr, &raw)
            .await
            .starts_with("HTTP/1.1 200 OK")
    );
    for _ in 0..50 {
        if !v2_cap.lock().unwrap().is_empty() && !v3_cap.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let pair_id = {
        let caps = v1_cap.lock().unwrap();
        let (h, b) = caps.last().unwrap();
        assert_eq!(b, body);
        assert_eq!(
            h.get("authorization").map(String::as_str),
            Some("Bearer user-secret")
        );
        assert!(
            h.get("traceparent").is_some_and(|tp| tp.ends_with("-01")),
            "primary traceparent must be force-sampled: {:?}",
            h.get("traceparent")
        );
        h["x-rgnix-pair-id"].clone()
    };
    for (cap, variant, ver) in [
        (&v2_cap, "candidate-v2", "v1.59.2"),
        (&v3_cap, "candidate-v3", "v1.59.3"),
    ] {
        let caps = cap.lock().unwrap();
        assert_eq!(caps.len(), 1);
        let (h, b) = &caps[0];
        assert_eq!(b, body);
        assert_eq!(h.get("x-rgnix-mirror").map(String::as_str), Some("true"));
        assert_eq!(
            h.get("x-rgnix-traffic-type").map(String::as_str),
            Some("shadow")
        );
        assert_eq!(h.get("x-rgnix-variant").map(String::as_str), Some(variant));
        assert_eq!(
            h.get("x-rgnix-service-version").map(String::as_str),
            Some(ver)
        );
        assert_eq!(
            h.get("x-rgnix-pair-id").map(String::as_str),
            Some(pair_id.as_str())
        );
        assert!(!h.contains_key("cookie"));
        assert_eq!(
            h.get("authorization").map(String::as_str),
            Some("Bearer readonly-sa")
        );
        assert!(h.get("traceparent").is_some_and(|tp| tp.ends_with("-01")));
    }

    // 3. failOpen & 4. enabled=false bypass
    assert!(
        send_raw_http(
            proxy_addr,
            "GET /failopen HTTP/1.1\r\nHost: query.test\r\nConnection: close\r\n\r\n"
        )
        .await
        .starts_with("HTTP/1.1 200 OK")
    );
    assert_eq!(
        shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&["guancedb/failopen", "fail_open"])
            .get(),
        1
    );
    assert!(
        send_raw_http(
            proxy_addr,
            "GET /bypass HTTP/1.1\r\nHost: query.test\r\nConnection: close\r\n\r\n"
        )
        .await
        .starts_with("HTTP/1.1 200 OK")
    );
    assert_eq!(
        shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&["guancedb/bypass", "bypassed"])
            .get(),
        1
    );

    let _ = shutdown_tx.send(true);
    let _ = server.await;
    Ok(())
}

#[test]
fn iter4_inspect_verify_fuzz_corpus_diff_and_mcp_protocol() -> Result<()> {
    let exp = future_rfc3339(3600);
    let manifest = format!(
        r#"
apiVersion: v1
kind: Service
metadata: {{ name: query-v1, namespace: guancedb, labels: {{ app.kubernetes.io/version: v1.59.1, rgnix.io/variant: baseline, rgnix.io/git-sha: 4f38c28 }} }}
spec: {{ ports: [{{ port: 8080 }}] }}
---
apiVersion: v1
kind: Service
metadata: {{ name: query-v2, namespace: guancedb, labels: {{ app.kubernetes.io/version: v1.59.2, rgnix.io/variant: candidate-v2 }} }}
spec: {{ ports: [{{ port: 8080 }}] }}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{ name: query-node, namespace: guancedb }}
spec: {{ rules: [{{ backendRefs: [{{ name: query-v1, port: 8080, weight: 100 }}, {{ name: query-v2, port: 8080, weight: 0 }}] }}] }}
---
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata: {{ name: query-node-policy, namespace: guancedb }}
spec:
  targetRefs: [{{ group: gateway.networking.k8s.io, kind: HTTPRoute, name: query-node }}]
  body: {{ mode: full, maxSize: 256k }}
  traffic: {{ revision: exp-001, maxExperimentTtl: 2h, backends: [{{ service: "query-v1:8080", weight: 100 }}, {{ service: "query-v2:8080", weight: 0 }}] }}
  script:
    configMapRef: query-scheduler-rgl
    key: route.rgl
    configRef: {{ configMapRef: query-scheduler-rgl, key: params.json }}
    strictNullCheck: true
    onError: failOpen
    capabilities: {{ allowReply: false, allowPathRewrite: false, allowMirror: true, maxMirrorsPerRequest: 2, protectedHeaders: ["authorization", "cookie"] }}
    fuel: 100000
---
apiVersion: v1
kind: ConfigMap
metadata: {{ name: query-scheduler-rgl, namespace: guancedb }}
data:
  params.json: '{{"enabled": true, "mode": "shadow", "mirror_bps": 10000, "expires_at": "{exp}"}}'
  route.rgl: |
    function on_request()
        if not req.body_complete() then return route.pass() end
        if req.json_string_or("/query_type", "") == "dql_readonly" then
            if backend.healthy("query-v2:8080") then route.add_mirror("query-v2:8080") end
        end
        return route.pass()
    end
"#
    );

    let contract = inspect_route_from_yaml(&manifest, Some("guancedb/query-node"))?;
    assert_eq!(contract.route, "guancedb/query-node");
    assert_eq!(contract.allowed_backends.len(), 2);
    assert_eq!(
        contract.allowed_backends[0].version.as_deref(),
        Some("v1.59.1")
    );
    assert_eq!(
        contract.allowed_backends[1].variant.as_deref(),
        Some("candidate-v2")
    );
    assert!(contract.strict_null_check && !contract.capabilities.allow_reply);
    assert!(
        contract
            .rgl_builtins
            .iter()
            .any(|b| b.name == "route.add_mirror")
    );

    let corpus = parse_corpus_bytes(
        br#"{"method":"POST","path":"/api/v1/query","body":"{\"query_type\":\"dql_readonly\"}"}
{"method":"POST","path":"/api/v1/query","body":"{\"query_type\":\"write\"}"}"#,
    )?;
    let report = verify_rgl(VerifyInput {
        source: contract.current_script.clone().unwrap(),
        params: contract.current_params.clone(),
        contract: Some(contract.clone()),
        strict: true,
        tests: None,
        fuzz_cases: 100,
        max_fuel_pct: 50.0,
        before_source: Some("function on_request() return route.pass() end".into()),
        before_params: None,
        corpus: Some(corpus),
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })?;
    assert!(report.ok, "verify failed: {report:?}");
    let fuzz = report.fuzz.as_ref().unwrap();
    assert_eq!(
        (fuzz.cases, fuzz.traps, fuzz.capability_violations),
        (100, 0, 0)
    );
    let diff = report.diff.as_ref().unwrap();
    assert_eq!((diff.total, diff.changed), (2, 1));
    assert_eq!(
        diff.transitions.get("pass -> pass+mirror(query-v2:8080)"),
        Some(&1)
    );

    // MCP JSON-RPC tests
    assert_eq!(
        handle_mcp_message(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
            .unwrap()["result"]["serverInfo"]["name"],
        "rgnix-mcp"
    );
    let list_msg =
        handle_mcp_message(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
    let tools: Vec<&str> = list_msg["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tools,
        vec![
            "rgnix_inspect_route",
            "rgnix_verify_rgl",
            "rgnix_wait_ready",
            "rgnix_defense_inspect",
            "rgnix_defense_verify",
            "rgnix_defense_wait",
            "rgnix_defense_taint_list",
            "rgnix_defense_events"
        ]
    );
    let inspected = handle_mcp_message(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rgnix_inspect_route","arguments":{"route":"guancedb/query-node","manifest_yaml":manifest}}})).unwrap();
    assert_eq!(inspected["result"]["isError"], false);
    let parsed: Value =
        serde_json::from_str(inspected["result"]["content"][0]["text"].as_str().unwrap())?;
    let bad = handle_mcp_message(&json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"rgnix_verify_rgl","arguments":{"source":"function on_request()\n local h = req.header(\"x\")\n if str.starts_with(h, \"a\") then return route.pass() end\n return route.pass()\nend","contract":parsed,"strict":true}}})).unwrap();
    assert_eq!(bad["result"]["isError"], true);
    let bad_report: Value =
        serde_json::from_str(bad["result"]["content"][0]["text"].as_str().unwrap())?;
    assert!(
        bad_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["error_code"] == "RGL_NULLABLE_USE")
    );
    Ok(())
}
