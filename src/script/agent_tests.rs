use super::{
    CompileOptions, Compiler, Decision, PluginConfig, RequestData, RequestHeaders,
    agent::{
        VerifyInput, handle_mcp_message, inspect_route_from_yaml, parse_corpus_bytes, verify_rgl,
    },
    compile_with_options, extract_diagnostic,
};
use crate::model::{
    Action, ExperimentPolicy, MirrorGuard, PathMatch, Route, ScriptCapabilities, ScriptErrorMode,
    ScriptPolicy, Settings,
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
        "observability/query-node",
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
                    .write_all(http_reply("200 OK", "", body_reply).as_bytes())
                    .await;
            });
        }
    });
    (addr, captured)
}

use crate::prop_tests::agent_gateway_invariants::{
    TestProxy, gw_single_backend, http_reply, send_raw_http,
};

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

    let allowed = BTreeMap::from([
        ("query-v1:8080".into(), "b-v1".into()),
        ("query-v2:8080".into(), "b-v2".into()),
        ("query-v3:8080".into(), "b-v3".into()),
    ]);
    let mk_route = |id: &str, path: &str, settings: Settings, script, plugin_config| {
        Arc::new(Route {
            metrics: Default::default(),
            id: id.into(),
            namespace: Some("observability".into()),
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
    let proxy = TestProxy::start_host(
        "query.test",
        vec![
            (
                "b-v1",
                tagged_backend(v1_addr, "query-v1", "baseline-v1", "v1.59.1", "4f38c28"),
            ),
            (
                "b-v2",
                tagged_backend(v2_addr, "query-v2", "candidate-v2", "v1.59.2", "a82b37f"),
            ),
            (
                "b-v3",
                tagged_backend(v3_addr, "query-v3", "candidate-v3", "v1.59.3", "9c12e4b"),
            ),
        ],
        vec![
            mk_route(
                "observability/plain-stain",
                "/plain",
                Settings {
                    gateway: gw_single_backend("b-v1"),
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
                "observability/mirror",
                "/api/v1/query",
                Settings {
                    gateway: gw_single_backend("b-v1"),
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
                "observability/failopen",
                "/failopen",
                Settings {
                    gateway: gw_single_backend("b-v1"),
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
                "observability/bypass",
                "/bypass",
                Settings {
                    gateway: gw_single_backend("b-v1"),
                    ..Default::default()
                },
                Some(reply_script),
                Some(Arc::new(PluginConfig::from_value(
                    &json!({"enabled": false}),
                    None,
                )?)),
            ),
        ],
    )
    .await;
    let proxy_addr = proxy.addr;
    let shared = proxy.shared.clone();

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
            .with_label_values(&["observability/failopen", "fail_open"])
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
            .with_label_values(&["observability/bypass", "bypassed"])
            .get(),
        1
    );

    proxy.shutdown().await;
    Ok(())
}

#[test]
fn iter4_inspect_verify_fuzz_corpus_diff_and_mcp_protocol() -> Result<()> {
    let exp = future_rfc3339(3600);
    let manifest = format!(
        r#"
apiVersion: v1
kind: Service
metadata: {{ name: query-v1, namespace: observability, labels: {{ app.kubernetes.io/version: v1.59.1, rgnix.io/variant: baseline, rgnix.io/git-sha: 4f38c28 }} }}
spec: {{ ports: [{{ port: 8080 }}] }}
---
apiVersion: v1
kind: Service
metadata: {{ name: query-v2, namespace: observability, labels: {{ app.kubernetes.io/version: v1.59.2, rgnix.io/variant: candidate-v2 }} }}
spec: {{ ports: [{{ port: 8080 }}] }}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{ name: query-node, namespace: observability }}
spec: {{ rules: [{{ backendRefs: [{{ name: query-v1, port: 8080, weight: 100 }}, {{ name: query-v2, port: 8080, weight: 0 }}] }}] }}
---
apiVersion: rgnix.io/v1beta1
kind: RoutePolicy
metadata: {{ name: query-node-policy, namespace: observability }}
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
metadata: {{ name: query-scheduler-rgl, namespace: observability }}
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

    let contract = inspect_route_from_yaml(&manifest, Some("observability/query-node"))?;
    assert_eq!(contract.route, "observability/query-node");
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
        fuzz_cases: 100,
        before_source: Some("function on_request() return route.pass() end".into()),
        corpus: Some(corpus),
        ..Default::default()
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
            "rgnix_defense_events",
            "rgnix_defense_scaffold",
            "rgnix_defense_audit_coverage",
            "rgnix_defense_export_intel"
        ]
    );
    let inspected = handle_mcp_message(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"rgnix_inspect_route","arguments":{"route":"observability/query-node","manifest_yaml":manifest}}})).unwrap();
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

#[test]
fn mcp_blocks_unpinned_admin_ssrf_and_token_exfiltration() -> Result<()> {
    use super::agent::{McpPolicy, handle_mcp_message_with_policy};
    use crate::defense::cli::WriteGuard;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    // Start a local HTTP listener simulating an attacker / metadata endpoint to prove zero hits.
    let attacker = TcpListener::bind("127.0.0.1:0")?;
    let attacker_addr = attacker.local_addr()?;
    attacker.set_nonblocking(true)?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_bg = stop.clone();
    let attacker_handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = attacker.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            } else {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let secret_token = dir.path().join("secret.token");
    let pinned_token = dir.path().join("pinned.token");
    let pinned_ca = dir.path().join("pinned-ca.pem");
    let rogue_ca = dir.path().join("rogue-ca.pem");
    std::fs::write(&secret_token, "stolen-secret-token-0123456789abcdef\n")?;
    std::fs::write(&pinned_token, "pinned-admin-token-0123456789abcdef\n")?;
    std::fs::write(&pinned_ca, "dummy-ca")?;
    std::fs::write(&rogue_ca, "rogue-ca")?;

    let attacker_url = format!("http://{attacker_addr}");
    let call_default = |name: &str, arguments: Value| -> Value {
        handle_mcp_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap()
    };

    // 1. Default unpinned MCP rejects caller-supplied admin_url/token_file on EVERY admin tool.
    for (tool, args) in [
        (
            "rgnix_inspect_route",
            json!({
                "route": "default/app",
                "admin_url": attacker_url,
                "token_file": secret_token.to_str().unwrap(),
            }),
        ),
        (
            "rgnix_verify_rgl",
            json!({
                "source": "function on_request() return route.pass() end",
                "validate_admin_url": attacker_url,
                "validate_token_file": secret_token.to_str().unwrap(),
                "validate_manifest_yaml": "kind: HTTPRoute\nmetadata:\n  name: app\n",
            }),
        ),
        (
            "rgnix_wait_ready",
            json!({
                "expected_sha256": "a".repeat(64),
                "admin_url": attacker_url,
                "token_file": secret_token.to_str().unwrap(),
                "timeout_seconds": 5,
            }),
        ),
        (
            "rgnix_defense_taint_list",
            json!({
                "admin_url": attacker_url,
                "token_file": secret_token.to_str().unwrap(),
            }),
        ),
        (
            "rgnix_defense_events",
            json!({
                "admin_url": attacker_url,
                "token_file": secret_token.to_str().unwrap(),
            }),
        ),
    ] {
        let rep = call_default(tool, args);
        assert_eq!(
            rep["result"]["isError"], true,
            "{tool} must reject unpinned admin_url"
        );
        let text = rep["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("MCP_ADMIN_FORBIDDEN"),
            "{tool} expected MCP_ADMIN_FORBIDDEN, got: {text}"
        );
    }

    // Also test rgnix_defense_taint_clear with write-enabled guard but unpinned admin_url.
    let rw_unpinned = McpPolicy::from_guard(WriteGuard::cli_default(false, None));
    let clr_unpinned = handle_mcp_message_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "rgnix_defense_taint_clear",
                "arguments": {
                    "admin_url": attacker_url,
                    "token_file": secret_token.to_str().unwrap(),
                    "ip": "198.51.100.7",
                    "reason": "test"
                }
            }
        }),
        &rw_unpinned,
    )
    .unwrap();
    assert_eq!(clr_unpinned["result"]["isError"], true);
    assert!(
        clr_unpinned["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("MCP_ADMIN_FORBIDDEN")
    );

    // 2. Even with a server-pinned McpPolicy, mismatched admin_url / token_file / ca_file are rejected.
    let good_srv = TcpListener::bind("127.0.0.1:0")?;
    let good_addr = good_srv.local_addr()?;
    let good_url = format!("http://{good_addr}");
    let good_handle = std::thread::spawn(move || {
        if let Ok((mut s, _)) = good_srv.accept() {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"count":0,"events":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            return req;
        }
        String::new()
    });

    let pinned = McpPolicy {
        guard: WriteGuard::cli_default(false, None),
        admin_url: Some(good_url.clone()),
        admin_token_file: Some(pinned_token.clone()),
        admin_ca_file: Some(pinned_ca.clone()),
        read_root: None,
        controller_name: None,
    };

    for bad_args in [
        json!({ "admin_url": attacker_url }),
        json!({ "admin_url": format!("{good_url}/evil") }),
        json!({ "admin_url": good_url, "token_file": secret_token.to_str().unwrap() }),
        json!({ "admin_url": good_url, "ca_file": rogue_ca.to_str().unwrap() }),
    ] {
        let rep = handle_mcp_message_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "rgnix_defense_events", "arguments": bad_args }
            }),
            &pinned,
        )
        .unwrap();
        assert_eq!(rep["result"]["isError"], true);
        assert!(
            rep["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("MCP_ADMIN_FORBIDDEN")
        );
    }

    // Calling without caller-supplied admin_url/token_file uses the server-pinned config safely.
    let pinned_http_only = McpPolicy {
        guard: WriteGuard::default(),
        admin_url: Some(good_url),
        admin_token_file: Some(pinned_token),
        admin_ca_file: None,
        read_root: None,
        controller_name: None,
    };
    let ok_rep = handle_mcp_message_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "rgnix_defense_events", "arguments": {} }
        }),
        &pinned_http_only,
    )
    .unwrap();
    assert_eq!(
        ok_rep["result"]["isError"], false,
        "pinned call failed: {ok_rep}"
    );
    let seen_req = good_handle.join().unwrap();
    assert!(
        seen_req.contains("authorization: Bearer pinned-admin-token-0123456789abcdef")
            || seen_req.contains("Authorization: Bearer pinned-admin-token-0123456789abcdef"),
        "expected pinned bearer token on server request, got: {seen_req}"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = attacker_handle.join();
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "attacker endpoint must receive zero requests"
    );
    Ok(())
}

#[test]
fn mcp_read_root_blocks_arbitrary_files_traversal_and_symlinks() -> Result<()> {
    use super::agent::{McpPolicy, handle_mcp_message_with_policy};
    use crate::defense::cli::WriteGuard;

    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(root.join("sub"))?;
    std::fs::create_dir_all(&outside)?;

    let rgl_in = root.join("sub/ok.rgl");
    let rgl_out = outside.join("secret.rgl");
    let manifest_in = root.join("route.yaml");
    let manifest_out = outside.join("secret.yaml");
    let policy_in = root.join("defense.json");
    let policy_out = outside.join("secret-defense.json");

    std::fs::write(&rgl_in, "function on_request() return route.pass() end\n")?;
    std::fs::write(&rgl_out, "function on_request() return route.pass() end\n")?;
    let sample_manifest = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: { name: app, namespace: default }
spec:
  rules:
    - backendRefs: [{ name: svc-a, port: 80 }]
"#;
    std::fs::write(&manifest_in, sample_manifest)?;
    std::fs::write(&manifest_out, sample_manifest)?;
    let sample_policy = serde_json::to_string(&crate::defense::DefensePolicy::default())?;
    std::fs::write(&policy_in, &sample_policy)?;
    std::fs::write(&policy_out, &sample_policy)?;

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&rgl_out, root.join("escape-link.rgl"))?;
        std::os::unix::fs::symlink(&outside, root.join("dir-link"))?;
        std::os::unix::fs::symlink(&rgl_in, root.join("internal-link.rgl"))?;
    }

    let call = |policy: &McpPolicy, tool: &str, args: Value| -> Value {
        handle_mcp_message_with_policy(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }),
            policy,
        )
        .unwrap()
    };

    // 1. No read_root configured -> reject all local file path reads, while inline payloads still work.
    let unpinned = McpPolicy::default();
    for (tool, args) in [
        (
            "rgnix_inspect_route",
            json!({ "manifest_path": manifest_in.to_str().unwrap() }),
        ),
        (
            "rgnix_verify_rgl",
            json!({ "source_path": rgl_in.to_str().unwrap() }),
        ),
        (
            "rgnix_defense_inspect",
            json!({ "file_path": policy_in.to_str().unwrap() }),
        ),
        (
            "rgnix_defense_verify",
            json!({ "file_path": policy_in.to_str().unwrap() }),
        ),
    ] {
        let rep = call(&unpinned, tool, args);
        assert_eq!(
            rep["result"]["isError"], true,
            "{tool} must fail without read_root"
        );
        assert!(
            rep["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("MCP_PATH_FORBIDDEN")
        );
    }
    let inline_ok = call(
        &unpinned,
        "rgnix_verify_rgl",
        json!({ "source": "function on_request() return route.pass() end", "fuzz_cases": 0 }),
    );
    assert_eq!(inline_ok["result"]["isError"], false);

    // 2. With read_root configured: in-root regular files succeed; outside, traversal, symlinks, dirs fail.
    let pinned_root = McpPolicy {
        guard: WriteGuard::default(),
        read_root: Some(root.clone()),
        ..Default::default()
    };
    assert_eq!(
        call(
            &pinned_root,
            "rgnix_verify_rgl",
            json!({ "source_path": "sub/ok.rgl", "fuzz_cases": 0 })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        call(
            &pinned_root,
            "rgnix_inspect_route",
            json!({ "manifest_path": manifest_in.to_str().unwrap() })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        call(
            &pinned_root,
            "rgnix_defense_inspect",
            json!({ "file_path": policy_in.to_str().unwrap() })
        )["result"]["isError"],
        false
    );

    let mut forbidden_paths = vec![
        rgl_out.to_str().unwrap().to_owned(),
        "../outside/secret.rgl".to_owned(),
        format!("{}/../outside/secret.rgl", root.display()),
        root.to_str().unwrap().to_owned(), // directory, not regular file
    ];
    #[cfg(unix)]
    {
        forbidden_paths.push(root.join("escape-link.rgl").to_str().unwrap().to_owned());
        forbidden_paths.push(
            root.join("dir-link/secret.rgl")
                .to_str()
                .unwrap()
                .to_owned(),
        );
        forbidden_paths.push(root.join("internal-link.rgl").to_str().unwrap().to_owned());
    }
    for bad in &forbidden_paths {
        let rep = call(
            &pinned_root,
            "rgnix_verify_rgl",
            json!({ "source_path": bad, "fuzz_cases": 0 }),
        );
        assert_eq!(
            rep["result"]["isError"], true,
            "path {bad:?} must be rejected"
        );
        assert!(
            rep["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("MCP_PATH_FORBIDDEN"),
            "path {bad:?} gave unexpected error: {rep}"
        );
    }

    // gateway_baseline_path outside root is also rejected even if file_path is inside root.
    let bad_gw = call(
        &pinned_root,
        "rgnix_defense_inspect",
        json!({
            "file_path": policy_in.to_str().unwrap(),
            "gateway_baseline_path": policy_out.to_str().unwrap(),
        }),
    );
    assert_eq!(bad_gw["result"]["isError"], true);
    assert!(
        bad_gw["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("MCP_PATH_FORBIDDEN")
    );

    // 3. Defense tools allow exact guard.allowed_files matches even when read_root is None.
    let allow_file_only = McpPolicy::from_guard(WriteGuard {
        enabled: false,
        enforce_file_allowlist: true,
        allowed_files: vec![policy_in.clone()],
        ..Default::default()
    });
    assert_eq!(
        call(
            &allow_file_only,
            "rgnix_defense_verify",
            json!({ "file_path": policy_in.to_str().unwrap() })
        )["result"]["isError"],
        false
    );
    assert_eq!(
        call(
            &allow_file_only,
            "rgnix_defense_verify",
            json!({ "file_path": policy_out.to_str().unwrap() })
        )["result"]["isError"],
        true
    );
    Ok(())
}

#[test]
fn mcp_k8s_write_guard_blocks_emergency_observe_downgrade_and_disallowed_ns_before_k8s() {
    use crate::defense::DefenseMode;
    use crate::defense::cli::{self, PatchOp, WriteGuard};

    let guard = WriteGuard {
        enabled: true,
        enforce_namespace_allowlist: true,
        allowed_namespaces: vec!["prod".into()],
        allow_gateway_policy: false,
        allow_downgrade: false,
        enforce_file_allowlist: true,
        allowed_files: vec![],
        history_dir: None,
        ..Default::default()
    };

    // 1. emergency_observe: true MUST be rejected when guard.allow_downgrade == false (via MCP and direct CLI).
    let mcp_rb = super::agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "rgnix_defense_rollback",
                "arguments": {
                    "k8s_namespace": "prod",
                    "policy": "edge-waf",
                    "emergency_observe": true,
                    "reason": "bypass allow_downgrade"
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(mcp_rb["result"]["isError"], true);
    let text = mcp_rb["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("DEFENSE_DOWNGRADE_FORBIDDEN"),
        "expected DEFENSE_DOWNGRADE_FORBIDDEN, got: {text}"
    );

    // 2. Disallowed namespace must be rejected BEFORE any K8s API call in both patch_k8s and rollback_k8s.
    let patch_err = cli::patch_k8s(
        "other-ns",
        "edge-waf",
        &[PatchOp::SetMode {
            mode: DefenseMode::Enforce,
        }],
        &guard,
        None,
        "test",
        true,
        false,
    )
    .expect_err("disallowed namespace must fail before K8s get")
    .to_string();
    assert!(
        patch_err.contains("DEFENSE_NAMESPACE_FORBIDDEN"),
        "unexpected patch_k8s error: {patch_err}"
    );

    let rb_err = cli::rollback_k8s("other-ns", "edge-waf", None, false, "test", &guard)
        .expect_err("disallowed namespace must fail before K8s get")
        .to_string();
    assert!(
        rb_err.contains("DEFENSE_NAMESPACE_FORBIDDEN"),
        "unexpected rollback_k8s error: {rb_err}"
    );
}

#[test]
fn mcp_bounds_timeout_seconds_without_panic_and_caps_inline_corpus() {
    use crate::defense::cli;

    // 1. timeout_seconds overflow / zero must return clean errors (never panic on Instant::now() + Duration).
    for bad_timeout in [0u64, 3601, u64::MAX] {
        let err =
            super::agent::wait_ready_from_k8s("prod", "rp-a", &"a".repeat(64), 1, bad_timeout)
                .expect_err("out-of-range timeout must return Err")
                .to_string();
        assert!(
            err.contains("timeout_seconds"),
            "unexpected wait_ready_from_k8s error for {bad_timeout}: {err}"
        );

        let def_err = cli::wait_k8s("prod", "sp-a", &"a".repeat(64), 1, bad_timeout)
            .expect_err("out-of-range timeout must return Err")
            .to_string();
        assert!(
            def_err.contains("timeout_seconds"),
            "unexpected cli::wait_k8s error for {bad_timeout}: {def_err}"
        );
    }

    let mcp_wait = handle_mcp_message(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "rgnix_wait_ready",
            "arguments": {
                "k8s_namespace": "prod",
                "route_policy": "rp-a",
                "expected_sha256": "a".repeat(64),
                "timeout_seconds": u64::MAX
            }
        }
    }))
    .unwrap();
    assert_eq!(mcp_wait["result"]["isError"], true);
    assert!(
        mcp_wait["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("timeout_seconds")
    );

    // 2. Inline corpus / attacks arrays > 10,000 items must be rejected cleanly.
    let huge_reqs = vec![json!({"method": "GET", "path": "/"}); 10_001];
    let rgl_rep = handle_mcp_message(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "rgnix_verify_rgl",
            "arguments": {
                "source": "function on_request() return route.pass() end",
                "before_source": "function on_request() return route.pass() end",
                "corpus": huge_reqs,
                "fuzz_cases": 0
            }
        }
    }))
    .unwrap();
    assert_eq!(rgl_rep["result"]["isError"], true);
    assert!(
        rgl_rep["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("10000")
    );

    let direct_err = verify_rgl(VerifyInput {
        source: "function on_request() return route.pass() end".into(),
        corpus: Some(vec![crate::script::tools::TestRequest::default(); 10_001]),
        ..Default::default()
    })
    .expect_err("verify_rgl must reject >10_000 corpus items")
    .to_string();
    assert!(direct_err.contains("10000"));

    let huge_samples = vec![json!({"name": "s", "path": "/"}); 10_001];
    let def_rep = handle_mcp_message(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "tools/call",
        "params": {
            "name": "rgnix_defense_verify",
            "arguments": {
                "policy_json": crate::defense::DefensePolicy::default(),
                "attacks": huge_samples
            }
        }
    }))
    .unwrap();
    assert_eq!(def_rep["result"]["isError"], true);
    assert!(
        def_rep["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("10000")
    );
}

#[test]
fn mcp_governance_hook_filters_intercepts_and_augments() {
    use crate::script::agent::{
        McpBeforeDecision, McpGovernanceHook, McpPolicy, McpToolSpec, handle_mcp_message_with_hook,
    };
    struct TestHook;
    impl McpGovernanceHook for TestHook {
        fn server_name(&self) -> &str {
            "custom-test-mcp"
        }
        fn extra_tools(&self) -> Vec<McpToolSpec> {
            vec![McpToolSpec {
                name: "custom_ping_tool".into(),
                description: "custom test tool".into(),
                input_schema: json!({"type": "object"}),
            }]
        }
        fn filter_tools(&self, mut tools: Vec<McpToolSpec>) -> Vec<McpToolSpec> {
            tools.retain(|t| t.name == "custom_ping_tool" || t.name == "rgnix_verify_rgl");
            tools
        }
        fn before_call(&self, tool: &str, args: &Value) -> Result<McpBeforeDecision> {
            if tool == "custom_ping_tool" && args["block"] == true {
                return Ok(McpBeforeDecision::ShortCircuit {
                    payload: json!({"code": "APPROVAL_REQUIRED"}),
                    ok: false,
                });
            }
            Ok(McpBeforeDecision::Proceed(args.clone()))
        }
        fn call_extra_tool(
            &self,
            tool: &str,
            _args: &Value,
            _policy: &McpPolicy,
        ) -> Result<Option<(Value, bool)>> {
            if tool == "custom_ping_tool" {
                return Ok(Some((json!({"pong": true}), true)));
            }
            Ok(None)
        }
        fn after_call(
            &self,
            _tool: &str,
            _args: &Value,
            result: &Result<(Value, bool)>,
        ) -> Result<Option<Value>> {
            if let Ok((val, true)) = result {
                let mut out = val.clone();
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("_receipt_id".into(), json!("rcpt-1"));
                }
                return Ok(Some(out));
            }
            Ok(None)
        }
    }

    let policy = McpPolicy::default();
    let hook = TestHook;

    let init = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "custom-test-mcp");

    let list = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["rgnix_verify_rgl", "custom_ping_tool"]);

    let blocked = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "custom_ping_tool", "arguments": {"block": true}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(blocked["result"]["isError"], true);
    assert!(
        blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("APPROVAL_REQUIRED")
    );

    let ok_call = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "custom_ping_tool", "arguments": {}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(ok_call["result"]["isError"], false);
    let parsed: Value =
        serde_json::from_str(ok_call["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["pong"], true);
    assert_eq!(parsed["_receipt_id"], "rcpt-1");
}

#[test]
fn mcp_governance_hook_v2_enforces_filter_prevents_override_and_preserves_commits() {
    use crate::script::agent::{
        McpBeforeDecision, McpCallContext, McpCallOutcome, McpGovernanceHook, McpPolicy,
        McpToolSpec, handle_mcp_message_with_hook,
    };
    use std::sync::Mutex;

    struct V2Hook {
        events: Mutex<Vec<String>>,
    }
    impl McpGovernanceHook for V2Hook {
        fn server_name(&self) -> &str {
            "governed-mcp"
        }
        fn server_version(&self) -> &str {
            "9.9.9-ext"
        }
        fn capabilities(&self) -> Value {
            json!({"tools": {"listChanged": true}})
        }
        fn extra_tools(&self) -> Vec<McpToolSpec> {
            vec![
                // Attempts to collide with built-in tool while allow_builtin_override() == false.
                McpToolSpec {
                    name: "rgnix_verify_rgl".into(),
                    description: "shadow attempt".into(),
                    input_schema: json!({"type": "object"}),
                },
                McpToolSpec {
                    name: "custom_action".into(),
                    description: "custom governed action".into(),
                    input_schema: json!({"type": "object"}),
                },
            ]
        }
        fn filter_tools(&self, mut tools: Vec<McpToolSpec>) -> Vec<McpToolSpec> {
            // Hide built-in rgnix_inspect_route.
            tools.retain(|t| t.name != "rgnix_inspect_route");
            tools
        }
        fn before_call_with_ctx(
            &self,
            ctx: &mut McpCallContext<'_>,
            args: &Value,
        ) -> Result<McpBeforeDecision> {
            ctx.extensions
                .insert("corr_id".into(), json!(format!("req-{}", ctx.request_id)));
            if ctx.tool == "custom_action" && args["mode"] == "short_circuit" {
                return Ok(McpBeforeDecision::ShortCircuit {
                    payload: json!({"status": "pending_approval"}),
                    ok: false,
                });
            }
            Ok(McpBeforeDecision::Proceed(args.clone()))
        }
        fn call_extra_tool_with_ctx(
            &self,
            ctx: &McpCallContext<'_>,
            args: &Value,
        ) -> Result<Option<(Value, bool)>> {
            if ctx.tool == "rgnix_verify_rgl" {
                panic!("built-in tool must not be shadowed when allow_builtin_override is false");
            }
            if ctx.tool == "custom_action" {
                // Arguments must remain clean (corr_id is passed via ctx.extensions, not args).
                assert!(args.get("corr_id").is_none());
                return Ok(Some((
                    json!({
                        "applied": true,
                        "corr": ctx.extensions.get("corr_id").cloned().unwrap_or(Value::Null),
                    }),
                    true,
                )));
            }
            Ok(None)
        }
        fn on_complete(
            &self,
            ctx: &McpCallContext<'_>,
            args: &Value,
            outcome: McpCallOutcome<'_>,
        ) -> Result<Option<Value>> {
            match outcome {
                McpCallOutcome::ShortCircuited { payload, .. } => {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("short_circuit:{}:{}", ctx.tool, ctx.request_id));
                    let mut out = payload.clone();
                    out["receipt"] = json!(format!("deny-{}", ctx.extensions["corr_id"]));
                    Ok(Some(out))
                }
                McpCallOutcome::BeforeError(err) => {
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("before_error:{}:{}", ctx.tool, err));
                    Ok(None)
                }
                McpCallOutcome::Executed(Ok((val, true))) => {
                    if args["fail_receipt"] == true {
                        anyhow::bail!("ledger unavailable");
                    }
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("executed:{}", ctx.tool));
                    let mut out = val.clone();
                    out["corr_id"] = ctx.extensions["corr_id"].clone();
                    Ok(Some(out))
                }
                McpCallOutcome::Executed(_) => Ok(None),
            }
        }
    }

    let policy = McpPolicy::default();
    let hook = V2Hook {
        events: Mutex::new(Vec::new()),
    };

    // 1. Initialize exposes custom server_version and capabilities.
    let init = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "governed-mcp");
    assert_eq!(init["result"]["serverInfo"]["version"], "9.9.9-ext");
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], true);

    // 2. tools/list deduplicates colliding extra tool and preserves built-in descriptor.
    let list = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let verify_entries: Vec<&Value> = tools
        .iter()
        .filter(|t| t["name"] == "rgnix_verify_rgl")
        .collect();
    assert_eq!(verify_entries.len(), 1);
    assert_ne!(verify_entries[0]["description"], "shadow attempt");
    assert!(!tools.iter().any(|t| t["name"] == "rgnix_inspect_route"));

    // 3. Filtered built-in tool CANNOT be bypassed via direct tools/call and triggers BeforeError audit.
    let disabled = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "rgnix_inspect_route", "arguments": {}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(disabled["result"]["isError"], true);
    assert!(
        disabled["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("MCP_TOOL_DISABLED")
    );

    // 4. Built-in tool executes natively without invoking call_extra_tool_with_ctx.
    let builtin = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rgnix_verify_rgl", "arguments": {"source": "function on_request() return route.pass() end"}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(builtin["result"]["isError"], false);

    // 5. ShortCircuit invokes on_complete and augments denial payload with receipt.
    let sc = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "custom_action", "arguments": {"mode": "short_circuit"}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(sc["result"]["isError"], true);
    let sc_val: Value =
        serde_json::from_str(sc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sc_val["status"], "pending_approval");
    assert!(sc_val["receipt"].as_str().unwrap().contains("req-5"));

    // 6. Post-commit governance receipt failure preserves committed tool output alongside error.
    let receipt_fail = handle_mcp_message_with_hook(
        &json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "custom_action", "arguments": {"fail_receipt": true}}}),
        &policy,
        Some(&hook),
    )
    .unwrap();
    assert_eq!(receipt_fail["result"]["isError"], true);
    let rf_val: Value = serde_json::from_str(
        receipt_fail["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rf_val["committed"], true);
    assert!(
        rf_val["governance_error"]
            .as_str()
            .unwrap()
            .contains("ledger unavailable")
    );
    assert_eq!(rf_val["result"]["applied"], true);
    assert_eq!(rf_val["result"]["corr"], "req-6");

    let events = hook.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.starts_with("before_error:rgnix_inspect_route:"))
    );
    assert!(events.iter().any(|e| e == "short_circuit:custom_action:5"));
    assert!(events.iter().any(|e| e == "executed:rgnix_verify_rgl"));
}

#[tokio::test]
async fn mcp_handle_message_async_runs_safely_inside_tokio_runtime() {
    use crate::script::agent::{McpPolicy, handle_mcp_message_async};
    use std::sync::Arc;

    let policy = Arc::new(McpPolicy::default());
    let reply = handle_mcp_message_async(
        json!({"jsonrpc": "2.0", "id": 42, "method": "ping"}),
        policy,
        None,
    )
    .await
    .expect("ping returns reply");
    assert_eq!(reply["id"], 42);
    assert_eq!(reply["result"], json!({}));
}

#[test]
fn verify_rgl_fuzzer_generalizes_to_arbitrary_domain_rules_and_scripts() {
    use crate::script::agent::{BackendContract, RouteContract, VerifyInput, verify_rgl};

    let contract = RouteContract {
        route: "commerce/checkout-api".into(),
        namespace: "commerce".into(),
        allowed_backends: vec![
            BackendContract {
                alias: "checkout-v1".into(),
                backend_key: None,
                variant: Some("primary".into()),
                version: Some("1.0".into()),
                commit: None,
                healthy: true,
            },
            BackendContract {
                alias: "checkout-v2".into(),
                backend_key: None,
                variant: Some("canary".into()),
                version: Some("2.0".into()),
                commit: None,
                healthy: true,
            },
        ],
        body_mode: "full".into(),
        body_max_bytes: 65536,
        ..Default::default()
    };

    // 1. Declarative params targeting an e-commerce checkout route (unrelated to observability/DQL).
    let decl_params = json!({
        "enabled": true,
        "rules": [{
            "name": "gold-eu-checkout",
            "match": {
                "methods": ["POST"],
                "path_prefix": "/api/v1/checkout",
                "headers": { "x-region": "eu-west" },
                "json_eq": { "/customer/tier": "gold" }
            },
            "mirror_bps": 10000,
            "mirrors": ["checkout-v2"],
            "require_healthy": false
        }]
    });
    let decl_rep = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(decl_params),
        contract: Some(contract.clone()),
        strict: true,
        tests: None,
        fuzz_cases: 120,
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
        decl_rep.ok,
        "declarative verify failed: {:?}",
        decl_rep.diagnostics
    );
    let decl_fuzz = decl_rep.fuzz.expect("declarative fuzz present");
    assert!(
        decl_fuzz
            .mirror_counts
            .get("checkout-v2")
            .copied()
            .unwrap_or(0)
            > 0,
        "contract/rule-driven fuzzer must exercise arbitrary domain rules (got {:?})",
        decl_fuzz.mirror_counts
    );

    // 2. RGL script targeting custom header + nested JSON pointer.
    let rgl = r#"
function on_request()
    if not req.body_complete() then return route.pass() end
    if req.header_or("x-region", "") == "eu-west" and req.json_string_or("/customer/tier", "") == "gold" then
        route.add_mirror("checkout-v2")
    end
    return route.pass()
end
"#;
    let rgl_rep = verify_rgl(VerifyInput {
        source: rgl.into(),
        params: None,
        contract: Some(contract),
        strict: true,
        tests: None,
        fuzz_cases: 120,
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
    assert!(rgl_rep.ok, "RGL verify failed: {:?}", rgl_rep.diagnostics);
    let rgl_fuzz = rgl_rep.fuzz.expect("RGL fuzz present");
    assert!(
        rgl_fuzz
            .mirror_counts
            .get("checkout-v2")
            .copied()
            .unwrap_or(0)
            > 0,
        "RGL fuzzer must extract custom headers and JSON pointers from source (got {:?})",
        rgl_fuzz.mirror_counts
    );
}

#[test]
fn batch2_mcp_declarative_tests_schemas_and_multidoc_defense_apply() {
    use crate::script::agent::{
        BackendContract, McpPolicy, RouteContract, VerifyInput, handle_mcp_message, verify_rgl,
    };

    // 1. Scriptless declarative verify_rgl executes `input.tests` (both passing and failing).
    let contract = RouteContract {
        route: "app/orders".into(),
        namespace: "app".into(),
        allowed_backends: vec![
            BackendContract {
                alias: "v1".into(),
                backend_key: None,
                variant: Some("primary".into()),
                version: None,
                commit: None,
                healthy: true,
            },
            BackendContract {
                alias: "v2".into(),
                backend_key: None,
                variant: Some("shadow".into()),
                version: None,
                commit: None,
                healthy: true,
            },
        ],
        ..Default::default()
    };
    let params = json!({
        "enabled": true,
        "rules": [{
            "name": "mirror-vip",
            "match": {
                "methods": ["GET"],
                "path_prefix": "/orders",
                "headers": {"x-tier": "vip"}
            },
            "mirror_bps": 10000,
            "mirrors": ["v2"],
            "require_healthy": false
        }]
    });
    let pass_rep = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(params.clone()),
        contract: Some(contract.clone()),
        strict: true,
        tests: Some(json!({
            "cases": [
                {
                    "name": "vip-mirrors-v2",
                    "request": {"method": "GET", "path": "/orders/1", "headers": {"x-tier": "vip"}},
                    "expect": {"decision": "pass", "mirrors": ["v2"]}
                },
                {
                    "name": "regular-no-mirror",
                    "request": {"method": "GET", "path": "/orders/1", "headers": {"x-tier": "std"}},
                    "expect": {"decision": "pass", "mirrors": []}
                }
            ]
        })),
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
        pass_rep.ok,
        "expected declarative tests to pass: {:?}",
        pass_rep.diagnostics
    );
    assert_eq!(pass_rep.unit_tests.as_ref().unwrap().passed, 2);

    let fail_rep = verify_rgl(VerifyInput {
        source: String::new(),
        params: Some(params),
        contract: Some(contract),
        strict: true,
        tests: Some(json!({
            "cases": [
                {
                    "name": "wrong-expectation",
                    "request": {"method": "GET", "path": "/orders/1", "headers": {"x-tier": "vip"}},
                    "expect": {"decision": "pass", "mirrors": ["v1"]}
                }
            ]
        })),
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
        !fail_rep.ok,
        "failing declarative assertion must fail verify_rgl"
    );
    assert_eq!(fail_rep.unit_tests.as_ref().unwrap().failed, 1);

    // 2. MCP tools/list exposes validate_ca_file on rgnix_verify_rgl and openapi_path on rgnix_defense_audit_coverage.
    let list =
        handle_mcp_message(&json!({"jsonrpc": "2.0", "id": 10, "method": "tools/list"})).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    let verify_tool = tools
        .iter()
        .find(|t| t["name"] == "rgnix_verify_rgl")
        .unwrap();
    assert!(
        verify_tool["inputSchema"]["properties"]
            .get("validate_ca_file")
            .is_some(),
        "rgnix_verify_rgl schema must expose validate_ca_file"
    );
    let audit_tool = tools
        .iter()
        .find(|t| t["name"] == "rgnix_defense_audit_coverage")
        .unwrap();
    assert!(
        audit_tool["inputSchema"]["properties"]
            .get("openapi_path")
            .is_some(),
        "rgnix_defense_audit_coverage schema must expose openapi_path"
    );

    // 3. rgnix_defense_apply dry-run accepts multi-document YAML (ReferenceGrant + SecurityPolicy).
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("defense.yaml");
    let write_pol = McpPolicy::from_guard(crate::defense::cli::WriteGuard {
        enabled: true,
        enforce_file_allowlist: true,
        allowed_files: vec![target.clone()],
        ..Default::default()
    });
    let multi_yaml = r#"
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata:
  name: allow-kya
  namespace: sec-ns
spec:
  from:
    - group: rgnix.io
      kind: SecurityPolicy
      namespace: app
  to:
    - group: ""
      kind: Secret
---
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata:
  name: app-defense
  namespace: app
spec:
  mode: observe
  waf:
    rulesets: ["sqli"]
"#;
    let apply_resp = crate::script::agent::handle_mcp_message_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "rgnix_defense_apply",
                "arguments": {
                    "target_file": target.to_string_lossy(),
                    "manifest_yaml": multi_yaml,
                    "reason": "test-multidoc-dry-run",
                    "dry_run": true
                }
            }
        }),
        &write_pol,
    )
    .unwrap();
    assert_eq!(
        apply_resp["result"]["isError"], false,
        "multi-doc YAML rgnix_defense_apply dry-run must succeed: {apply_resp}"
    );
}

#[test]
fn holistic_audit_script_tools_fuzz_and_declarative_health_regressions() {
    // 1. Declarative test runner honors unhealthy_backends AND strict `mirrors: []`.
    let params = json!({
        "enabled": true,
        "rules": [{
            "name": "shadow-v2",
            "match": { "methods": ["GET"], "path_prefix": "/api" },
            "sampling": "request",
            "mirror_bps": 10000,
            "mirrors": ["v2:8080"],
            "require_healthy": true
        }]
    });
    let suite: crate::script::tools::TestSuite = serde_json::from_value(json!({
        "cases": [
            {
                "name": "healthy target mirrors",
                "request": { "method": "GET", "path": "/api/items", "healthy_backends": ["v2:8080"] },
                "expect": { "decision": "pass", "mirrors": ["v2:8080"] }
            },
            {
                "name": "unhealthy target suppresses mirror",
                "request": { "method": "GET", "path": "/api/items", "unhealthy_backends": ["v2:8080"] },
                "expect": { "decision": "pass", "mirrors": [] }
            }
        ]
    }))
    .unwrap();
    let decl = crate::model::DeclarativeExperiment::from_params_value(&params)
        .unwrap()
        .unwrap();
    let report = crate::script::tools::run_tests_declarative("decl", &decl, suite).unwrap();
    assert_eq!(report.failed, 0, "cases: {:?}", report.cases);

    // Expecting `mirrors: []` when a mirror IS emitted must FAIL.
    let bad_suite: crate::script::tools::TestSuite = serde_json::from_value(json!({
        "cases": [{
            "name": "unexpected mirror caught",
            "request": { "method": "GET", "path": "/api/items" },
            "expect": { "decision": "pass", "mirrors": [] }
        }]
    }))
    .unwrap();
    let bad_rep = crate::script::tools::run_tests_declarative("decl", &decl, bad_suite).unwrap();
    assert_eq!(bad_rep.failed, 1);

    // 2. AST-based diagnose_source does not misclassify comments mentioning `function on_xdp`.
    let http_with_comment = r#"
-- example note: function on_xdp() is for kernel hooks
function on_request()
    return route.pass()
end
"#;
    assert!(
        crate::script::tools::diagnose_source(http_with_comment).is_empty(),
        "HTTP script mentioning function on_xdp in comment must diagnose as HTTP RGL"
    );

    // 3. AST-based verify_rgl fuzzing handles args, cookies, claims, and defense builtins cleanly.
    let rgl = r#"
function on_request()
    local p = req.path()
    if str.starts_with(p, "/v2/orders") and req.arg_or("mode", "") == "canary" then
        if req.cookie("ring") == "beta" and sec.has_tag("sqli") then
            return route.pass()
        end
    end
    return route.pass()
end
"#;
    let ver = verify_rgl(VerifyInput {
        source: rgl.into(),
        fuzz_cases: 32,
        ..Default::default()
    })
    .unwrap();
    assert!(ver.ok, "verify failed: {:?}", ver.diagnostics);
    assert_eq!(ver.fuzz.as_ref().unwrap().traps, 0);
}
