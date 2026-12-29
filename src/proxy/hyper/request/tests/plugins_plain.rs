use super::*;

#[tokio::test]
async fn v2_two_phase_plugin_does_not_exhaust_pool_on_slow_upstream_and_plain_fast_path_works() {
    use wasm_encoder::{Function, Instruction as I, ValType};

    // Build a slow upstream that delays response headers by 150ms across 8 concurrent requests.
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held_streams = Vec::new();
        for _ in 0..8 {
            let (mut s, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            held_streams.push(s);
        }
        // Wait until all 8 requests arrived concurrently at the slow upstream before responding.
        tokio::time::sleep(Duration::from_millis(60)).await;
        for mut s in held_streams {
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    // V2 plugin with BOTH on_request (phase_ctx_set("x-phase"), decide_pass) AND on_response (phase_ctx_get -> resp_edit_header("x-phase", ...)).
    let mut mem = [0u8; 128];
    mem[0..7].copy_from_slice(b"x-phase");
    let mut fr = Function::new([]);
    for instr in [
        I::I32Const(0),
        I::I32Const(7),
        I::Call(0),
        I::Drop,
        I::Call(1),
        I::End,
    ] {
        fr.instruction(&instr);
    }
    let mut fp = Function::new([]);
    for instr in [
        I::I32Const(64),
        I::I32Const(16),
        I::Call(2),
        I::Drop,
        I::I32Const(0),
        I::I32Const(7),
        I::I32Const(64),
        I::I32Const(7),
        I::I32Const(0),
        I::Call(3),
        I::Drop,
        I::I32Const(0),
        I::End,
    ] {
        fp.instruction(&instr);
    }
    let two_phase_bytes = build_v2_wasm(
        &[
            (
                "rgnix_v2",
                "phase_ctx_set",
                vec![ValType::I32; 2],
                vec![ValType::I32],
            ),
            ("rgnix_v2", "decide_pass", vec![], vec![ValType::I32]),
            (
                "rgnix_v2",
                "phase_ctx_get",
                vec![ValType::I32; 2],
                vec![ValType::I64],
            ),
            (
                "rgnix_v2",
                "resp_edit_header",
                vec![ValType::I32; 5],
                vec![ValType::I32],
            ),
        ],
        &["on_request", "on_response"],
        vec![fr, fp],
        &mem,
    );

    // Lightweight request-only V2 script to verify plain fast path!
    let mut fp2 = Function::new([]);
    for instr in [
        I::I32Const(0),
        I::I32Const(7),
        I::I32Const(0),
        I::I32Const(7),
        I::I32Const(0),
        I::Call(0),
        I::Drop,
        I::Call(1),
        I::End,
    ] {
        fp2.instruction(&instr);
    }
    let plain_bytes = build_v2_wasm(
        &[
            (
                "rgnix_v2",
                "req_edit_header",
                vec![ValType::I32; 5],
                vec![ValType::I32],
            ),
            ("rgnix_v2", "decide_pass", vec![], vec![ValType::I32]),
        ],
        &["on_request"],
        vec![fp2],
        &mem,
    );

    let listen_addr = addr("127.0.0.1:0");
    let mut snapshot = test_snapshot(
        listen_addr,
        vec![(
            "slow",
            test_backend(upstream_addr, "127.0.0.1", "127.0.0.1"),
        )],
        vec![],
    );
    let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 2);
    let two_phase_script = shared.compiler.from_bytes(&two_phase_bytes, true).unwrap();
    let plain_script = shared.compiler.from_bytes(&plain_bytes, true).unwrap();

    let r_slow = script_route(
        "slow-two-phase",
        PathMatch::NginxPrefix("/slow".into()),
        proxy_action("slow"),
        no_log_settings(),
        two_phase_script,
        None,
    );
    let r_plain = script_route(
        "plain-script",
        PathMatch::NginxPrefix("/fast".into()),
        Action::Return {
            status: 200,
            text: "plain-ok".into(),
        },
        no_log_settings(),
        plain_script,
        None,
    );
    assert!(
        crate::proxy::hyper::plain::Action::prepare(
            &r_plain,
            None,
            &std::collections::HashMap::new(),
            None,
            &[],
            1,
        )
        .unwrap()
        .is_some(),
        "lightweight rgnix_v2 request-only route must enter plain fast path"
    );
    snapshot.hosts = vec![default_vhost(listen_addr, vec![r_slow, r_plain])];
    snapshot.reindex();
    shared.publish(snapshot).unwrap();

    let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

    // 1. Plain fast path request with lightweight rgnix_v2 script returns 200 "plain-ok".
    let plain_resp = test_get(proxy_addr, "/fast", "localhost").await;
    assert!(plain_resp.starts_with("HTTP/1.1 200 OK"), "{plain_resp}");
    assert!(plain_resp.ends_with("plain-ok"), "{plain_resp}");

    // 2. 8 concurrent slow-upstream requests with plugins=2 ALL pass without 503 exhaustion and receive phase_ctx header!
    let joins: Vec<_> = (0..8)
        .map(|_| tokio::spawn(test_get(proxy_addr, "/slow", "localhost")))
        .collect();
    for j in joins {
        let resp = j.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("x-phase: x-phase"),
            "{resp}"
        );
    }
}

#[tokio::test]
async fn script_upstream_override_preserves_retries_and_sticky_cookies_on_http1() {
    let single_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "single")).await;
    let bad_hits = Arc::new(AtomicUsize::new(0));
    let bad_hits_srv = bad_hits.clone();
    let bad_addr = spawn_http_mock(move |_, _| {
        bad_hits_srv.fetch_add(1, Ordering::SeqCst);
        http_resp("503 Service Unavailable", "", "bad")
    })
    .await;
    let good_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "good")).await;
    let sticky_a = spawn_http_mock(|_, _| http_resp("200 OK", "", "A")).await;
    let sticky_b = spawn_http_mock(|_, _| http_resp("200 OK", "", "B")).await;

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let retry_script = compiler
        .from_bytes(
            b"function on_request() return route.proxy(\"dual\") end",
            false,
        )
        .unwrap();
    let sticky_script = compiler
        .from_bytes(
            b"function on_request() return route.proxy(\"sticky\") end",
            false,
        )
        .unwrap();
    let pass_script = compiler
        .from_bytes(
            b"function on_request() req.set_header(\"x-tag\", \"1\") return route.pass() end",
            false,
        )
        .unwrap();

    let all_allowed = BTreeMap::from([
        ("single".into(), "single".into()),
        ("dual".into(), "dual".into()),
        ("sticky".into(), "sticky".into()),
    ]);
    let mut retry_settings = no_log_settings();
    retry_settings.proxy_request.next = BTreeSet::from(["http_503".into(), "error".into()]);
    retry_settings.proxy_request.tries = 2;
    let plain_settings = no_log_settings();

    let listen_addr = addr("127.0.0.1:18251");
    let snapshot = test_snapshot(
        listen_addr,
        vec![
            ("single", rr_backend(&[single_addr], "127.0.0.1")),
            ("dual", rr_backend(&[bad_addr, good_addr], "127.0.0.1")),
            (
                "sticky",
                test_backend_with_origins(
                    &[sticky_a, sticky_b],
                    "127.0.0.1",
                    "127.0.0.1",
                    crate::backend::Balance::Sticky("srv".into()),
                ),
            ),
        ],
        vec![
            script_route(
                "retry-override",
                PathMatch::NginxPrefix("/retry".into()),
                proxy_action("single"),
                retry_settings,
                retry_script,
                Some(all_allowed.clone()),
            ),
            script_route(
                "sticky-override",
                PathMatch::NginxPrefix("/sticky".into()),
                proxy_action("single"),
                plain_settings.clone(),
                sticky_script,
                Some(all_allowed.clone()),
            ),
            script_route(
                "pass-only",
                PathMatch::NginxPrefix("/pass".into()),
                proxy_action("single"),
                plain_settings,
                pass_script,
                Some(all_allowed),
            ),
        ],
    );
    let mut shared = (*crate::runtime::Shared::for_test(snapshot)).preview();
    shared.upstream_max_fails = 100;
    let (proxy_addr, listener) = start_test_proxy(Arc::new(shared), listen_addr).await;

    // Route whose script never calls route.proxy(...) stays on plain fast path.
    assert!(is_plain_fast_path(&listener, "/pass", "localhost"));

    // 6/6 requests to script-selected 2-node pool succeed via retry despite 1 node returning 503.
    for i in 0..6 {
        let resp = test_get(proxy_addr, "/retry", "localhost").await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("good"),
            "attempt {i} failed: {resp}"
        );
    }
    assert!(
        bad_hits.load(Ordering::SeqCst) >= 3,
        "expected round-robin to hit the 503 node and retry to the healthy peer"
    );

    // 6/6 requests to script-selected sticky pool issue the affinity Set-Cookie header.
    for i in 0..6 {
        let resp = test_get(proxy_addr, "/sticky", "localhost").await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK")
                && resp.to_ascii_lowercase().contains("set-cookie: srv="),
            "sticky attempt {i} missing cookie: {resp}"
        );
    }
}

#[tokio::test]
async fn atomic_symlink_release_switch_invalidates_static_fast_path_cache() {
    let dir = tempfile::tempdir().unwrap();
    let v1 = dir.path().join("releases/v1");
    let v2 = dir.path().join("releases/v2");
    std::fs::create_dir_all(&v1).unwrap();
    std::fs::create_dir_all(&v2).unwrap();
    std::fs::write(v1.join("index.txt"), "old").unwrap();
    std::fs::write(v2.join("index.txt"), "new").unwrap();
    std::fs::write(v1.join("other.txt"), "other-old").unwrap();
    std::fs::write(v2.join("other.txt"), "other-new").unwrap();
    let current = dir.path().join("current");
    std::os::unix::fs::symlink(&v1, &current).unwrap();

    let route = test_route(
        "static-release",
        PathMatch::NginxPrefix("/".into()),
        Action::Static,
        crate::model::Settings {
            root: current.clone(),
            access_log: None,
            ..Default::default()
        },
    );
    let (proxy_addr, listener) =
        start_routes_proxy(addr("127.0.0.1:18252"), vec![], vec![route]).await;
    assert!(is_plain_fast_path(&listener, "/index.txt", "localhost"));

    // Warm up cache on v1 via plain fast path.
    let r1 = test_get(proxy_addr, "/index.txt", "localhost").await;
    assert!(
        r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("old"),
        "{r1}"
    );

    // Atomically switch `current` symlink to v2 while keeping v1 intact for rollback.
    let next_link = dir.path().join("current.next");
    std::os::unix::fs::symlink(&v2, &next_link).unwrap();
    std::fs::rename(&next_link, &current).unwrap();

    // Subsequent plain fast-path request must immediately serve "new", not stale "old".
    let r2 = test_get(proxy_addr, "/index.txt", "localhost").await;
    assert!(
        r2.starts_with("HTTP/1.1 200 OK") && r2.ends_with("new"),
        "{r2}"
    );

    // A file not previously cached in static_files must also resolve against v2, not stale static_dirs.
    let r3 = test_get(proxy_addr, "/other.txt", "localhost").await;
    assert!(
        r3.starts_with("HTTP/1.1 200 OK") && r3.ends_with("other-new"),
        "{r3}"
    );
}

#[tokio::test]
async fn cache_fast_path_preserves_origin_initial_age_on_hits() {
    let origin = spawn_http_mock(|_, _| {
        http_resp(
            "200 OK",
            "Cache-Control: max-age=3600\r\nAge: 3590\r\n",
            "hello",
        )
    })
    .await;
    let (_cache_dir, proxy_addr, listener) =
        start_single_backend_cache_proxy(addr("127.0.0.1:18253"), origin, "testzone", "/", |_| {})
            .await;

    // First request populates cache (MISS).
    let miss = test_get(proxy_addr, "/item", "localhost").await;
    assert!(miss.starts_with("HTTP/1.1 200 OK"), "{miss}");
    assert!(
        miss.to_ascii_lowercase().contains("x-cache: miss"),
        "{miss}"
    );

    tokio::time::sleep(Duration::from_millis(2100)).await;

    assert!(
        is_plain_fast_path(&listener, "/item", "localhost"),
        "cached GET should hit HTTP/1.1 fast path"
    );

    let parse_age = |resp: &str| -> u64 {
        raw_header(resp, "age")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("missing Age header in: {resp}"))
    };

    // First fast-path hit (populates HotCacheHit) and second fast-path hit (reads HotCacheHit).
    let hit1 = test_get(proxy_addr, "/item", "localhost").await;
    assert!(hit1.to_ascii_lowercase().contains("x-cache: hit"), "{hit1}");
    let age1 = parse_age(&hit1);
    assert!(
        (3592..=3595).contains(&age1),
        "fast path hit1 must preserve initial_age + elapsed, got Age: {age1}"
    );

    let hit2 = test_get(proxy_addr, "/item", "localhost").await;
    assert!(hit2.to_ascii_lowercase().contains("x-cache: hit"), "{hit2}");
    let age2 = parse_age(&hit2);
    assert!(
        (3592..=3596).contains(&age2),
        "fast path hit2 must not reset or double-count Age, got Age: {age2}"
    );

    // Full-path request (bypassing plain via traceparent) agrees with fast path.
    let full = test_get_headers(proxy_addr, "/item", "localhost", TEST_TRACEPARENT).await;
    assert!(full.to_ascii_lowercase().contains("x-cache: hit"), "{full}");
    let age_full = parse_age(&full);
    assert!(
        (3592..=3596).contains(&age_full) && age_full.abs_diff(age2) <= 1,
        "fast path ({age2}) and full path ({age_full}) must agree on Age"
    );
}

#[tokio::test]
async fn retry_skips_second_upstream_when_backoff_exceeds_retry_window() {
    let first_hits = Arc::new(AtomicUsize::new(0));
    let second_hits = Arc::new(AtomicUsize::new(0));
    let h1 = first_hits.clone();
    let h2 = second_hits.clone();
    let ep1 = spawn_http_mock(move |_, _| {
        h1.fetch_add(1, Ordering::SeqCst);
        http_resp("503 Service Unavailable", "", "first-503")
    })
    .await;
    let ep2 = spawn_http_mock(move |_, _| {
        h2.fetch_add(1, Ordering::SeqCst);
        http_resp("200 OK", "", "second-ok")
    })
    .await;

    let mk_pair = || rr_backend(&[ep1, ep2], "127.0.0.1");
    let mk_retry_route = |id: &str, prefix: &str, backend: &str, timeout, backoff| {
        let mut settings = crate::model::Settings::default();
        settings.proxy_request.next = BTreeSet::from(["http_503".into()]);
        settings.proxy_request.tries = 2;
        settings.proxy_request.timeout = timeout;
        settings.proxy_request.backoff = backoff;
        test_route(
            id,
            PathMatch::NginxPrefix(prefix.into()),
            proxy_action(backend),
            settings,
        )
    };

    let (proxy_addr, _listener) = start_routes_proxy(
        addr("127.0.0.1:18254"),
        vec![("pair_blocked", mk_pair()), ("pair_allowed", mk_pair())],
        vec![
            mk_retry_route(
                "retry-blocked",
                "/blocked",
                "pair_blocked",
                Duration::from_millis(100),
                Duration::from_secs(2),
            ),
            mk_retry_route(
                "retry-allowed",
                "/allowed",
                "pair_allowed",
                Duration::from_millis(500),
                Duration::from_millis(40),
            ),
        ],
    )
    .await;

    // 1. Backoff (2s) exceeds retry window (100ms): must return ep1's 503 without calling ep2.
    let started = Instant::now();
    let resp = test_get(proxy_addr, "/blocked", "localhost").await;
    let elapsed = started.elapsed();
    assert!(
        resp.starts_with("HTTP/1.1 503 Service Unavailable"),
        "{resp}"
    );
    assert_eq!(first_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        second_hits.load(Ordering::SeqCst),
        0,
        "second endpoint must never be contacted when backoff exceeds retry window"
    );
    assert!(
        elapsed < Duration::from_millis(100),
        "abandoned retry should not sleep past retry window (took {elapsed:?})"
    );

    // 2. Backoff (40ms) fits within retry window (500ms): full backoff runs and ep2 succeeds.
    let mut retried_ok = false;
    for _ in 0..2 {
        let before_ep1 = first_hits.load(Ordering::SeqCst);
        let before_ep2 = second_hits.load(Ordering::SeqCst);
        let t0 = Instant::now();
        let resp = test_get(proxy_addr, "/allowed", "localhost").await;
        let dt = t0.elapsed();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("second-ok"),
            "{resp}"
        );
        if first_hits.load(Ordering::SeqCst) > before_ep1
            && second_hits.load(Ordering::SeqCst) > before_ep2
        {
            assert!(
                dt >= Duration::from_millis(35),
                "configured 40ms backoff must execute before retrying (took {dt:?})"
            );
            retried_ok = true;
        }
    }
    assert!(
        retried_ok,
        "expected an attempt starting on ep1 to retry to ep2"
    );
}

#[tokio::test]
async fn streaming_retry_transfers_the_unread_upload_before_backoff() {
    let (first_addr, t1) = spawn_h2c_mock(None, |req| async move {
        // HTTP/2 permits a final response while the upload pipe is still polling.
        tokio::spawn(req.into_body().collect());
        Response::builder()
            .status(503)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;
    let (second_addr, t2) = spawn_h2c_mock(None, |req| async move {
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Response::new(Full::new(body))
    })
    .await;
    let (_dir, mut snapshot) = load_inline_config(
        "stream.conf",
        &format!(
            "http {{
            upstream pair {{ server {first_addr}; server {second_addr}; }}
            server {{ listen 127.0.0.1:18267; location / {{
                proxy_pass http://pair;
                proxy_http_version 2;
                proxy_request_buffering off;
                proxy_next_upstream http_503;
            }} }}
        }}"
        ),
    );
    let address = snapshot.listeners[0].address;
    let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
    route.settings.proxy_request.backoff = Duration::from_millis(200);
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (proxy, _) = start_test_proxy(shared.clone(), address).await;
    let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
    client
        .write_all(
            b"PUT / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while shared.telemetry.upstream_ejections.get() == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    client.write_all(b"upload").await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200") && response.ends_with("upload"),
        "{response}"
    );
    t1.abort();
    t2.abort();
}

#[tokio::test]
async fn expired_gateway_deadline_wins_over_ready_upstream_headers() {
    let dispatched = Arc::new(tokio::sync::Notify::new());
    let notify = dispatched.clone();
    let origin = spawn_http_mock(move |_, _| {
        notify.notify_one();
        http_resp("200 OK", "", "late")
    })
    .await;
    let (_dir, mut snapshot) = load_inline_config(
        "deadline.conf",
        &format!(
            "http {{ server {{ listen 127.0.0.1:18268; location / {{ proxy_pass http://{origin}; }} }} }}"
        ),
    );
    let config = snapshot.listeners[0].clone();
    let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
    let Action::Proxy { backend, .. } = &route.action else {
        panic!()
    };
    let mut policy = crate::gateway::Policy::default();
    policy.backends.push((Some(backend.clone()), 1));
    policy.timeouts.backend_request = Some(Duration::from_millis(150));
    route.settings.gateway = Some(policy);
    let listener = Listener::for_test(crate::runtime::Shared::for_test(snapshot), config);
    let request = Request::builder()
        .version(http::Version::HTTP_2)
        .uri("http://app.test/")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let response = serve(&listener, request, origin, Arc::new(Connection::default()));
    tokio::pin!(response);
    tokio::select! {
        biased;
        _ = dispatched.notified() => {}
        result = &mut response => panic!("unexpected early status {}", result.unwrap().status()),
    }
    // The HTTP client driver can receive a complete response while the
    // request task is not scheduled. No downstream headers have been sent.
    tokio::time::sleep(Duration::from_millis(180)).await;
    let response = response.await.unwrap();
    assert_eq!(response.status(), 504);
    response.into_body().collect().await.unwrap();
}

#[tokio::test]
async fn security_policy_freshness_fail_closed_and_recovery_respects_mode_off_and_retain() {
    use crate::defense::{DefenseMode, DefensePolicy, FreshnessPolicy, StaleAction};

    let (_dir, mut snapshot) = load_inline_config(
        "freshness.conf",
        "http { server { listen 127.0.0.1:18279; \
         location /strict { return 200 \"strict-ok\"; } \
         location /retain { return 200 \"retain-ok\"; } \
         } }",
    );
    let config = snapshot.listeners[0].clone();
    for route in &mut snapshot.hosts[0].routes {
        let r = Arc::make_mut(route);
        if r.matcher.path() == "/strict" {
            let pol = DefensePolicy {
                mode: DefenseMode::Off,
                freshness: FreshnessPolicy {
                    max_stale_seconds: 30,
                    on_stale: StaleAction::FailClosed,
                },
                ..Default::default()
            };
            r.settings.defense = Some(pol.compile(None, None).unwrap());
        } else {
            let pol = DefensePolicy {
                mode: DefenseMode::Enforce,
                freshness: FreshnessPolicy {
                    max_stale_seconds: 30,
                    on_stale: StaleAction::Retain,
                },
                ..Default::default()
            };
            r.settings.defense = Some(pol.compile(None, None).unwrap());
        }
    }
    let shared = crate::runtime::Shared::for_test(snapshot);
    let listener = Listener::for_test(shared.clone(), config);
    let peer = addr("127.0.0.1:41234");
    let send = |path: &str| {
        let req = Request::builder()
            .header("host", "app.test")
            .uri(path)
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        serve(&listener, req, peer, Arc::new(Connection::default()))
    };

    // Healthy control-plane watch: both /strict (mode=Off + failClosed) and /retain succeed.
    assert_eq!(shared.telemetry.controller.config_fresh.get(), 1);
    assert_eq!(send("/strict").await.unwrap().status(), 200);
    assert_eq!(send("/retain").await.unwrap().status(), 200);

    // Control-plane SecurityPolicy watch stale for 45s (> 30s contract): /strict fails closed (503)
    // even though WAF mode == Off, while /retain keeps serving last-known-good (200).
    let now = crate::defense::gossip::now_unix_secs() as i64;
    shared
        .telemetry
        .controller
        .mark_security_unhealthy_at(now - 45);
    shared.telemetry.controller.refresh_freshness();
    assert_eq!(shared.telemetry.controller.config_fresh.get(), 0);
    assert!(shared.telemetry.controller.security_stale_seconds(now) >= 45);

    let strict_resp = send("/strict").await.unwrap();
    assert_eq!(strict_resp.status(), 503);
    let strict_body = String::from_utf8(
        strict_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(strict_body.contains("freshness"));
    assert_eq!(shared.telemetry.controller.stale_policy_rejections.get(), 1);
    assert_eq!(send("/retain").await.unwrap().status(), 200);

    // Watch recovers: config_fresh returns to 1 and /strict immediately resumes serving 200.
    shared.telemetry.controller.mark_security_healthy();
    assert_eq!(shared.telemetry.controller.config_fresh.get(), 1);
    assert_eq!(send("/strict").await.unwrap().status(), 200);
}

#[tokio::test]
async fn only_native_gateway_status_retries_can_reuse_a_single_endpoint() {
    for native in [false, true] {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let origin = spawn_http_mock(move |_, _| {
            let status = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                "503 Service Unavailable"
            } else {
                "200 OK"
            };
            http_resp(status, "", "")
        })
        .await;
        let (_dir, mut snapshot) = load_inline_config(
            "retry.conf",
            &format!(
                "http {{ server {{ listen 127.0.0.1:18265; location / {{ proxy_pass http://{origin}; proxy_next_upstream http_503; proxy_next_upstream_tries 2; }} }} }}"
            ),
        );
        let address = snapshot.listeners[0].address;
        let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
        let Action::Proxy { backend, .. } = &route.action else {
            panic!()
        };
        let rule = serde_json::from_value(serde_json::json!({
            "retry": native.then(|| serde_json::json!({"codes":[503], "attempts":1}))
        }))
        .unwrap();
        let mut policy = crate::gateway::routes::filters(&rule, 80, true).unwrap();
        policy.backends.push((Some(backend.clone()), 1));
        route.settings.gateway = Some(policy);
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy, _) = start_test_proxy(shared.clone(), address).await;
        let response = test_get(proxy, "/", "app.test").await;
        assert_eq!(calls.load(Ordering::SeqCst), if native { 2 } else { 1 });
        assert!(
            response.starts_with(if native {
                "HTTP/1.1 200"
            } else {
                "HTTP/1.1 503"
            }),
            "{response}"
        );
        assert_eq!(
            shared.telemetry.upstream_ejections.get(),
            u64::from(!native)
        );
    }
}

#[tokio::test]
async fn gateway_default_cache_key_isolates_different_ports_of_same_service() {
    let ep80 =
        spawn_http_mock(|_, _| http_resp("200 OK", "Cache-Control: max-age=60\r\n", "from-80"))
            .await;
    let ep81 =
        spawn_http_mock(|_, _| http_resp("200 OK", "Cache-Control: max-age=60\r\n", "from-81"))
            .await;

    let service: Arc<k8s_openapi::api::core::v1::Service> = Arc::new(
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "catalog", "namespace": "default", "uid": "cat-uid"},
            "spec": {"ports": [{"name": "p80", "port": 80}, {"name": "p81", "port": 81}]}
        }))
        .unwrap(),
    );
    let slice: Arc<k8s_openapi::api::discovery::v1::EndpointSlice> = Arc::new(
        serde_json::from_value(serde_json::json!({
            "metadata": {
                "namespace": "default",
                "labels": {"kubernetes.io/service-name": "catalog"},
                "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "catalog", "uid": "cat-uid"}]
            },
            "addressType": "IPv4",
            "ports": [{"name": "p80", "port": ep80.port()}, {"name": "p81", "port": ep81.port()}],
            "endpoints": [{"addresses": ["127.0.0.1"]}]
        }))
        .unwrap(),
    );
    let services = [service];
    let slices = [slice];
    let index = crate::ingress::BackendResources::new(&services, &slices);
    let ref80 =
        serde_json::from_value(serde_json::json!({"name": "catalog", "port": {"number": 80}}))
            .unwrap();
    let ref81 =
        serde_json::from_value(serde_json::json!({"name": "catalog", "port": {"number": 81}}))
            .unwrap();
    let (b80, w80) = index.resolve("default", &ref80);
    let (b81, w81) = index.resolve("default", &ref81);
    assert!(w80.is_none() && w81.is_none());

    let cache_dir = tempfile::tempdir().unwrap();
    let zone_cfg = test_cache_zone("gwzone", &cache_dir);
    let listen_addr = addr("127.0.0.1:18255");
    let build_snap = |backend_key: &str| {
        let mut settings = test_cache_settings(zone_cfg.clone(), |_| {});
        settings.gateway = Some(crate::gateway::routes::Policy {
            backends: vec![(Some(backend_key.into()), 1)],
            ..Default::default()
        });
        test_snapshot(
            listen_addr,
            vec![
                (
                    "cat80",
                    Arc::new(b80.transport(false, b80.hostname.clone(), b80.host_header.clone())),
                ),
                (
                    "cat81",
                    Arc::new(b81.transport(false, b81.hostname.clone(), b81.host_header.clone())),
                ),
            ],
            vec![test_route(
                &format!("gw-{backend_key}"),
                PathMatch::NginxPrefix("/catalog".into()),
                Action::Unavailable,
                settings,
            )],
        )
    };

    let shared = crate::runtime::Shared::for_test(build_snap("cat80"));
    let (proxy_addr, _listener) = start_test_proxy(shared.clone(), listen_addr).await;

    let r1 = test_get(proxy_addr, "/catalog", "localhost").await;
    assert!(
        r1.ends_with("from-80") && r1.to_ascii_lowercase().contains("x-cache: miss"),
        "{r1}"
    );
    let r2 = test_get(proxy_addr, "/catalog", "localhost").await;
    assert!(
        r2.ends_with("from-80") && r2.to_ascii_lowercase().contains("x-cache: hit"),
        "{r2}"
    );

    // Switch the route to port 81 of the same Service; must NOT serve port 80's cached body.
    shared.publish(build_snap("cat81")).unwrap();
    let r3 = test_get(proxy_addr, "/catalog", "localhost").await;
    assert!(
        r3.ends_with("from-81") && r3.to_ascii_lowercase().contains("x-cache: miss"),
        "{r3}"
    );
    let r4 = test_get(proxy_addr, "/catalog", "localhost").await;
    assert!(
        r4.ends_with("from-81") && r4.to_ascii_lowercase().contains("x-cache: hit"),
        "{r4}"
    );
}

#[tokio::test]
async fn pass_script_preserves_rewrite_break_path_and_query() {
    let seen_uri = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_srv = seen_uri.clone();
    let upstream = spawn_http_mock(move |_, req| {
        *seen_srv.lock().unwrap() = req.lines().next().unwrap_or("").to_owned();
        http_resp("200 OK", "", "ok")
    })
    .await;

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let pass_script = compiler
        .from_bytes(b"function on_request() return route.pass() end", false)
        .unwrap();
    let mut settings = crate::model::Settings::default();
    settings.rewrites.push(crate::model::RewriteRule {
        regex: crate::regex_util::BoundedRegex::compile("^/with/(.+)$", false).unwrap(),
        replacement: "/orders/$1?v=2".into(),
        flag: crate::model::RewriteFlag::Break,
    });
    let route = script_route(
        "rewrite-pass-script",
        PathMatch::NginxPrefix("/with/".into()),
        proxy_action("api"),
        settings,
        pass_script,
        None,
    );
    let (proxy_addr, _listener) = start_routes_proxy(
        addr("127.0.0.1:18256"),
        vec![("api", rr_backend(&[upstream], "127.0.0.1"))],
        vec![route],
    )
    .await;

    let resp = test_req(
        proxy_addr,
        "POST",
        "/with/42?src=web",
        "localhost",
        "",
        "body",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
    assert_eq!(
        *seen_uri.lock().unwrap(),
        "POST /orders/42?v=2&src=web HTTP/1.1",
        "pass-through script must not wipe rewrite...break path and query"
    );
}

#[tokio::test]
async fn plain_fast_path_preserves_script_upstream_header_overrides() {
    let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let cap_srv = captured.clone();
    let upstream = spawn_http_mock(move |_, req| {
        cap_srv.lock().unwrap().push(req);
        http_resp("200 OK", "", "ok")
    })
    .await;

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let script = compiler
        .from_bytes(
            br#"
            function on_request()
                req.set_header("Host", "catalog-v2.local")
                req.set_header("X-Format", "json")
                req.remove_header("X-Legacy")
                return route.pass()
            end
            "#,
            false,
        )
        .unwrap();
    let mut settings = no_log_settings();
    settings.request_headers = vec![
        ("Host".into(), "app".into()),
        ("X-Format".into(), "csv".into()),
        ("X-Legacy".into(), "yes".into()),
    ];
    let route = script_route(
        "script-headers",
        PathMatch::NginxPrefix("/".into()),
        proxy_action("app"),
        settings,
        script,
        None,
    );
    let (proxy_addr, listener) = start_routes_proxy(
        addr("127.0.0.1:18257"),
        vec![("app", rr_backend(&[upstream], "app"))],
        vec![route],
    )
    .await;

    assert!(
        is_plain_fast_path(&listener, "/items", "public.local"),
        "route must stay on HTTP/1.1 fast path"
    );

    // Plain HTTP/1.1 fast path
    let r_fast =
        test_get_headers(proxy_addr, "/items", "public.local", "X-Legacy: client\r\n").await;
    assert!(r_fast.starts_with("HTTP/1.1 200 OK"), "{r_fast}");

    // Full path via traceparent
    let r_full = test_get_headers(
        proxy_addr,
        "/items",
        "public.local",
        &format!("X-Legacy: client\r\n{TEST_TRACEPARENT}"),
    )
    .await;
    assert!(r_full.starts_with("HTTP/1.1 200 OK"), "{r_full}");

    let seen = captured.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for (label, raw) in [("fast", &seen[0]), ("full", &seen[1])] {
        let lower = raw.to_ascii_lowercase();
        assert!(
            lower.contains("host: catalog-v2.local\r\n"),
            "{label} path lost script Host override: {raw}"
        );
        assert!(
            lower.contains("x-format: json\r\n"),
            "{label} path lost script X-Format override: {raw}"
        );
        assert!(
            !lower.contains("x-legacy:"),
            "{label} path failed to remove X-Legacy: {raw}"
        );
    }
}

#[tokio::test]
async fn static_fast_path_with_script_serves_decoded_percent_encoded_filename() {
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("files");
    std::fs::create_dir_all(&files).unwrap();
    std::fs::write(files.join("daily report.txt"), "space-file").unwrap();
    std::fs::write(files.join("daily%20report.txt"), "literal-percent-file").unwrap();
    std::fs::write(files.join("renamed target.txt"), "rewritten-space-file").unwrap();

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let pass_script = compiler
        .from_bytes(b"function on_request() return route.pass() end", false)
        .unwrap();
    let rewrite_script = compiler
        .from_bytes(
            b"function on_request() req.set_path(\"/files/renamed target.txt\") return route.pass() end",
            false,
        )
        .unwrap();

    let settings = crate::model::Settings {
        root: dir.path().to_path_buf(),
        access_log: None,
        ..Default::default()
    };
    let (proxy_addr, listener) = start_routes_proxy(
        addr("127.0.0.1:18258"),
        vec![],
        vec![
            script_route(
                "static-pass",
                PathMatch::NginxPrefix("/files/".into()),
                Action::Static,
                settings.clone(),
                pass_script,
                None,
            ),
            script_route(
                "static-rewrite",
                PathMatch::NginxPrefix("/rewrite/".into()),
                Action::Static,
                settings,
                rewrite_script,
                None,
            ),
        ],
    )
    .await;

    assert!(is_plain_fast_path(
        &listener,
        "/files/daily%20report.txt",
        "localhost"
    ));

    // Plain HTTP/1.1 fast path must serve "daily report.txt", not "daily%20report.txt".
    let r_fast = test_get(proxy_addr, "/files/daily%20report.txt", "localhost").await;
    assert!(
        r_fast.starts_with("HTTP/1.1 200 OK") && r_fast.ends_with("space-file"),
        "fast path returned wrong file: {r_fast}"
    );

    // Full path via traceparent agrees.
    let r_full = test_get_headers(
        proxy_addr,
        "/files/daily%20report.txt",
        "localhost",
        TEST_TRACEPARENT,
    )
    .await;
    assert!(
        r_full.starts_with("HTTP/1.1 200 OK") && r_full.ends_with("space-file"),
        "full path returned wrong file: {r_full}"
    );

    // Script explicitly rewriting to a path containing spaces serves the decoded target file.
    let r_rewritten = test_get(proxy_addr, "/rewrite/anything", "localhost").await;
    assert!(
        r_rewritten.starts_with("HTTP/1.1 200 OK") && r_rewritten.ends_with("rewritten-space-file"),
        "rewritten static path failed: {r_rewritten}"
    );
}

#[tokio::test]
async fn rollout_trips_automatic_rollback_on_canary_503_no_endpoints_and_504_backend_deadline() {
    // Healthy fallback upstream returning 200 "fallback".
    let fallback_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "fallback")).await;

    // Slow canary upstream that exceeds 80 ms backendRequest deadline.
    let slow_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_sock.local_addr().unwrap();
    let slow_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = slow_sock.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = s
                    .write_all(http_resp("200 OK", "", "canary").as_bytes())
                    .await;
            });
        }
    });

    let rollouts = crate::rollout::Rollouts::default();
    let policy = crate::rollout::Policy::parse(
        r#"{
            "revision": "rev-1",
            "backends": [
                {"service": "stable", "weight": 0},
                {"service": "canary", "weight": 100}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": 2,
                "error_percent": 50,
                "window_seconds": 60
            }
        }"#,
    )
    .unwrap();
    let rollout_503 = rollouts.get_for(
        "HTTPRoute",
        "default/no-ep",
        "uid-503",
        policy.clone(),
        BTreeMap::from([
            ("stable".into(), "stable".into()),
            ("canary".into(), "canary_empty".into()),
        ]),
    );
    let rollout_504 = rollouts.get_for(
        "HTTPRoute",
        "default/timeout",
        "uid-504",
        policy,
        BTreeMap::from([
            ("stable".into(), "stable".into()),
            ("canary".into(), "canary_slow".into()),
        ]),
    );

    let mut gw_504_policy = crate::gateway::Policy::default();
    gw_504_policy.timeouts.backend_request = Some(Duration::from_millis(80));
    gw_504_policy.backends = vec![(Some("canary_slow".into()), 1)];

    let (proxy_addr, _listener) = start_routes_proxy(
        addr("127.0.0.1:18259"),
        vec![
            ("stable", test_backend(fallback_addr, "stable", "stable")),
            (
                "canary_empty",
                Arc::new(crate::backend::Backend::new(
                    vec![],
                    false,
                    "canary-empty".into(),
                    "canary-empty".into(),
                )),
            ),
            (
                "canary_slow",
                test_backend(slow_addr, "canary-slow", "canary-slow"),
            ),
        ],
        vec![
            Arc::new(crate::model::Route {
                rollout: Some(rollout_503.clone()),
                allowed_backends: BTreeMap::from([
                    ("stable".into(), "stable".into()),
                    ("canary_empty".into(), "canary_empty".into()),
                ]),
                ..test_route_raw(
                    "rollout-503",
                    PathMatch::NginxPrefix("/no-ep".into()),
                    proxy_action("canary_empty"),
                    no_log_settings(),
                )
            }),
            Arc::new(crate::model::Route {
                rollout: Some(rollout_504.clone()),
                allowed_backends: BTreeMap::from([
                    ("stable".into(), "stable".into()),
                    ("canary_slow".into(), "canary_slow".into()),
                ]),
                ..test_route_raw(
                    "rollout-504",
                    PathMatch::NginxPrefix("/timeout".into()),
                    Action::Unavailable,
                    crate::model::Settings {
                        gateway: Some(gw_504_policy),
                        access_log: None,
                        ..Default::default()
                    },
                )
            }),
        ],
    )
    .await;

    // 503 (no ready endpoints): 2 failures must trip automatic rollback, 3rd hits fallback.
    for _ in 0..2 {
        let r = test_get(proxy_addr, "/no-ep", "localhost").await;
        assert!(r.starts_with("HTTP/1.1 503"), "expected 503, got: {r}");
    }
    assert!(
        rollout_503.diagnostic()["rolled_back"].as_bool().unwrap(),
        "expected rollback after 503s: {}",
        rollout_503.diagnostic()
    );
    assert_eq!(rollout_503.diagnostic()["samples"], 2);
    let r_after_503 = test_get(proxy_addr, "/no-ep", "localhost").await;
    assert!(
        r_after_503.starts_with("HTTP/1.1 200 OK") && r_after_503.ends_with("fallback"),
        "expected fallback 200 after rollback, got: {r_after_503}"
    );

    // 504 (backendRequest deadline exceeded): 2 failures must trip rollback, 3rd hits fallback.
    for _ in 0..2 {
        let r = test_get(proxy_addr, "/timeout", "localhost").await;
        assert!(r.starts_with("HTTP/1.1 504"), "expected 504, got: {r}");
    }
    assert!(
        rollout_504.diagnostic()["rolled_back"].as_bool().unwrap(),
        "expected rollback after 504s: {}",
        rollout_504.diagnostic()
    );
    assert_eq!(rollout_504.diagnostic()["samples"], 2);
    let r_after_504 = test_get(proxy_addr, "/timeout", "localhost").await;
    assert!(
        r_after_504.starts_with("HTTP/1.1 200 OK") && r_after_504.ends_with("fallback"),
        "expected fallback 200 after 504 rollback, got: {r_after_504}"
    );

    slow_srv.abort();
}

#[tokio::test]
async fn health_checked_upstream_shares_inflight_budget_between_proxy_and_script() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let arrived = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let arrived_srv = arrived.clone();
    let release_srv = release.clone();
    let in_flight_srv = in_flight.clone();
    let max_seen_srv = max_seen.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream.accept().await {
            let arrived = arrived_srv.clone();
            let release = release_srv.clone();
            let in_flight = in_flight_srv.clone();
            let max_seen = max_seen_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /health ") {
                    let _ = s.write_all(http_resp("200 OK", "", "ok").as_bytes()).await;
                    return;
                }
                let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                max_seen.fetch_max(cur, Ordering::AcqRel);
                if req.starts_with("GET /normal/slow ") {
                    arrived.notify_one();
                    release.notified().await;
                }
                in_flight.fetch_sub(1, Ordering::AcqRel);
                let _ = s.write_all(http_resp("200 OK", "", "ok").as_bytes()).await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("select.rgl"),
        "function on_request() return route.proxy(\"app\") end\n",
    )
    .unwrap();
    let conf_path = dir.path().join("rgnix.conf");
    let listen_addr = addr("127.0.0.1:18260");
    std::fs::write(
        &conf_path,
        format!(
            r#"
events {{}}
http {{
upstream app {{
    server {up_addr};
    rgnix_health_check /health interval=1s timeout=1s status=200;
    rgnix_max_inflight 1;
}}
server {{
    listen {listen_addr};
    access_log off;
    location /normal {{ proxy_pass http://app; }}
    location /script {{ rgnix_script select.rgl; }}
}}
}}
"#
        ),
    )
    .unwrap();

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let snapshot = crate::config::load(&conf_path, &compiler, 1).unwrap();
    let normal_key = match &snapshot.hosts[0].routes[0].action {
        Action::Proxy { backend, .. } => backend.clone(),
        _ => panic!("expected proxy route"),
    };
    let script_key = snapshot.hosts[0].routes[1].allowed_backends["app"].clone();
    assert_eq!(normal_key, script_key);
    assert!(Arc::ptr_eq(
        &snapshot.backends[&normal_key],
        &snapshot.backends[&script_key]
    ));

    // Run one health probe so the active-health-checked backend becomes ready.
    snapshot.backends[&normal_key].maintain(None).await;

    let shared = crate::runtime::Shared::for_test(snapshot);
    let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

    // Hold the sole inflight slot with a slow /normal request.
    let slow_task = tokio::spawn(test_get(proxy_addr, "/normal/slow", "localhost"));
    arrived.notified().await;

    let normal_blocked = test_get(proxy_addr, "/normal/second", "localhost").await;
    assert!(
        normal_blocked.starts_with("HTTP/1.1 503"),
        "expected normal proxy 503 while slot held, got: {normal_blocked}"
    );

    let script_blocked = test_get(proxy_addr, "/script/second", "localhost").await;
    assert!(
        script_blocked.starts_with("HTTP/1.1 503"),
        "expected script proxy 503 while slot held, got: {script_blocked}"
    );

    release.notify_one();
    let slow_resp = slow_task.await.unwrap();
    assert!(slow_resp.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(max_seen.load(Ordering::Acquire), 1);

    let script_after = test_get(proxy_addr, "/script/after", "localhost").await;
    assert!(
        script_after.starts_with("HTTP/1.1 200 OK"),
        "expected script proxy 200 after slot freed, got: {script_after}"
    );
    srv.abort();
}

#[tokio::test]
async fn standalone_defense_uses_plain_fast_path_for_clean_and_blocks_header_uri_attacks() {
    let dir = tempfile::tempdir().unwrap();
    let policy_path = dir.path().join("waf.json");
    let mut policy = crate::defense::DefensePolicy {
        mode: crate::defense::DefenseMode::Enforce,
        ..Default::default()
    };
    policy.waf.rulesets = crate::defense::waf::ALL_RULESETS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    policy.waf.thresholds.block = 5;
    policy.waf.body_inspect.mode = "off".into();
    policy.taint.response_feedback.enabled = true;
    policy.taint.response_feedback.not_found_threshold = 2;
    policy.taint.response_feedback.taint_points = 10;
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();

    let upstream = spawn_http_mock(|_, req| {
        if req.contains("GET /missing ") {
            http_resp("404 Not Found", "", "nope")
        } else {
            http_resp("200 OK", "", "ok-backend")
        }
    })
    .await;

    let listen_addr = addr("127.0.0.1:18259");
    let conf_path = dir.path().join("rgnix.conf");
    std::fs::write(
        &conf_path,
        format!(
            r#"
events {{}}
http {{
    upstream app {{ server {upstream}; }}
    server {{
        listen {listen_addr};
        server_name localhost;
        access_log off;
        location / {{
            rgnix_defense_policy {};
            proxy_pass http://app;
        }}
        location = /ret {{
            rgnix_defense_policy {};
            return 200 ok;
        }}
    }}
}}
"#,
            policy_path.display(),
            policy_path.display()
        ),
    )
    .unwrap();

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let snapshot = crate::config::load(&conf_path, &compiler, 1).unwrap();
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (proxy_addr, listener) = start_test_proxy(shared.clone(), listen_addr).await;

    // Clean GET requests stay on the zero-copy `plain.rs` fast path.
    assert!(
        is_plain_fast_path(&listener, "/items", "localhost"),
        "clean GET on defense route must stay on plain.rs fast path"
    );
    assert!(
        is_plain_fast_path(&listener, "/ret", "localhost"),
        "clean return route with defense must stay on plain.rs fast path"
    );

    let clean = test_get(proxy_addr, "/items", "localhost").await;
    assert!(clean.starts_with("HTTP/1.1 200 OK") && clean.ends_with("ok-backend"));
    let ret = test_get(proxy_addr, "/ret", "localhost").await;
    assert!(ret.starts_with("HTTP/1.1 200 OK") && ret.ends_with("ok"));

    // URI SQLi attack falls back to `serve_full` and is blocked with 403.
    let sqli = test_get(
        proxy_addr,
        "/items?id=1%20UNION%20SELECT%201,2",
        "localhost",
    )
    .await;
    assert!(
        sqli.starts_with("HTTP/1.1 403"),
        "URI SQLi must be blocked with 403, got: {sqli}"
    );

    // Regression test for standalone `original_headers`: User-Agent & Cookie attacks MUST
    // NOT be dropped when falling back to `serve_full` on standalone non-script routes!
    let scanner = test_get_headers(
        proxy_addr,
        "/items",
        "localhost",
        "User-Agent: sqlmap/1.8\r\n",
    )
    .await;
    assert!(
        scanner.starts_with("HTTP/1.1 403"),
        "Scanner User-Agent must be blocked on standalone route, got: {scanner}"
    );
    let cookie_sqli = test_get_headers(
        proxy_addr,
        "/items",
        "localhost",
        "Cookie: sid=1' OR '1'='1\r\n",
    )
    .await;
    assert!(
        cookie_sqli.starts_with("HTTP/1.1 403"),
        "Cookie SQLi must be blocked on standalone route, got: {cookie_sqli}"
    );

    // Confirm defense telemetry counter recorded fast-path allows on both proxy & return routes.
    let snap_now = shared.snapshot.load();
    let proxy_route_id = &snap_now.hosts[0].routes[0].id;
    let ret_route_id = &snap_now.hosts[0].routes[1].id;
    let proxy_allow = shared
        .telemetry
        .defense_evaluations
        .with_label_values(&[proxy_route_id.as_str(), "enforce", "allow"])
        .get();
    let ret_allow = shared
        .telemetry
        .defense_evaluations
        .with_label_values(&[ret_route_id.as_str(), "enforce", "allow"])
        .get();
    assert!(
        proxy_allow >= 1 && ret_allow >= 1,
        "expected fast-path allow counts >= 1, got proxy={proxy_allow} ret={ret_allow}"
    );
}
