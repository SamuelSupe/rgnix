use super::*;

async fn start_real_listener(
    shared: Arc<crate::runtime::Shared>,
    config: crate::model::Listener,
) -> (
    SocketAddr,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    use crate::runtime::BackgroundService as _;
    let std_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    std_sock.set_nonblocking(true).unwrap();
    let bound = std_sock.local_addr().unwrap();
    let listener = crate::proxy::hyper::Listener::for_test_bound(shared, config, std_sock);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        listener.start(stop_rx).await;
    });
    (bound, stop_tx, task)
}

#[tokio::test]
async fn h2_zero_request_and_idle_ping_connections_expire_and_release_handshakes() {
    let listen_addr = addr("127.0.0.1:18301");
    let listener_cfg = test_listener_h2(listen_addr, true);
    let mut settings = no_log_settings();
    settings.client_header_timeout = Duration::from_millis(200);
    settings.keepalive = Duration::from_millis(200);
    let route = return_route(
        "h2-idle",
        PathMatch::NginxPrefix("/".into()),
        200,
        "pong",
        settings,
    );
    let snapshot = snapshot_with_listener(listener_cfg.clone(), vec![], vec![route]);
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (bound, stop_tx, task) = start_real_listener(shared.clone(), listener_cfg).await;

    // 1. Zero-request H2 client sending PING frames every 40ms MUST still expire at
    // client_header_timeout (200ms) and release its handshake slot.
    {
        let mut tcp = tokio::net::TcpStream::connect(bound).await.unwrap();
        // H2 client preface + empty SETTINGS frame (9 bytes).
        tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
        let ping_frame = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut closed = false;
        let mut scratch = [0u8; 256];
        while Instant::now() < deadline {
            if tcp.write_all(&ping_frame).await.is_err() {
                closed = true;
                break;
            }
            match tokio::time::timeout(Duration::from_millis(40), tcp.read(&mut scratch)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(
            closed,
            "zero-request H2 client answering/sending PINGs must expire at client_header_timeout"
        );
    }
    // Wait briefly for server task cleanup and verify handshake slot was released.
    for _ in 0..40 {
        if shared.telemetry.traffic.hyper_pending.get() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        shared.telemetry.traffic.hyper_pending.get(),
        0,
        "expired zero-request H2 connection must release hyper_pending handshake lease"
    );

    // 2. Post-request idle H2 connection receiving PINGs every 40ms MUST expire at keepalive (200ms).
    {
        let stream =
            hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(bound).await.unwrap());
        let (mut sender, mut conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .timer(hyper_util::rt::TokioTimer::new())
                .keep_alive_interval(Duration::from_millis(40))
                .keep_alive_while_idle(true)
                .handshake::<_, http_body_util::Empty<Bytes>>(stream)
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = (&mut conn).await;
        });
        let req = Request::builder()
            .uri("http://example.test/")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"pong");

        // Keep `sender` alive (idle connection, 0 active streams, client sending PINGs every 40ms).
        assert!(
            tokio::time::timeout(Duration::from_secs(2), conn_task)
                .await
                .is_ok(),
            "idle H2 connection must expire after keepalive even when PINGs flow"
        );
        drop(sender);
    }

    stop_real_listener(stop_tx, task).await;
}

#[tokio::test]
async fn h2_server_and_h2_upstream_accept_headers_above_16k_up_to_64k() {
    // Start an h2c upstream server that accepts 64 KiB headers and echoes a ~28 KiB response header.
    let (up_addr, up_task) = spawn_h2c_mock(Some(65536), |req| async move {
        let count = req
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str().starts_with("x-req-big-"))
            .count();
        let mut builder = Response::builder().status(200);
        for i in 0..28 {
            builder = builder.header(format!("x-resp-big-{i:02}"), "r".repeat(900));
        }
        builder
            .body(Full::new(Bytes::from(format!("hdrs={count}"))))
            .unwrap()
    })
    .await;

    let listen_addr = addr("127.0.0.1:18302");
    let listener_cfg = test_listener_h2(listen_addr, true);
    let mut settings = no_log_settings();
    settings.upstream.protocol = crate::upstream::Protocol::Http2;
    let mut backend = crate::backend::Backend::new(
        vec![crate::model::Endpoint {
            address: up_addr,
            weight: 1,
        }],
        false,
        "up.test".into(),
        "up.test".into(),
    );
    backend.profile.protocol = crate::upstream::Protocol::Http2;
    let route = test_route(
        "h2-big-hdrs",
        PathMatch::NginxPrefix("/".into()),
        proxy_action("up"),
        settings,
    );
    let snapshot = snapshot_with_listener(
        listener_cfg.clone(),
        vec![("up", Arc::new(backend))],
        vec![route],
    );
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

    let (mut sender, conn_task) = connect_h2(bound, Some(65536)).await;
    let mut req_builder = Request::builder().uri("http://up.test/big");
    // ~26 KiB request headers (> 16 KiB hyper default, < 64 KiB configured limit).
    for i in 0..28 {
        req_builder = req_builder.header(format!("x-req-big-{i:02}"), "q".repeat(900));
    }
    let resp = sender
        .send_request(
            req_builder
                .body(http_body_util::Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()
            .get("x-resp-big-27")
            .and_then(|v| v.to_str().ok()),
        Some("r".repeat(900).as_str())
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"hdrs=28");

    drop(sender);
    let _ = stop_tx.send(true);
    conn_task.abort();
    up_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

#[tokio::test]
async fn proxy_trusted_pp_listener_exempts_lb_and_rekeys_admission_on_real_client_ip() {
    let listen_addr = addr("127.0.0.1:18303");
    let listener_cfg = pp_listener_cfg(listen_addr, "127.0.0.1/32");
    let route = return_route(
        "pp-adm",
        PathMatch::NginxPrefix("/".into()),
        200,
        "ok",
        no_log_settings(),
    );
    let snapshot = snapshot_with_listener(listener_cfg.clone(), vec![], vec![route]);
    let mut limits = crate::proxy::hyper::admission::test_limits();
    limits.hyper_max_connections = 10;
    limits.hyper_max_connections_per_ip = 1;
    limits.hyper_max_handshakes = 10;
    limits.hyper_max_handshakes_per_ip = 1;
    let telemetry = crate::proxy::hyper::admission::test_telemetry();
    let mut shared_val = Arc::try_unwrap(crate::runtime::Shared::for_test(snapshot))
        .ok()
        .unwrap();
    shared_val.hyper_admission =
        crate::proxy::hyper::admission::Admission::new(&limits, 1, telemetry);
    let shared = Arc::new(shared_val);
    let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

    // Open 2 simultaneous connections from the same trusted LB IP (127.0.0.1) with
    // distinct PROXY protocol client IPs; both must succeed despite per_ip=1 & handshake_ip=1.
    let mut c1 = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut c2 = tokio::net::TcpStream::connect(bound).await.unwrap();
    c1.write_all(b"PROXY TCP4 198.51.100.1 10.0.0.1 50001 80\r\n")
        .await
        .unwrap();
    c2.write_all(b"PROXY TCP4 198.51.100.2 10.0.0.1 50002 80\r\n")
        .await
        .unwrap();
    c1.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    c2.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
        .await
        .unwrap();
    let mut b1 = [0u8; 256];
    let mut b2 = [0u8; 256];
    let n1 = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut b1))
        .await
        .unwrap()
        .unwrap();
    let n2 = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut b2))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&b1[..n1]).starts_with("HTTP/1.1 200"));
    assert!(String::from_utf8_lossy(&b2[..n2]).starts_with("HTTP/1.1 200"));

    // A 2nd simultaneous connection carrying the SAME real client IP (198.51.100.1)
    // must be rejected on rekey because hyper_max_connections_per_ip = 1.
    let mut c3 = tokio::net::TcpStream::connect(bound).await.unwrap();
    c3.write_all(b"PROXY TCP4 198.51.100.1 10.0.0.1 50003 80\r\nGET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut b3 = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), c3.read_to_end(&mut b3)).await;
    assert!(
        b3.is_empty(),
        "second concurrent connection for same PP client IP must be rejected on rekey, got {:?}",
        String::from_utf8_lossy(&b3)
    );

    drop((c1, c2, c3));
    stop_real_listener(stop_tx, task).await;
}

#[tokio::test]
async fn plain_static_does_not_cache_unsettled_file_on_same_length_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("app.txt");
    let fixed_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::write(&file_path, b"VERSION1").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();

    let listen_addr = addr("127.0.0.1:18304");
    let mut settings = no_log_settings();
    settings.root = dir.path().to_path_buf();
    let route = test_route(
        "plain-static",
        PathMatch::NginxPrefix("/".into()),
        Action::Static,
        settings,
    );
    let (proxy_addr, listener) = start_routes_proxy(listen_addr, vec![], vec![route]).await;
    assert!(is_plain_fast_path(&listener, "/app.txt", "static.test"));

    let r1 = test_get(proxy_addr, "/app.txt", "static.test").await;
    assert!(
        r1.starts_with("HTTP/1.1 200") && r1.ends_with("VERSION1"),
        "{r1}"
    );

    // Immediate same-length overwrite preserving mtime while unsettled (< 1s):
    // plain static cache MUST NOT serve stale VERSION1 bytes.
    std::fs::write(&file_path, b"VERSION2").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_modified(fixed_mtime)
        .unwrap();
    let r2 = test_get(proxy_addr, "/app.txt", "static.test").await;
    assert!(
        r2.starts_with("HTTP/1.1 200") && r2.ends_with("VERSION2"),
        "{r2}"
    );
}

#[tokio::test]
async fn plain_path_logs_proxy_address_and_honors_script_bypass_error_policy_and_capabilities() {
    // (a) Plain access log records proxy_address behind PROXY protocol (not 127.0.0.1).
    let log_dir = tempfile::tempdir().unwrap();
    let json_log = log_dir.path().join("pp-plain.log");
    let pp_listen_addr = addr("127.0.0.1:18305");
    let pp_listener_cfg = pp_listener_cfg(pp_listen_addr, "127.0.0.1/32");
    let mut log_settings = crate::model::Settings {
        access_log: Some(json_log.clone()),
        ..Default::default()
    };
    log_settings.log_policy.json = true;
    let pp_route = return_route(
        "pp-log",
        PathMatch::Exact("/pp".into()),
        200,
        "pp-ok",
        log_settings,
    );
    let pp_snap = snapshot_with_listener(pp_listener_cfg.clone(), vec![], vec![pp_route]);
    let pp_shared = crate::runtime::Shared::for_test(pp_snap);
    let (pp_bound, pp_stop, pp_task) = start_real_listener(pp_shared, pp_listener_cfg).await;
    {
        let mut s = tokio::net::TcpStream::connect(pp_bound).await.unwrap();
        s.write_all(b"PROXY TCP4 203.0.113.77 10.0.0.1 45678 80\r\nGET /pp HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    }
    let line = wait_log_line(&json_log).await;
    let parsed: serde_json::Value =
        serde_json::from_str(line.trim()).expect("valid JSON access log");
    assert_eq!(
        parsed["client"], "203.0.113.77",
        "plain access log must record real PROXY protocol client IP"
    );
    stop_real_listener(pp_stop, pp_task).await;

    // (b), (c), (d): script bypass ("enabled": "false"), on_error FailOpen/Fallback,
    // and protected x-rgnix-* header enforcement on H1 routes.
    let primary_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "primary")).await;
    let fallback_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "fallback")).await;
    let listen_addr = addr("127.0.0.1:18306");
    let mut snapshot = test_snapshot(
        listen_addr,
        vec![
            ("primary", rr_backend(&[primary_addr], "primary")),
            ("fallback", rr_backend(&[fallback_addr], "fallback")),
        ],
        vec![],
    );
    let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 4);
    let deny_script = shared
        .compiler
        .from_bytes(
            br#"function on_request() return resp.reply(403, "blocked") end"#,
            false,
        )
        .unwrap();
    let bad_backend_script = shared
        .compiler
        .from_bytes(
            br#"function on_request() return route.proxy("undeclared") end"#,
            false,
        )
        .unwrap();
    let protected_hdr_script = shared
        .compiler
        .from_bytes(
            br#"function on_request()
                req.set_header("x-rgnix-traffic-type", "spoofed")
                return route.pass()
            end"#,
            false,
        )
        .unwrap();

    let disabled_cfg =
        Arc::new(crate::script::PluginConfig::from_json_bytes(br#"{"enabled":false}"#).unwrap());
    let mut fail_open_settings = no_log_settings();
    fail_open_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailOpen;
    let mut fallback_settings = no_log_settings();
    fallback_settings.script_policy.on_error = crate::model::ScriptErrorMode::Fallback;
    fallback_settings.script_policy.fallback_backend = Some("fallback".into());

    let mut disabled_route = test_route_raw(
        "bypass-disabled",
        PathMatch::Exact("/disabled".into()),
        proxy_action("primary"),
        no_log_settings(),
    );
    disabled_route.script = Some(deny_script);
    disabled_route.plugin_config = Some(disabled_cfg);
    snapshot.hosts[0].routes = vec![
        Arc::new(disabled_route),
        script_route(
            "fail-open",
            PathMatch::Exact("/failopen".into()),
            proxy_action("primary"),
            fail_open_settings,
            bad_backend_script.clone(),
            None,
        ),
        script_route(
            "fallback-route",
            PathMatch::Exact("/fallback".into()),
            proxy_action("primary"),
            fallback_settings,
            bad_backend_script,
            Some(BTreeMap::from([
                ("primary".into(), "primary".into()),
                ("fallback".into(), "fallback".into()),
            ])),
        ),
        script_route(
            "protected-hdr",
            PathMatch::Exact("/protected".into()),
            proxy_action("primary"),
            no_log_settings(),
            protected_hdr_script,
            None,
        ),
    ];
    snapshot.reindex();
    shared.publish(snapshot).unwrap();
    let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

    let r_disabled = test_get(proxy_addr, "/disabled", "p.test").await;
    assert!(
        r_disabled.starts_with("HTTP/1.1 200") && r_disabled.ends_with("primary"),
        "plugin_config enabled=false must bypass script on H1: {r_disabled}"
    );
    let r_open = test_get(proxy_addr, "/failopen", "p.test").await;
    assert!(
        r_open.starts_with("HTTP/1.1 200") && r_open.ends_with("primary"),
        "script_policy.on_error=FailOpen must apply on H1: {r_open}"
    );
    let r_fb = test_get(proxy_addr, "/fallback", "p.test").await;
    assert!(
        r_fb.starts_with("HTTP/1.1 200") && r_fb.ends_with("fallback"),
        "script_policy.on_error=Fallback must route to fallback_backend on H1: {r_fb}"
    );
    let r_prot = test_get(proxy_addr, "/protected", "p.test").await;
    assert!(
        r_prot.starts_with("HTTP/1.1 500"),
        "plain script setting protected x-rgnix-* header must be rejected: {r_prot}"
    );
}

#[tokio::test]
async fn h2c_traffic_mirror_preserves_logical_authority() {
    let (auth_tx, mut auth_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (h2c_addr, srv_task) = spawn_h2c_mock(None, move |req| {
        let auth_tx = auth_tx.clone();
        async move {
            let auth = req
                .uri()
                .authority()
                .map(|a| a.as_str().to_owned())
                .unwrap_or_default();
            let _ = auth_tx.send(auth);
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::new()))
                .unwrap()
        }
    })
    .await;

    let up_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "ok")).await;
    let listen_addr = addr("127.0.0.1:18307");
    let mut mirror_backend = crate::backend::Backend::new(
        vec![crate::model::Endpoint {
            address: h2c_addr,
            weight: 1,
        }],
        false,
        "shadow.internal.svc".into(),
        "shadow.internal.svc:8080".into(),
    );
    mirror_backend.profile.protocol = crate::upstream::Protocol::Http2;
    let primary_backend = rr_backend(&[up_addr], "primary");

    // Route 1 (rollout mirror -> preserve_host=false): sends backend host_header ("shadow.internal.svc:8080").
    // Route 2 (gateway mirror -> preserve_host=true): sends client Host ("api.example.com").
    let rollout_policy = crate::rollout::Policy {
        revision: "rev1".into(),
        backends: vec![crate::rollout::Target {
            service: "primary".into(),
            weight: 100,
        }],
        mirror: Some(crate::rollout::Mirror {
            service: "shadow".into(),
            percent: 100,
            max_body_bytes: 65536,
            timeout_ms: 2000,
        }),
        mirrors: vec![],
        rollback: None,
        steps: vec![],
        cohort: None,
        cohort_hash: None,
        metric_gates: vec![],
        metric_rollback: None,
        expires_at: None,
        force_trace_sample: false,
        experiment_id: None,
        agent_task_id: None,
    };
    let rollout_state = crate::rollout::Rollouts::default().get(
        "m1",
        "uid1",
        rollout_policy,
        BTreeMap::from([
            ("primary".into(), "primary".into()),
            ("shadow".into(), "shadow".into()),
        ]),
    );
    let gw1 = gw_backend_policy("primary");
    let mut r1_raw = (*gw_route(
        "m1",
        "/m1",
        Some("primary"),
        crate::model::Settings {
            gateway: Some(gw1),
            ..Default::default()
        },
    ))
    .clone();
    r1_raw.rollout = Some(rollout_state);
    let r1 = Arc::new(r1_raw);
    let e1 = gw_entry("", gw_path_match("/m1"), 0, r1.clone());

    let mut gw2 = gw_backend_policy("primary");
    gw2.mirror = Some(crate::gateway::routes::MirrorPolicy {
        backend: Some("shadow".into()),
        numerator: 1,
        denominator: 1,
    });
    let (r2, e2) = gw_rule("m2", "/m2", Some("primary"), 1, gw2);
    let (proxy_addr, _listener) = start_gw_proxy(
        listen_addr,
        false,
        vec![
            ("primary", primary_backend),
            ("shadow", Arc::new(mirror_backend)),
        ],
        vec![r1, r2],
        vec![e1, e2],
    )
    .await;

    let resp1 = test_get(proxy_addr, "/m1", "api.example.com").await;
    assert!(resp1.starts_with("HTTP/1.1 200"), "{resp1}");
    let got1 = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        got1, "shadow.internal.svc:8080",
        "h2c mirror must send backend host_header as :authority, not raw IP {h2c_addr}"
    );

    let resp2 = test_get(proxy_addr, "/m2", "api.example.com").await;
    assert!(resp2.starts_with("HTTP/1.1 200"), "{resp2}");
    let got2 = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        got2, "api.example.com",
        "h2c mirror with preserve_host must send client Host as :authority, not raw IP {h2c_addr}"
    );

    srv_task.abort();
}

#[tokio::test]
async fn connect_target_validation_accepts_non_canonical_ipv6_literals() {
    let Ok(v6_up) = tokio::net::TcpListener::bind("[::1]:0").await else {
        // Skip gracefully only if host kernel disables IPv6 loopback.
        return;
    };
    let v6_addr = v6_up.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        let Ok((mut s, _)) = v6_up.accept().await else {
            return;
        };
        let mut buf = [0u8; 4];
        if s.read_exact(&mut buf).await.is_ok() {
            let _ = s.write_all(&buf).await;
        }
    });

    let listen_addr = addr("127.0.0.1:18308");
    let mut settings = no_log_settings();
    settings.connect_tunnel = true;
    let backend = test_backend(v6_addr, "::1", &format!("[::1]:{}", v6_addr.port()));
    let route = test_route(
        "v6-connect",
        PathMatch::NginxPrefix("/".into()),
        proxy_action("v6"),
        settings,
    );
    let (proxy_addr, _listener) =
        start_routes_proxy(listen_addr, vec![("v6", backend)], vec![route]).await;

    // Non-canonical IPv6 literal matching `[::1]:<port>` must succeed with 200 and tunnel.
    let mut conn = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let port = v6_addr.port();
    conn.write_all(
        format!(
            "CONNECT [0:0:0:0:0:0:0:1]:{port} HTTP/1.1\r\nHost: [0:0:0:0:0:0:0:1]:{port}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = [0u8; 128];
    let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"),
        "non-canonical IPv6 CONNECT must be allowed: {}",
        String::from_utf8_lossy(&resp[..n])
    );
    conn.write_all(b"PING").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"PING");

    // Non-matching IPv6 literal must still be rejected with 403.
    let bad = raw_http1_exchange(
        proxy_addr,
        &format!(
            "CONNECT [::2]:{port} HTTP/1.1\r\nHost: [::2]:{port}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(bad.starts_with("HTTP/1.1 403"), "{bad}");

    up_task.abort();
}

#[tokio::test]
async fn h2_single_packet_headers_do_not_falsely_idle_timeout_slow_upstream() {
    let up_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_sock.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = up_sock.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(320)).await;
                let _ = s
                    .write_all(http_resp("200 OK", "", "slow-ok").as_bytes())
                    .await;
            });
        }
    });

    let listen_addr = addr("127.0.0.1:18309");
    let listener_cfg = test_listener_h2(listen_addr, true);
    let mut settings = no_log_settings();
    settings.client_header_timeout = Duration::from_millis(150);
    settings.keepalive = Duration::from_millis(150);
    let route = test_route(
        "h2-slow-upstream",
        PathMatch::NginxPrefix("/".into()),
        proxy_action("slow"),
        settings,
    );
    let snapshot = snapshot_with_listener(
        listener_cfg.clone(),
        vec![("slow", rr_backend(&[up_addr], "slow"))],
        vec![route],
    );
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

    let (mut sender, conn_task) = connect_h2(bound, None).await;
    // Wait 100ms, then send a single-packet HEADERS+END_HEADERS GET whose upstream takes 320ms
    // (> client_header_timeout=150ms & keepalive=150ms). TrackedIo must disarm its idle timer!
    tokio::time::sleep(Duration::from_millis(80)).await;
    let req = Request::builder()
        .uri("http://slow/work")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req))
        .await
        .expect("single-packet H2 request must not falsely idle-timeout")
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"slow-ok");

    drop(sender);
    let _ = stop_tx.send(true);
    conn_task.abort();
    up_task.abort();
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

#[tokio::test]
async fn proxy_protocol_rejects_untrusted_peer_before_consuming_admission_slots() {
    let listen_addr = addr("127.0.0.1:18310");
    let listener_cfg = pp_listener_cfg(listen_addr, "10.99.0.1/32");
    let route = return_route(
        "pp-untrusted",
        PathMatch::NginxPrefix("/".into()),
        200,
        "ok",
        no_log_settings(),
    );
    let snapshot = snapshot_with_listener(listener_cfg.clone(), vec![], vec![route]);
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (bound, stop_tx, task) = start_real_listener(shared.clone(), listener_cfg).await;

    let mut conn = tokio::net::TcpStream::connect(bound).await.unwrap();
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(1), conn.read_to_end(&mut buf))
        .await
        .expect("untrusted peer must be closed immediately before reading PROXY header")
        .unwrap();
    assert_eq!(n, 0);
    assert_eq!(shared.telemetry.traffic.hyper_pending.get(), 0);

    stop_real_listener(stop_tx, task).await;
}

#[tokio::test]
async fn small_cache_zone_below_64k_caches_responses_with_content_length() {
    let up_addr = spawn_http_mock(|idx, _| {
        http_resp(
            "200 OK",
            "Cache-Control: max-age=60\r\n",
            &format!("small-zone-{}", idx + 1),
        )
    })
    .await;
    let cache_dir = tempfile::tempdir().unwrap();
    let mut zone = test_cache_zone("tiny-zone", &cache_dir);
    zone.max_size = 32 * 1024; // Previously <= 64 KiB + 8 silently skipped every Content-Length response!
    let settings = test_cache_settings(zone, |_| {});
    let route = test_route(
        "tiny-cache",
        PathMatch::NginxPrefix("/".into()),
        proxy_action("up"),
        settings,
    );
    let (proxy_addr, _listener) = start_routes_proxy(
        addr("127.0.0.1:18311"),
        vec![("up", rr_backend(&[up_addr], "up"))],
        vec![route],
    )
    .await;

    let r1 = test_get(proxy_addr, "/small", "tiny.test").await;
    assert!(
        r1.contains("x-cache: MISS") && r1.ends_with("small-zone-1"),
        "{r1}"
    );
    let r2 = test_get(proxy_addr, "/small", "tiny.test").await;
    assert!(
        r2.contains("x-cache: HIT") && r2.ends_with("small-zone-1"),
        "32 KiB cache zone must cache small Content-Length responses: {r2}"
    );
}

#[tokio::test]
async fn h2c_upgraded_single_packet_second_stream_after_idle_succeeds_and_ping_flood_expires() {
    // Regression for Z3 CE-PROXY-9: on an h2c upgraded connection (where TrackedIo's inner
    // HeaderIo is disabled and h2c installs an outer HeaderIo), a second stream arriving as a
    // single-packet HEADERS+END_HEADERS right near keepalive must not be killed before outer
    // HeaderIo observes it, while continuous idle PINGs must still expire.
    let listen_addr = addr("127.0.0.1:18312");
    let listener_cfg = test_listener_h2(listen_addr, true);
    let mut settings = no_log_settings();
    settings.client_header_timeout = Duration::from_millis(250);
    settings.keepalive = Duration::from_millis(250);
    let route = return_route(
        "h2c-idle",
        PathMatch::NginxPrefix("/".into()),
        200,
        "h2c-ok",
        settings,
    );
    let snapshot = snapshot_with_listener(listener_cfg.clone(), vec![], vec![route]);
    let shared = crate::runtime::Shared::for_test(snapshot);
    let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

    let mut tcp = tokio::net::TcpStream::connect(bound).await.unwrap();
    let upgrade_req = concat!(
        "GET /first HTTP/1.1\r\n",
        "Host: h2c.test\r\n",
        "Connection: Upgrade, HTTP2-Settings\r\n",
        "Upgrade: h2c\r\n",
        "HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n\r\n",
    );
    tcp.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        head_buf.push(byte[0]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(
        head_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {head_str}"
    );

    // Send HTTP/2 client preface + empty SETTINGS, wait briefly, then drive stream 3 via h2 client
    // on a fresh h2c connection? Even cleaner: speak raw H2 client preface + SETTINGS + stream 3
    // single-packet HEADERS+END_HEADERS+END_STREAM after 180ms idle!
    tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap(); // client SETTINGS
    // Read server SETTINGS + stream 1 response frames before idling.
    let mut resp_buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut resp_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);
    // Acknowledge server SETTINGS.
    tcp.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();

    // Idle for 170ms (< 250ms keepalive), then send stream 3 GET /second in a single HEADERS+END_HEADERS+END_STREAM packet.
    tokio::time::sleep(Duration::from_millis(170)).await;
    // Static-table HPACK: :method=GET (0x82), :scheme=http (0x86), :path=/ (0x84), :authority=h2c.test (0x01 0x08 "h2c.test")
    let mut hpack = vec![0x82, 0x86, 0x84, 0x01, 8];
    hpack.extend_from_slice(b"h2c.test");
    let mut hdr_frame = Vec::with_capacity(9 + hpack.len());
    hdr_frame.extend_from_slice(&(hpack.len() as u32).to_be_bytes()[1..]);
    hdr_frame.extend_from_slice(&[1, 5, 0, 0, 0, 3]); // HEADERS, END_STREAM|END_HEADERS, stream 3
    hdr_frame.extend_from_slice(&hpack);
    tcp.write_all(&hdr_frame).await.unwrap();

    // Expect stream 3's response body "h2c-ok".
    let mut got_second = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !got_second.windows(6).any(|w| w == b"h2c-ok") {
        let mut chunk = [0u8; 1024];
        let k = tokio::time::timeout_at(deadline, tcp.read(&mut chunk))
            .await
            .expect("second h2c stream must respond cleanly")
            .unwrap();
        assert!(
            k > 0,
            "h2c connection closed prematurely before second stream"
        );
        got_second.extend_from_slice(&chunk[..k]);
    }

    // Now flood PING frames while idle (0 active streams) past 250ms keepalive: server MUST close!
    let ping_frame = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
    let mut closed = false;
    for _ in 0..20 {
        if tcp.write_all(&ping_frame).await.is_err() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
        let mut drain = [0u8; 256];
        match tcp.try_read(&mut drain) {
            Ok(0) => {
                closed = true;
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => {
                closed = true;
                break;
            }
            Ok(_) => {}
        }
    }
    if !closed {
        let mut tail = Vec::new();
        let res =
            tokio::time::timeout(Duration::from_millis(500), tcp.read_to_end(&mut tail)).await;
        closed = matches!(res, Ok(Ok(_)) | Ok(Err(_)));
    }
    assert!(closed, "h2c idle connection under PING flood must expire");

    stop_real_listener(stop_tx, task).await;
}

#[cfg(unix)]
#[tokio::test]
async fn plain_static_alias_uses_fast_path_and_invalidates_on_atomic_symlink_switch() {
    let dir = tempfile::tempdir().unwrap();
    let v1 = dir.path().join("v1");
    let v2 = dir.path().join("v2");
    std::fs::create_dir_all(&v1).unwrap();
    std::fs::create_dir_all(&v2).unwrap();
    std::fs::write(v1.join("app.txt"), b"alias-release-v1").unwrap();
    std::fs::write(v2.join("app.txt"), b"alias-release-v2").unwrap();
    let current = dir.path().join("current");
    std::os::unix::fs::symlink(&v1, &current).unwrap();

    let mut settings = no_log_settings();
    settings.alias = Some(current.clone());
    let route = test_route(
        "alias-fast",
        PathMatch::NginxPrefix("/assets/".into()),
        Action::Static,
        settings,
    );
    let (proxy_addr, listener) =
        start_routes_proxy(addr("127.0.0.1:18313"), vec![], vec![route]).await;
    assert!(
        is_plain_fast_path(&listener, "/assets/app.txt", "alias.test"),
        "alias static route must use plain fast path"
    );
    let r1 = test_get(proxy_addr, "/assets/app.txt", "alias.test").await;
    assert!(
        r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("alias-release-v1"),
        "{r1}"
    );
    // Atomically flip the alias symlink to v2 and ensure the fast-path cache invalidates immediately.
    let next_link = dir.path().join("current.next");
    std::os::unix::fs::symlink(&v2, &next_link).unwrap();
    std::fs::rename(&next_link, &current).unwrap();
    let r2 = test_get(proxy_addr, "/assets/app.txt", "alias.test").await;
    assert!(
        r2.starts_with("HTTP/1.1 200 OK") && r2.ends_with("alias-release-v2"),
        "alias symlink switch must invalidate static fast-path cache: {r2}"
    );
}

#[tokio::test]
async fn host_level_mtls_disables_plain_fast_path_and_shared_cache() {
    let listen_addr = addr("127.0.0.1:18314");
    let (cert, key, _) = crate::certificates::test_self_signed("mtls.test", &["mtls.test"], &[], 7);
    let (ca_cert, _, _) =
        crate::certificates::test_self_signed("client-ca", &["client-ca"], &[], 7);
    let ca_pem = String::from_utf8(ca_cert.to_pem().unwrap()).unwrap();
    let tls_cert = Arc::new(crate::model::Certificate {
        leaf: cert,
        chain: vec![],
        key,
    });

    for mode in [
        crate::security::mtls::Mode::Required,
        crate::security::mtls::Mode::Optional,
    ] {
        let mut client_auth = crate::security::mtls::Policy {
            mode: mode.clone(),
            ..Default::default()
        };
        client_auth.set_ca(ca_pem.clone()).unwrap();

        // Route itself has route.settings.security.mtls == Mode::Off (e.g., secondary Ingress
        // or Gateway HTTPRoute under an mTLS-protected TLS host).
        let route = return_route(
            "plain-under-host-mtls",
            PathMatch::NginxPrefix("/app".into()),
            200,
            "secret",
            no_log_settings(),
        );
        let listener_cfg = crate::model::Listener {
            address: listen_addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut snapshot =
            snapshot_with_listener(listener_cfg.clone(), vec![], vec![route.clone()]);
        snapshot.certificates.push(crate::model::TlsHost {
            listener: listen_addr,
            name: "mtls.test".into(),
            ingress: true,
            default: true,
            certificate: Some(tls_cert.clone()),
            client_auth,
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let listener = Listener::for_test(shared.clone(), listener_cfg);
        let req = Request::builder()
            .method("GET")
            .uri("/app")
            .header(header::HOST, "mtls.test")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(
            !crate::proxy::hyper::plain::selected_for_test(&listener, &req, true),
            "host-level mTLS ({mode:?}) must bypass plain fast path even when route mtls is Off"
        );
    }

    // Verify `cache::begin` treats host-level mTLS as private (`BYPASS`) even with route mtls Off.
    let cache_dir = tempfile::tempdir().unwrap();
    let zone_cfg = test_cache_zone("mtls-zone", &cache_dir);
    let settings = test_cache_settings(zone_cfg, |_| {});
    let route = test_route(
        "gw-cached",
        PathMatch::GatewayPrefix("/".into()),
        proxy_action("up"),
        settings.clone(),
    );
    let snap = snapshot_with_listener(
        test_listener(listen_addr),
        vec![("up", rr_backend(&[addr("127.0.0.1:18399")], "up"))],
        vec![route.clone()],
    );
    let shared = crate::runtime::Shared::for_test(snap);
    let zone = shared.snapshot.load().hyper.as_ref().unwrap().all_zones[0].clone();
    let proxy = crate::proxy::Proxy {
        shared,
        listener: listen_addr,
        tls: true,
    };
    let mut ctx = proxy.new_ctx();
    ctx.route = Some(route);
    ctx.request.method = "GET".into();
    ctx.request.host = "mtls.test".into();
    ctx.original_uri = "/secret".into();
    let headers = http::HeaderMap::new();
    let target = crate::proxy::hyper::cache::Target {
        proxy_host: "up",
        request_authority: Some("mtls.test"),
        rewritten_uri: None,
        rewritten_host: None,
        outbound_host: None,
        rewrite_path: None,
    };
    let decision = crate::proxy::hyper::cache::begin(
        Some(&zone),
        std::slice::from_ref(&zone),
        &settings.proxy,
        &mut ctx,
        &target,
        &headers,
        &headers,
        true,
        false,
        true, // host_mtls
    )
    .await;
    assert!(
        matches!(
            decision,
            crate::proxy::hyper::cache::Decision::Forward(None)
        ),
        "host-level mTLS must bypass shared cache"
    );
    assert_eq!(ctx.cache_status, Some("BYPASS"));
}

#[tokio::test]
async fn outbound_uri_canonicalizes_dot_segments_and_strips_spoofed_mirror_headers() {
    let up_addr = spawn_http_mock(|_, req| {
        let first_line = req.lines().next().unwrap_or("");
        let has_spoofed = req.to_ascii_lowercase().contains("x-rgnix-mirror")
            || req.to_ascii_lowercase().contains("x-rgnix-traffic-type");
        http_resp("200 OK", "", &format!("{first_line}|spoof={has_spoofed}"))
    })
    .await;

    // 1. Plain fast-path route
    let plain_routes = vec![
        return_route(
            "admin-deny",
            PathMatch::NginxPrefix("/admin".into()),
            403,
            "denied",
            no_log_settings(),
        ),
        test_route(
            "root-plain",
            PathMatch::NginxPrefix("/".into()),
            proxy_action("up"),
            no_log_settings(),
        ),
    ];
    let (plain_addr, plain_listener) = start_routes_proxy(
        addr("127.0.0.1:18315"),
        vec![("up", rr_backend(&[up_addr], "up"))],
        plain_routes,
    )
    .await;
    assert!(is_plain_fast_path(&plain_listener, "/public", "app.test"));

    let r_plain_enc = test_get_headers(
        plain_addr,
        "/admin/%2e%2e/public/hello%20world?a=1",
        "app.test",
        "X-Rgnix-Mirror: true\r\nX-Rgnix-Mirror-Readonly: true\r\nX-Rgnix-Traffic-Type: shadow\r\n",
    )
    .await;
    assert!(
        r_plain_enc.ends_with("GET /public/hello%20world?a=1 HTTP/1.1|spoof=false"),
        "plain path must canonicalize %2e%2e, preserve %20, and strip spoofed x-rgnix-* headers: {r_plain_enc}"
    );
    let r_plain_raw = test_get(plain_addr, "/admin/../public/x", "app.test").await;
    assert!(
        r_plain_raw.ends_with("GET /public/x HTTP/1.1|spoof=false"),
        "plain path must canonicalize raw .. segments: {r_plain_raw}"
    );
    let r_plain_slash = test_get(plain_addr, "/public/id%2F42?a=1", "app.test").await;
    assert!(
        r_plain_slash.ends_with("GET /public/id%2F42?a=1 HTTP/1.1|spoof=false"),
        "plain path must preserve %2F on non-dot paths: {r_plain_slash}"
    );
    let r_plain_mixed = test_get(plain_addr, "/admin/%2e%2e/public/id%2F42?a=1", "app.test").await;
    assert!(
        r_plain_mixed.starts_with("HTTP/1.1 400"),
        "mixed %2e%2e + %2F must still be rejected with 400: {r_plain_mixed}"
    );

    // 2. Full path (force serve_full via non-empty request_headers or CORS/gateway)
    let mut full_settings = no_log_settings();
    full_settings.cors = Some(crate::cors::CorsPolicy {
        allow_origins: vec!["https://allowed.test".into()],
        ..Default::default()
    });
    let full_routes = vec![
        return_route(
            "admin-deny-full",
            PathMatch::NginxPrefix("/admin".into()),
            403,
            "denied",
            no_log_settings(),
        ),
        test_route(
            "root-full",
            PathMatch::NginxPrefix("/".into()),
            proxy_action("up"),
            full_settings,
        ),
    ];
    let (full_addr, full_listener) = start_routes_proxy(
        addr("127.0.0.1:18316"),
        vec![("up", rr_backend(&[up_addr], "up"))],
        full_routes,
    )
    .await;
    assert!(!is_plain_fast_path(&full_listener, "/public", "app.test"));

    let r_full = test_get_headers(
        full_addr,
        "/admin/%2e%2e/public/hello%20world?k=v",
        "app.test",
        "X-Rgnix-Mirror: 1\r\nX-Rgnix-Traffic-Type: shadow\r\n",
    )
    .await;
    assert!(
        r_full.ends_with("GET /public/hello%20world?k=v HTTP/1.1|spoof=false"),
        "full path must canonicalize %2e%2e, preserve %20, and strip spoofed x-rgnix-* headers: {r_full}"
    );
    let r_full_slash = test_get(full_addr, "/public/id%2F99?k=v", "app.test").await;
    assert!(
        r_full_slash.ends_with("GET /public/id%2F99?k=v HTTP/1.1|spoof=false"),
        "full path must preserve %2F on non-dot paths: {r_full_slash}"
    );
}

#[tokio::test]
async fn h2c_upgrade_with_large_header_list_succeeds_without_leaking_permits() {
    let listen_addr = addr("127.0.0.1:18317");
    let listener_cfg = test_listener_h2(listen_addr, true);
    let mut settings = no_log_settings();
    settings.client_header_timeout = Duration::from_millis(300);
    settings.keepalive = Duration::from_millis(250);
    let route = return_route(
        "h2c-big-hdrs",
        PathMatch::NginxPrefix("/".into()),
        200,
        "big-ok",
        settings,
    );
    let snapshot = snapshot_with_listener(listener_cfg.clone(), vec![], vec![route]);
    let shared = crate::runtime::Shared::for_test(snapshot);
    let before_permits = shared.requests.available_permits();
    let (bound, stop_tx, task) = start_real_listener(shared.clone(), listener_cfg).await;

    // Build an HTTP/1.1 Upgrade: h2c request under Hyper H1's 64 KiB buffer and 100-header cap
    // whose RFC 9113 HPACK header-list size (sum(name + value + 32)) exceeds 65,536 bytes.
    let mut upgrade_req = String::from(concat!(
        "GET /big HTTP/1.1\r\n",
        "Host: h2c.test\r\n",
        "Connection: Upgrade, HTTP2-Settings\r\n",
        "Upgrade: h2c\r\n",
        "HTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\n",
    ));
    let val = "v".repeat(660);
    for i in 0..95 {
        upgrade_req.push_str(&format!("x-pad-{i:02}: {val}\r\n"));
    }
    upgrade_req.push_str("\r\n");
    assert!(upgrade_req.len() < 65536);

    let mut tcp = tokio::net::TcpStream::connect(bound).await.unwrap();
    tcp.write_all(upgrade_req.as_bytes()).await.unwrap();
    let mut head_buf = Vec::new();
    let mut byte = [0u8; 1];
    while !head_buf.ends_with(b"\r\n\r\n") {
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        head_buf.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&head_buf).starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols"
    );

    tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    tcp.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap();

    // Stream 1 must deliver "big-ok" (never rejected with 431) and release RequestBudget permits.
    let mut got = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !got.windows(6).any(|w| w == b"big-ok") {
        let mut chunk = [0u8; 1024];
        let k = tokio::time::timeout_at(deadline, tcp.read(&mut chunk))
            .await
            .expect("h2c Stream 1 must deliver pre-built response even with ~64 KiB H1 headers")
            .unwrap();
        assert!(k > 0, "connection closed before Stream 1 response");
        got.extend_from_slice(&chunk[..k]);
    }

    // Idle connection must expire cleanly (not stuck with leaked active_streams == 1)
    // and return all global request permits.
    let mut tail = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(2), tcp.read_to_end(&mut tail)).await;
    assert!(
        closed.is_ok(),
        "upgraded h2c connection must expire when idle after Stream 1 finishes"
    );
    let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while shared.requests.available_permits() < before_permits
        && tokio::time::Instant::now() < wait_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(shared.requests.available_permits(), before_permits);
    stop_real_listener(stop_tx, task).await;
}

#[test]
fn websocket_h2_upstream_strips_forbidden_connection_and_upgrade_headers() {
    let mut req = Request::builder()
        .method("GET")
        .uri("https://127.0.0.1:8443/ws")
        .version(http::Version::HTTP_2)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(crate::proxy::hyper::body::RequestBody::empty())
        .unwrap();
    let _hs = crate::proxy::hyper::websocket::Handshake::prepare(
        &mut req,
        false,
        &crate::upstream::Protocol::Http2,
    )
    .expect("H1->H2 websocket prepare must succeed");
    assert_eq!(*req.method(), http::Method::CONNECT);
    assert_eq!(
        req.extensions()
            .get::<hyper::ext::Protocol>()
            .map(|p| p.as_str()),
        Some("websocket")
    );
    assert!(!req.headers().contains_key(header::CONNECTION));
    assert!(!req.headers().contains_key(header::UPGRADE));
    assert!(!req.headers().contains_key("sec-websocket-key"));
}
