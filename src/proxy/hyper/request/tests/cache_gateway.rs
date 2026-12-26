use super::*;

#[tokio::test]
async fn gateway_request_header_modifier_isolates_vary_cache_variants() {
    let up_addr = spawn_http_mock(|_, text| {
        let lang = raw_header(&text, "accept-language").unwrap_or_else(|| "none".into());
        http_resp(
            "200 OK",
            "Vary: Accept-Language\r\nCache-Control: max-age=60\r\n",
            &lang,
        )
    })
    .await;

    let cache_dir = tempfile::tempdir().unwrap();
    let zone_cfg = test_cache_zone("gw_vary", &cache_dir);
    let make_rule = |id: &str, lang: &str, rule_idx: usize| {
        let mut gw_policy = crate::gateway::Policy {
            backends: vec![(Some("svc".into()), 1)],
            ..Default::default()
        };
        gw_policy
            .request_headers
            .set
            .push(crate::gateway::spec::Header {
                name: "Accept-Language".into(),
                value: lang.into(),
            });
        let mut settings = test_cache_settings(zone_cfg.clone(), |p| {
            p.valid.insert(200, Duration::from_secs(60));
        });
        settings.gateway = Some(gw_policy);
        let route = gw_route(id, "/doc", Some("svc"), settings);
        let entry = gw_entry(
            "",
            gw_header_match("/doc", "X-Site", lang),
            rule_idx,
            route.clone(),
        );
        (route, entry)
    };

    let (route_en, entry_en) = make_rule("gw-en", "en", 0);
    let (route_fr, entry_fr) = make_rule("gw-fr", "fr", 1);
    let (proxy_addr, _listener) = start_gw_proxy(
        addr("127.0.0.1:18261"),
        false,
        vec![("svc", gw_svc_backend(up_addr, "svc"))],
        vec![route_en, route_fr],
        vec![entry_en, entry_fr],
    )
    .await;

    let en1 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: en\r\n").await;
    assert_cache_body(&en1, "MISS", "\r\n\r\nen");
    let fr1 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: fr\r\n").await;
    assert_cache_body(&fr1, "MISS", "\r\n\r\nfr");
    let en2 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: en\r\n").await;
    assert_cache_body(&en2, "HIT", "\r\n\r\nen");
    let fr2 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: fr\r\n").await;
    assert_cache_body(&fr2, "HIT", "\r\n\r\nfr");
}

#[tokio::test]
async fn slow_cache_fill_does_not_regress_newer_cached_version() {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let req_count = Arc::new(AtomicUsize::new(0));
    let headers_sent = Arc::new(tokio::sync::Notify::new());
    let release_slow = Arc::new(tokio::sync::Notify::new());
    let req_count_srv = req_count.clone();
    let headers_sent_srv = headers_sent.clone();
    let release_slow_srv = release_slow.clone();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = upstream.accept().await {
            let n = req_count_srv.fetch_add(1, Ordering::AcqRel);
            let headers_sent = headers_sent_srv.clone();
            let release_slow = release_slow_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                if n == 0 {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 8\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    headers_sent.notify_one();
                    release_slow.notified().await;
                    let _ = s.write_all(b"version1").await;
                } else {
                    let _ = s
                        .write_all(
                            http_resp("200 OK", "Cache-Control: max-age=60\r\n", "version2")
                                .as_bytes(),
                        )
                        .await;
                }
            });
        }
    });

    let (_cache_dir, proxy_addr, _listener) =
        start_single_backend_cache_proxy(addr("127.0.0.1:18262"), up_addr, "race_zone", "/", |p| {
            p.valid.insert(200, Duration::from_secs(60));
        })
        .await;

    let slow_get = tokio::spawn(test_get(proxy_addr, "/item", "localhost"));
    headers_sent.notified().await;

    let fast_get = test_get(proxy_addr, "/item", "localhost").await;
    assert!(fast_get.ends_with("version2"), "{fast_get}");

    let hit_before = test_get(proxy_addr, "/item", "localhost").await;
    assert!(
        hit_before.contains("x-cache: HIT") && hit_before.ends_with("version2"),
        "{hit_before}"
    );

    release_slow.notify_one();
    let slow_resp = slow_get.await.unwrap();
    assert!(slow_resp.ends_with("version1"), "{slow_resp}");
    tokio::time::sleep(Duration::from_millis(50)).await;

    let hit_after = test_get(proxy_addr, "/item", "localhost").await;
    assert!(
        hit_after.contains("x-cache: HIT") && hit_after.ends_with("version2"),
        "slow GET regressed cached entry to version1: {hit_after}"
    );
    srv.abort();
}

#[tokio::test]
async fn successful_put_invalidates_cached_get_on_fast_and_full_paths() {
    let version = Arc::new(AtomicUsize::new(1));
    let up_addr = spawn_http_mock(move |_, text| {
        if text.starts_with("PUT /item ") {
            if text.contains("x-fail: 1") {
                http_resp("500 Internal Server Error", "", "")
            } else {
                version.store(2, Ordering::Release);
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
            }
        } else {
            let body = format!("version{}", version.load(Ordering::Acquire));
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) =
        start_single_backend_cache_proxy(addr("127.0.0.1:18263"), up_addr, "put_inval", "/", |p| {
            p.valid.insert(200, Duration::from_secs(60));
        })
        .await;

    // Warm both zone and HTTP/1.1 fast-path worker cache with version1.
    assert_cache_body(
        &test_get(proxy_addr, "/item", "localhost").await,
        "MISS",
        "version1",
    );
    assert_cache_body(
        &test_get(proxy_addr, "/item", "localhost").await,
        "HIT",
        "version1",
    );

    // Error response (500) to PUT must NOT invalidate cache.
    let put_err = test_req(
        proxy_addr,
        "PUT",
        "/item",
        "localhost",
        "x-fail: 1\r\n",
        "body",
    )
    .await;
    assert!(put_err.starts_with("HTTP/1.1 500"), "{put_err}");
    assert_cache_body(
        &test_get(proxy_addr, "/item", "localhost").await,
        "HIT",
        "version1",
    );

    // Successful PUT (204) must invalidate both zone and worker hot cache.
    let put_ok = test_req(proxy_addr, "PUT", "/item", "localhost", "", "version2").await;
    assert!(put_ok.starts_with("HTTP/1.1 204"), "{put_ok}");

    assert_cache_body(
        &test_get(proxy_addr, "/item", "localhost").await,
        "MISS",
        "version2",
    );
    assert_cache_body(
        &test_get(proxy_addr, "/item", "localhost").await,
        "HIT",
        "version2",
    );
}

#[tokio::test]
async fn origin_response_expired_by_date_header_is_not_cached_as_fresh() {
    let up_addr = spawn_http_mock(|n, req| {
        if req.starts_with("GET /aged ") {
            let date =
                httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(20));
            http_resp(
                "200 OK",
                &format!("Date: {date}\r\nCache-Control: max-age=60\r\n"),
                "aged",
            )
        } else {
            let date =
                httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(150));
            let body = if n == 0 { "version1" } else { "version2" };
            http_resp(
                "200 OK",
                &format!("Date: {date}\r\nCache-Control: max-age=60\r\n"),
                body,
            )
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) =
        start_single_backend_cache_proxy(addr("127.0.0.1:18264"), up_addr, "date_age", "/", |p| {
            p.valid.insert(200, Duration::from_secs(60));
        })
        .await;

    let r1 = test_get(proxy_addr, "/expired", "localhost").await;
    assert!(r1.ends_with("version1"), "{r1}");

    // Must NOT have been cached as fresh; second request hits origin for version2.
    let r2 = test_get(proxy_addr, "/expired", "localhost").await;
    assert!(
        r2.contains("x-cache: MISS") && r2.ends_with("version2"),
        "already-expired origin response was cached as fresh: {r2}"
    );

    // Partially aged response (Date 20s ago, max-age=60) reports apparent Age >= 20 on fast-path HIT.
    let a1 = test_get(proxy_addr, "/aged", "localhost").await;
    assert!(a1.contains("x-cache: MISS"), "{a1}");
    let a2 = test_get(proxy_addr, "/aged", "localhost").await;
    let age: u64 = raw_header(&a2, "age")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        a2.contains("x-cache: HIT") && age >= 19,
        "expected HIT with apparent Age >= 19, got age={age}: {a2}"
    );
}

#[tokio::test]
async fn must_revalidate_forbids_serving_stale_on_upstream_503() {
    let fail = Arc::new(AtomicBool::new(false));
    let fail_srv = fail.clone();
    let up_addr = spawn_http_mock(move |_, req| {
        if fail_srv.load(Ordering::Acquire) {
            http_resp("503 Service Unavailable", "", "down")
        } else if req.starts_with("GET /strict ") {
            http_resp(
                "200 OK",
                "Cache-Control: max-age=1, must-revalidate\r\n",
                "strict",
            )
        } else {
            http_resp("200 OK", "Cache-Control: max-age=1\r\n", "loose")
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) =
        start_single_backend_cache_proxy(addr("127.0.0.1:18265"), up_addr, "stale_mr", "/", |p| {
            p.stale = vec!["http_503".into()];
        })
        .await;

    let s1 = test_get(proxy_addr, "/strict", "localhost").await;
    assert!(
        s1.starts_with("HTTP/1.1 200 OK") && s1.ends_with("strict"),
        "{s1}"
    );
    let l1 = test_get(proxy_addr, "/loose", "localhost").await;
    assert!(
        l1.starts_with("HTTP/1.1 200 OK") && l1.ends_with("loose"),
        "{l1}"
    );

    tokio::time::sleep(Duration::from_millis(1200)).await;
    fail.store(true, Ordering::Release);

    // must-revalidate entry must NOT be served stale as 200 STALE when origin returns 503.
    let s2 = test_get(proxy_addr, "/strict", "localhost").await;
    assert!(
        s2.starts_with("HTTP/1.1 503"),
        "must-revalidate response wrongly served stale: {s2}"
    );

    // Control: entry without must-revalidate still serves 200 STALE under proxy_cache_use_stale http_503.
    let l2 = test_get(proxy_addr, "/loose", "localhost").await;
    assert!(
        l2.starts_with("HTTP/1.1 200 OK") && l2.contains("x-cache: STALE") && l2.ends_with("loose"),
        "control without must-revalidate should serve STALE: {l2}"
    );
}

#[tokio::test]
async fn rewrite_path_capture_into_query_percent_encodes_spaces_ampersand_and_plus() {
    let up_addr = spawn_http_mock(|_, req| http_resp("200 OK", "", raw_request_path(&req))).await;

    let route = test_route(
        "rewrite-query",
        PathMatch::NginxPrefix("/items/".into()),
        proxy_action("up"),
        crate::model::Settings {
            access_log: None,
            rewrites: vec![crate::model::RewriteRule {
                regex: crate::regex_util::BoundedRegex::compile(r"^/items/([^/]+)$", false)
                    .unwrap(),
                replacement: "/lookup?name=$1".into(),
                flag: crate::model::RewriteFlag::Break,
            }],
            ..Default::default()
        },
    );
    let (proxy_addr, _listener) = start_routes_proxy(
        addr("127.0.0.1:18266"),
        vec![("up", test_backend(up_addr, "up", "up"))],
        vec![route],
    )
    .await;

    for (input, expected) in [
        ("/items/North%20Lake", "/lookup?name=North%20Lake"),
        ("/items/R%26D", "/lookup?name=R%26D"),
        ("/items/A%2BB", "/lookup?name=A%2BB"),
        ("/items/plain", "/lookup?name=plain"),
    ] {
        let resp = test_get(proxy_addr, input, "localhost").await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with(expected),
            "input {input} expected {expected}, got: {resp}"
        );
    }
}

#[tokio::test]
async fn custom_cache_key_with_request_header_invalidates_all_variants_on_put() {
    let version = Arc::new(AtomicUsize::new(1));
    let up_addr = spawn_http_mock(move |_, text| {
        if text.starts_with("PUT /catalog ") {
            version.store(2, Ordering::Release);
            "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
        } else {
            let lang = raw_header(&text, "accept-language").unwrap_or_else(|| "none".into());
            let body = format!("{lang}-v{}", version.load(Ordering::Acquire));
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
        addr("127.0.0.1:18267"),
        up_addr,
        "custom_key",
        "/",
        |p| {
            p.key = "$scheme$proxy_host$request_uri$http_accept_language".into();
            p.valid.insert(200, Duration::from_secs(60));
        },
    )
    .await;

    let get_lang = |lang: &str| {
        let hdr = format!("Accept-Language: {lang}\r\n");
        async move { test_get_headers(proxy_addr, "/catalog", "localhost", &hdr).await }
    };
    assert_cache_body(&get_lang("en").await, "MISS", "en-v1");
    assert_cache_body(&get_lang("fr").await, "MISS", "fr-v1");
    assert_cache_body(&get_lang("en").await, "HIT", "en-v1");

    // PUT with Accept-Language: fr must invalidate BOTH fr and en cached variants.
    let put = test_req(
        proxy_addr,
        "PUT",
        "/catalog",
        "localhost",
        "Accept-Language: fr\r\n",
        "v2",
    )
    .await;
    assert!(put.starts_with("HTTP/1.1 204"), "{put}");

    assert_cache_body(&get_lang("fr").await, "MISS", "fr-v2");
    assert_cache_body(&get_lang("en").await, "MISS", "en-v2");
}

#[tokio::test]
async fn s_maxage_forbids_serving_stale_on_upstream_503() {
    let fail = Arc::new(AtomicBool::new(false));
    let fail_srv = fail.clone();
    let up_addr = spawn_http_mock(move |_, _| {
        if fail_srv.load(Ordering::Acquire) {
            http_resp("503 Service Unavailable", "", "down")
        } else {
            http_resp(
                "200 OK",
                "Cache-Control: max-age=600, s-maxage=1\r\n",
                "shared",
            )
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
        addr("127.0.0.1:18268"),
        up_addr,
        "smaxage_stale",
        "/",
        |p| {
            p.stale = vec!["http_503".into()];
        },
    )
    .await;

    let r1 = test_get(proxy_addr, "/shared", "localhost").await;
    assert!(
        r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("shared"),
        "{r1}"
    );

    tokio::time::sleep(Duration::from_millis(1200)).await;
    fail.store(true, Ordering::Release);

    let r2 = test_get(proxy_addr, "/shared", "localhost").await;
    assert!(
        r2.starts_with("HTTP/1.1 503"),
        "expired s-maxage entry wrongly served stale 200: {r2}"
    );
}

#[tokio::test]
async fn h2c_upgrade_initial_request_uses_rewritten_decoded_limits_and_gateway_deadline() {
    // --- Part A: rewrite + percent-encoded path route body limit ---
    let listen_addr = addr("127.0.0.1:18269");
    let lcfg = test_listener_h2(listen_addr, true);
    let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![lcfg.clone()]);
    let mut vhost = default_vhost(
        listen_addr,
        vec![
            return_route(
                "default-small",
                PathMatch::NginxPrefix("/".into()),
                200,
                "default",
                crate::model::Settings {
                    max_body: 4,
                    access_log: None,
                    ..Default::default()
                },
            ),
            return_route(
                "upload-large",
                PathMatch::NginxPrefix("/upload".into()),
                200,
                "uploaded",
                crate::model::Settings {
                    max_body: 512 * 1024,
                    access_log: None,
                    ..Default::default()
                },
            ),
        ],
    );
    vhost.rewrites.push(crate::model::RewriteRule {
        regex: crate::regex_util::BoundedRegex::compile(r"^/submit$", false).unwrap(),
        replacement: "/upload".into(),
        flag: crate::model::RewriteFlag::Last,
    });
    snapshot.hosts.push(vhost);
    snapshot.reindex();
    let listener =
        crate::proxy::hyper::Listener::for_test(crate::runtime::Shared::for_test(snapshot), lcfg);

    let send_h2c = |listener: Arc<crate::proxy::hyper::Listener>, raw_req: Vec<u8>| async move {
        let (mut client_io, server) = spawn_h2c_duplex(listener);
        client_io.write_all(&raw_req).await.unwrap();
        let mut buf = vec![0u8; 1024];
        let n = client_io.read(&mut buf).await.unwrap();
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        drop(client_io);
        let _ = server.await;
        head
    };

    for path in ["/submit", "/upl%6fad"] {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 16\r\n\r\n0123456789abcdef"
        );
        let resp = send_h2c(listener.clone(), req.into_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 101 Switching Protocols"),
            "h2c POST {path} should upgrade after matching /upload (512 KiB), got: {resp}"
        );
    }
    // Control: unrewritten default route still enforces max_body = 4 -> 413.
    let req_default = "POST /other HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
    let resp_default = send_h2c(listener, req_default.as_bytes().to_vec()).await;
    assert!(
        resp_default.starts_with("HTTP/1.1 413"),
        "default route should enforce 4-byte limit, got: {resp_default}"
    );

    // --- Part B: Gateway total request deadline covers h2c initial body collection ---
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = upstream_hits.clone();
    let up_addr = spawn_http_mock(move |_, _| {
        hits_srv.fetch_add(1, Ordering::AcqRel);
        http_resp("200 OK", "", "ok")
    })
    .await;

    let gw_addr = addr("127.0.0.1:18270");
    let mut gw_policy = crate::gateway::Policy {
        backends: vec![(Some("svc".into()), 1)],
        ..Default::default()
    };
    gw_policy.timeouts.request = Some(Duration::from_millis(100));
    let gw_route = gw_route(
        "gw-deadline",
        "/gw",
        Some("svc"),
        crate::model::Settings {
            gateway: Some(gw_policy),
            access_log: None,
            ..Default::default()
        },
    );
    let gw_snap = gw_snapshot(
        gw_addr,
        true,
        vec![("svc", test_backend(up_addr, "svc", "svc"))],
        vec![gw_route.clone()],
        vec![gw_entry("", gw_method_match("/gw", "POST"), 0, gw_route)],
    );
    let gw_listener = crate::proxy::hyper::Listener::for_test(
        crate::runtime::Shared::for_test(gw_snap),
        test_listener_h2(gw_addr, true),
    );

    let (mut client_io, server) = spawn_h2c_duplex(gw_listener);
    // Send headers only, then stall longer than the 100ms Gateway request deadline.
    client_io
        .write_all(
            b"POST /gw HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 4\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = tokio::time::timeout(Duration::from_millis(500), client_io.read(&mut buf))
        .await
        .expect("expected 504 before stalling body")
        .unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]);
    assert!(
        resp.starts_with("HTTP/1.1 504"),
        "expected 504 after Gateway request deadline during h2c body read, got: {resp}"
    );
    assert_eq!(
        upstream_hits.load(Ordering::Acquire),
        0,
        "timed-out h2c request must not reach upstream"
    );
    drop(client_io);
    let _ = server.await;
}

#[tokio::test]
async fn gateway_url_rewrite_isolates_default_cache_keys_and_hostname_rewrites() {
    let up_addr = spawn_http_mock(|_, text| {
        let body = format!(
            "{}{}",
            raw_header(&text, "host").unwrap_or_default(),
            raw_request_path(&text)
        );
        http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
    })
    .await;

    let cache_dir = tempfile::tempdir().unwrap();
    let zone_cfg = test_cache_zone("gw-rewrite-cache", &cache_dir);
    let make_rule =
        |id: &str, tier: &str, rule_idx: usize, rewrite: crate::gateway::spec::Rewrite| {
            let mut settings = test_cache_settings(zone_cfg.clone(), |_| {});
            settings.gateway = Some(crate::gateway::Policy {
                backends: vec![(Some("catalog".into()), 1)],
                rewrite: Some(rewrite),
                ..Default::default()
            });
            let route = gw_route(id, "/catalog", Some("catalog"), settings);
            let entry = gw_entry(
                "",
                gw_header_match("/catalog", "x-tier", tier),
                rule_idx,
                route.clone(),
            );
            (route, entry)
        };

    let rules = [
        make_rule(
            "gw-retail",
            "retail",
            0,
            gw_rewrite(None, Some(gw_replace_full_path("/retail"))),
        ),
        make_rule(
            "gw-wholesale",
            "wholesale",
            1,
            gw_rewrite(None, Some(gw_replace_full_path("/wholesale"))),
        ),
        make_rule(
            "gw-host-a",
            "host-a",
            2,
            gw_rewrite(Some("a.internal"), None),
        ),
        make_rule(
            "gw-host-b",
            "host-b",
            3,
            gw_rewrite(Some("b.internal"), None),
        ),
    ];
    let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
    let (proxy_addr, _listener) = start_gw_proxy(
        addr("127.0.0.1:18275"),
        false,
        vec![("catalog", gw_svc_backend(up_addr, "catalog"))],
        routes,
        entries,
    )
    .await;

    let req = |tier: &str| {
        let hdr = format!("X-Tier: {tier}\r\n");
        async move { test_get_headers(proxy_addr, "/catalog", "shop.test", &hdr).await }
    };

    assert_cache_body(&req("retail").await, "MISS", "shop.test/retail");
    assert_cache_body(&req("retail").await, "HIT", "shop.test/retail");
    assert_cache_body(&req("wholesale").await, "MISS", "shop.test/wholesale");
    assert_cache_body(&req("wholesale").await, "HIT", "shop.test/wholesale");
    assert_cache_body(&req("host-a").await, "MISS", "a.internal/catalog");
    assert_cache_body(&req("host-b").await, "MISS", "b.internal/catalog");
}

#[tokio::test]
async fn gateway_split_read_write_routes_invalidate_get_cache_on_put() {
    let up_addr = spawn_versioned_catalog_mock().await;
    assert_split_catalog_put_invalidates_get(
        addr("127.0.0.1:18276"),
        "gw-split-rw",
        "catalog",
        "catalog",
        vec![("catalog", gw_svc_backend(up_addr, "catalog"))],
        "PUT on uncached route must invalidate GET route cache",
    )
    .await;
}

#[tokio::test]
async fn gateway_split_services_for_same_resource_invalidate_get_cache_on_put() {
    let up_addr = spawn_versioned_catalog_mock().await;
    // Two distinct Service backends pointing at the same upstream address/port.
    assert_split_catalog_put_invalidates_get(
        addr("127.0.0.1:18277"),
        "gw-split-svc",
        "catalog-read",
        "catalog-write",
        vec![
            ("catalog-read", gw_svc_backend(up_addr, "catalog-read")),
            ("catalog-write", gw_svc_backend(up_addr, "catalog-write")),
        ],
        "PUT via different Service must invalidate cached GET for same client resource",
    )
    .await;
}

#[tokio::test]
async fn gateway_url_rewrite_and_redirect_do_not_double_encode_percent_escapes() {
    let up_addr = spawn_http_mock(|_, text| {
        let req_path = raw_request_path(&text);
        let status = match req_path {
            "/reports/Q1%20summary"
            | "/reports/Q1%20dir/sub%20file"
            | "/reports/Q1%20dir/lit%2520file" => "200 OK",
            _ => "404 Not Found",
        };
        http_resp(status, "", req_path)
    })
    .await;

    let rules = [
        gw_rule(
            "gw-rw-full",
            "/full",
            Some("reports"),
            0,
            crate::gateway::Policy {
                backends: vec![(Some("reports".into()), 1)],
                rewrite: Some(gw_rewrite(
                    None,
                    Some(gw_replace_full_path("/reports/Q1%20summary")),
                )),
                listener_port: 80,
                ..Default::default()
            },
        ),
        gw_rule(
            "gw-rw-prefix",
            "/old",
            Some("reports"),
            1,
            crate::gateway::Policy {
                backends: vec![(Some("reports".into()), 1)],
                rewrite: Some(gw_rewrite(
                    None,
                    Some(gw_replace_prefix("/reports/Q1%20dir")),
                )),
                listener_port: 80,
                ..Default::default()
            },
        ),
        gw_rule(
            "gw-redir-full",
            "/redir-full",
            Some("reports"),
            2,
            crate::gateway::Policy {
                redirect: Some(gw_redirect_302(
                    None,
                    Some(gw_replace_full_path("/reports/Q1%20summary")),
                )),
                listener_port: 80,
                ..Default::default()
            },
        ),
        gw_rule(
            "gw-redir-prefix",
            "/redir-prefix",
            Some("reports"),
            3,
            crate::gateway::Policy {
                redirect: Some(gw_redirect_302(
                    None,
                    Some(gw_replace_prefix("/reports/Q1%20dir")),
                )),
                listener_port: 80,
                ..Default::default()
            },
        ),
    ];
    let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
    let (proxy_addr, _listener) = start_gw_proxy(
        addr("127.0.0.1:18278"),
        false,
        vec![("reports", gw_svc_backend(up_addr, "reports"))],
        routes,
        entries,
    )
    .await;

    let resp_full = test_get(proxy_addr, "/full", "shop.test").await;
    assert!(
        resp_full.starts_with("HTTP/1.1 200 OK") && resp_full.ends_with("/reports/Q1%20summary"),
        "ReplaceFullPath double-encoded percent escape: {resp_full}"
    );

    let resp_prefix = test_get(proxy_addr, "/old/sub%20file", "shop.test").await;
    assert!(
        resp_prefix.starts_with("HTTP/1.1 200 OK")
            && resp_prefix.ends_with("/reports/Q1%20dir/sub%20file"),
        "ReplacePrefixMatch double-encoded prefix or mis-encoded suffix: {resp_prefix}"
    );

    // Literal %20 in client path (/old/lit%2520file -> decoded /old/lit%20file) must still encode once to %2520.
    let resp_lit = test_get(proxy_addr, "/old/lit%2520file", "shop.test").await;
    assert!(
        resp_lit.starts_with("HTTP/1.1 200 OK")
            && resp_lit.ends_with("/reports/Q1%20dir/lit%2520file"),
        "ReplacePrefixMatch failed to preserve single encoding of literal percent in suffix: {resp_lit}"
    );

    let redir_full = test_get(proxy_addr, "/redir-full", "shop.test").await;
    assert!(
        redir_full.starts_with("HTTP/1.1 302")
            && redir_full.contains("location: http://shop.test/reports/Q1%20summary\r\n"),
        "RequestRedirect ReplaceFullPath double-encoded Location: {redir_full}"
    );

    let redir_prefix = test_get(proxy_addr, "/redir-prefix/sub%20file", "shop.test").await;
    assert!(
        redir_prefix.starts_with("HTTP/1.1 302")
            && redir_prefix.contains("location: http://shop.test/reports/Q1%20dir/sub%20file\r\n"),
        "RequestRedirect ReplacePrefixMatch double-encoded Location: {redir_prefix}"
    );
}

#[tokio::test]
async fn static_file_if_match_rejects_stale_etag_on_range_and_plain_get_with_412() {
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("asset.bin");
    std::fs::write(&file_path, b"AAAABBBB").unwrap();

    let route = test_route(
        "static-if-match",
        PathMatch::NginxPrefix("/".into()),
        Action::Static,
        crate::model::Settings {
            root: dir.path().to_path_buf(),
            access_log: None,
            ..Default::default()
        },
    );
    let (proxy_addr, _listener) =
        start_routes_proxy(addr("127.0.0.1:18279"), vec![], vec![route]).await;

    let first = test_get_headers(
        proxy_addr,
        "/asset.bin",
        "static.test",
        "Range: bytes=0-3\r\n",
    )
    .await;
    assert!(
        first.starts_with("HTTP/1.1 206") && first.ends_with("AAAA"),
        "{first}"
    );
    let etag_v1 = raw_header(&first, "etag").expect("missing ETag");

    // Atomically replace with CCCCDDDD.
    let tmp = dir.path().join("asset.tmp");
    std::fs::write(&tmp, b"CCCCDDDD").unwrap();
    std::fs::rename(&tmp, &file_path).unwrap();

    // Range request with stale If-Match must return 412 (never 206 DDDD).
    let stale_range = test_get_headers(
        proxy_addr,
        "/asset.bin",
        "static.test",
        &format!("If-Match: {etag_v1}\r\nRange: bytes=4-7\r\n"),
    )
    .await;
    assert!(
        stale_range.starts_with("HTTP/1.1 412"),
        "stale If-Match with Range must return 412, got: {stale_range}"
    );

    // Plain GET (without Range) with stale If-Match must also bypass fast path and return 412.
    let stale_plain = test_get_headers(
        proxy_addr,
        "/asset.bin",
        "static.test",
        &format!("If-Match: {etag_v1}\r\n"),
    )
    .await;
    assert!(
        stale_plain.starts_with("HTTP/1.1 412"),
        "stale If-Match on plain GET must return 412, got: {stale_plain}"
    );
}

#[tokio::test]
async fn gateway_prefix_rewrite_and_host_redirect_preserve_encoded_slashes() {
    let up_addr = spawn_http_mock(|_, text| {
        let req_path = raw_request_path(&text);
        let status = if req_path == "/archive/acct%2F42" {
            "200 OK"
        } else {
            "404 Not Found"
        };
        http_resp(status, "", req_path)
    })
    .await;

    let rules = [
        gw_rule(
            "gw-prefix-slash",
            "/prefix",
            Some("archive"),
            0,
            crate::gateway::Policy {
                backends: vec![(Some("archive".into()), 1)],
                rewrite: Some(gw_rewrite(None, Some(gw_replace_prefix("/archive")))),
                listener_port: 80,
                ..Default::default()
            },
        ),
        gw_rule(
            "gw-host-redir",
            "/keep",
            Some("archive"),
            1,
            crate::gateway::Policy {
                redirect: Some(gw_redirect_302(Some("moved.test"), None)),
                listener_port: 80,
                ..Default::default()
            },
        ),
        gw_rule(
            "gw-prefix-redir",
            "/redir-prefix",
            Some("archive"),
            2,
            crate::gateway::Policy {
                redirect: Some(gw_redirect_302(
                    Some("moved.test"),
                    Some(gw_replace_prefix("/archive")),
                )),
                listener_port: 80,
                ..Default::default()
            },
        ),
    ];
    let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
    let (proxy_addr, _listener) = start_gw_proxy(
        addr("127.0.0.1:18280"),
        false,
        vec![("archive", gw_svc_backend(up_addr, "archive"))],
        routes,
        entries,
    )
    .await;

    let resp_rw = test_get(proxy_addr, "/prefix/acct%2F42", "shop.test").await;
    assert!(
        resp_rw.starts_with("HTTP/1.1 200 OK") && resp_rw.ends_with("/archive/acct%2F42"),
        "ReplacePrefixMatch decoded %2F in suffix: {resp_rw}"
    );

    let resp_enc_prefix = test_get(proxy_addr, "/pre%66ix/acct%2F42", "shop.test").await;
    assert!(
        resp_enc_prefix.starts_with("HTTP/1.1 200 OK")
            && resp_enc_prefix.ends_with("/archive/acct%2F42"),
        "encoded prefix rewrite lost %2F in suffix: {resp_enc_prefix}"
    );

    let resp_host = test_get(proxy_addr, "/keep/acct%2F42?x=1", "shop.test").await;
    assert!(
        resp_host.starts_with("HTTP/1.1 302")
            && resp_host.contains("location: http://moved.test/keep/acct%2F42?x=1\r\n"),
        "host-only redirect decoded %2F: {resp_host}"
    );

    let resp_predir = test_get(proxy_addr, "/redir-prefix/acct%2F42", "shop.test").await;
    assert!(
        resp_predir.starts_with("HTTP/1.1 302")
            && resp_predir.contains("location: http://moved.test/archive/acct%2F42\r\n"),
        "prefix redirect decoded %2F: {resp_predir}"
    );
}

#[tokio::test]
async fn write_location_relative_and_full_url_with_port_invalidate_cached_entry() {
    let version = Arc::new(AtomicUsize::new(1));
    let next_location = Arc::new(std::sync::Mutex::new(String::from("item")));
    let version_srv = version.clone();
    let location_srv = next_location.clone();
    let up_addr = spawn_http_mock(move |_, text| {
        if text.starts_with("POST /catalog/edit ") {
            version_srv.fetch_add(1, Ordering::AcqRel);
            let loc = location_srv.lock().unwrap().clone();
            http_resp("201 Created", &format!("Location: {loc}\r\n"), "")
        } else {
            let body = format!("version{}", version_srv.load(Ordering::Acquire));
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
        }
    })
    .await;

    let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
        addr("127.0.0.1:18281"),
        up_addr,
        "loc-inval",
        "/catalog",
        |_| {},
    )
    .await;
    let host_with_port = format!("127.0.0.1:{}", proxy_addr.port());

    // Warm /catalog/item -> version1.
    let g1 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
    assert!(
        g1.contains("x-cache: MISS") && g1.ends_with("version1"),
        "{g1}"
    );
    let g2 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
    assert!(
        g2.contains("x-cache: HIT") && g2.ends_with("version1"),
        "{g2}"
    );

    // 1. Relative Location "item" from POST /catalog/edit resolves to /catalog/item -> invalidates.
    *next_location.lock().unwrap() = "item".into();
    let p1 = test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
    assert!(p1.starts_with("HTTP/1.1 201"), "{p1}");
    let g3 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
    assert!(
        g3.contains("x-cache: MISS") && g3.ends_with("version2"),
        "relative Location must invalidate resolved sibling URI: {g3}"
    );

    // 2. Full same-origin URL with explicit listening port -> invalidates.
    *next_location.lock().unwrap() = format!("http://{host_with_port}/catalog/item");
    let p2 = test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
    assert!(p2.starts_with("HTTP/1.1 201"), "{p2}");
    let g4 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
    assert!(
        g4.contains("x-cache: MISS") && g4.ends_with("version3"),
        "full same-origin Location with port must invalidate cache: {g4}"
    );

    // 3. Cross-origin and cross-port Location URLs must NOT invalidate cached version3.
    for foreign in [
        format!("http://evil.test:{}/catalog/item", proxy_addr.port()),
        "http://127.0.0.1:9999/catalog/item".to_owned(),
    ] {
        *next_location.lock().unwrap() = foreign;
        let p_foreign =
            test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
        assert!(p_foreign.starts_with("HTTP/1.1 201"), "{p_foreign}");
        let g_cached = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
        assert!(
            g_cached.contains("x-cache: HIT") && g_cached.ends_with("version3"),
            "foreign-origin Location must not invalidate cache: {g_cached}"
        );
    }
}

#[tokio::test]
async fn http2_gateway_vary_host_isolates_sites_and_preserves_explicit_port_upstream() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let up_addr = spawn_http_mock(move |_, req| {
        let host = raw_header(&req, "host").unwrap_or_default();
        let path = raw_request_path(&req);
        hits_srv.fetch_add(1, Ordering::SeqCst);
        let (status, body) = if path == "/report" {
            if host == "reports.example:8080" {
                ("200 OK", format!("report-ok:{host}"))
            } else {
                ("404 Not Found", format!("wrong-host:{host}"))
            }
        } else {
            ("200 OK", format!("site:{host}"))
        };
        http_resp(status, "Vary: Host\r\nCache-Control: max-age=60\r\n", &body)
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let gw_policy = crate::gateway::Policy {
        backends: vec![(Some("gw:catalog".into()), 1)],
        listener_port: 80,
        ..Default::default()
    };
    let mut cached_settings = test_cache_settings(test_cache_zone("h2-vary-host", &dir), |_| {});
    cached_settings.gateway = Some(gw_policy.clone());
    let cached_route = gw_route(
        "gw-catalog",
        "/catalog",
        Some("gw:catalog"),
        cached_settings,
    );
    let report_route = gw_route(
        "gw-report",
        "/report",
        Some("gw:catalog"),
        crate::model::Settings {
            gateway: Some(gw_policy),
            ..Default::default()
        },
    );

    let (proxy_addr, _listener) = start_gw_proxy(
        addr("127.0.0.1:18282"),
        true,
        vec![("gw:catalog", gw_svc_backend(up_addr, "catalog"))],
        vec![cached_route.clone(), report_route.clone()],
        vec![
            gw_entry(
                "en.catalog.test",
                gw_path_match("/catalog"),
                0,
                cached_route.clone(),
            ),
            gw_entry(
                "fr.catalog.test",
                gw_path_match("/catalog"),
                1,
                cached_route,
            ),
            gw_entry("reports.example", gw_path_match("/report"), 2, report_route),
        ],
    )
    .await;

    let (mut sender, conn_task) = connect_h2(proxy_addr, None).await;

    let send_h2 = |sender: &mut hyper::client::conn::http2::SendRequest<
        http_body_util::Empty<bytes::Bytes>,
    >,
                   uri: &str| {
        let req = http::Request::builder()
            .version(http::Version::HTTP_2)
            .method(http::Method::GET)
            .uri(uri)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let fut = sender.send_request(req);
        async move {
            let resp = fut.await.unwrap();
            let status = resp.status().as_u16();
            let cache = resp
                .headers()
                .get("x-cache")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let body = String::from_utf8(
                resp.into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            )
            .unwrap();
            (status, cache, body)
        }
    };

    // Part A (P1 · 1): HTTP/2 :authority without Host header must isolate Vary: Host entries.
    let r1 = send_h2(&mut sender, "http://en.catalog.test/catalog").await;
    assert_eq!(r1, (200, "MISS".into(), "site:en.catalog.test".into()));
    let r2 = send_h2(&mut sender, "http://fr.catalog.test/catalog").await;
    assert_eq!(
        r2,
        (200, "MISS".into(), "site:fr.catalog.test".into()),
        "HTTP/2 Vary: Host must not serve en.catalog.test response to fr.catalog.test"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    let r3 = send_h2(&mut sender, "http://en.catalog.test/catalog").await;
    assert_eq!(r3, (200, "HIT".into(), "site:en.catalog.test".into()));
    let r4 = send_h2(&mut sender, "http://fr.catalog.test/catalog").await;
    assert_eq!(r4, (200, "HIT".into(), "site:fr.catalog.test".into()));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Part B (P1 · 5): HTTP/2 Gateway forwarding without hostname rewrite preserves :authority port.
    let r5 = send_h2(&mut sender, "http://reports.example:8080/report").await;
    assert_eq!(
        r5,
        (200, String::new(), "report-ok:reports.example:8080".into()),
        "HTTP/2 upstream Host must preserve explicit port from :authority"
    );
    let h1 = test_get(proxy_addr, "/report", "reports.example:8080").await;
    assert!(
        h1.starts_with("HTTP/1.1 200") && h1.ends_with("report-ok:reports.example:8080"),
        "{h1}"
    );

    conn_task.abort();
}

#[tokio::test]
async fn plain_cache_fast_path_isolates_namespaced_routes() {
    let up_addr = spawn_http_mock(|idx, _| {
        http_resp(
            "200 OK",
            "Cache-Control: max-age=60\r\n",
            &format!("resp-{}", idx + 1),
        )
    })
    .await;

    let cache_dir = tempfile::tempdir().unwrap();
    let zone = test_cache_zone("ns-plain-iso", &cache_dir);
    let listen_addr = addr("127.0.0.1:18283");
    let backend = rr_backend(&[up_addr], "shared-up");

    let make_ns_vhost = |name: &str, default: bool, id: &str, ns: Option<&str>| {
        let mut settings = test_cache_settings(zone.clone(), |_| {});
        settings.access_log = None;
        let mut raw = test_route_raw(
            id,
            PathMatch::NginxPrefix("/item".into()),
            proxy_action("shared-up"),
            settings,
        );
        raw.namespace = ns.map(str::to_owned);
        crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![name.into()],
            ingress: false,
            default,
            rewrites: vec![],
            routes: vec![Arc::new(raw)],
        }
    };

    let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![test_listener(listen_addr)]);
    snapshot.backends.insert("shared-up".into(), backend);
    snapshot.hosts = vec![
        make_ns_vhost("a.test", false, "r-a", Some("ns-a")),
        make_ns_vhost("b.test", false, "r-b", Some("ns-b")),
        make_ns_vhost("plain.test", true, "r-plain", None),
    ];
    snapshot.reindex();

    let (proxy_addr, listener) =
        start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await;

    // Warm ns-a and confirm plain fast path hits for ns-a.
    assert_cache_body(
        &test_get(proxy_addr, "/item", "a.test").await,
        "MISS",
        "resp-1",
    );
    assert!(
        is_plain_fast_path(&listener, "/item", "a.test"),
        "warm namespaced cache route must hit plain fast path"
    );
    assert_cache_body(
        &test_get(proxy_addr, "/item", "a.test").await,
        "HIT",
        "resp-1",
    );

    // ns-b shares the cache zone, backend, and URI, so it must NOT see ns-a's cached body.
    assert!(
        !is_plain_fast_path(&listener, "/item", "b.test"),
        "unwarmed ns-b must miss plain fast path instead of leaking ns-a"
    );
    assert_cache_body(
        &test_get(proxy_addr, "/item", "b.test").await,
        "MISS",
        "resp-2",
    );
    assert!(is_plain_fast_path(&listener, "/item", "b.test"));
    assert_cache_body(
        &test_get(proxy_addr, "/item", "b.test").await,
        "HIT",
        "resp-2",
    );

    // Unscoped route (namespace: None) must also remain isolated from ns-a and ns-b.
    assert_cache_body(
        &test_get(proxy_addr, "/item", "plain.test").await,
        "MISS",
        "resp-3",
    );
    assert!(is_plain_fast_path(&listener, "/item", "plain.test"));
    assert_cache_body(
        &test_get(proxy_addr, "/item", "plain.test").await,
        "HIT",
        "resp-3",
    );

    // Re-verify ns-a still serves its own cached entry.
    assert_cache_body(
        &test_get(proxy_addr, "/item", "a.test").await,
        "HIT",
        "resp-1",
    );
}

#[tokio::test]
async fn failing_v2_response_plugin_runs_once_per_request_with_and_without_cache() {
    use wasm_encoder::{Function, Instruction as I, ValType};

    let up_addr =
        spawn_http_mock(|_, _| http_resp("200 OK", "Cache-Control: max-age=60\r\n", "origin-ok"))
            .await;

    let mut on_req = Function::new([]);
    on_req.instruction(&I::Call(0));
    on_req.instruction(&I::End);
    let mut on_resp = Function::new([]);
    on_resp.instruction(&I::Unreachable);
    on_resp.instruction(&I::End);
    let wasm_bytes = build_v2_wasm(
        &[("rgnix_v2", "decide_pass", vec![], vec![ValType::I32])],
        &["on_request", "on_response"],
        vec![on_req, on_resp],
        &[],
    );

    let listen_addr = addr("127.0.0.1:18284");
    let cache_dir = tempfile::tempdir().unwrap();
    let zone = test_cache_zone("v2-fail-once", &cache_dir);

    let mut snapshot = test_snapshot(
        listen_addr,
        vec![("up", rr_backend(&[up_addr], "up"))],
        vec![],
    );
    let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 4);
    let trap_script = shared.compiler.from_bytes(&wasm_bytes, true).unwrap();

    let mut plain_settings = crate::model::Settings::default();
    plain_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailClosed;
    let mut cached_settings = test_cache_settings(zone, |_| {});
    cached_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailClosed;

    snapshot.hosts[0].routes = vec![
        script_route(
            "v2-trap-plain",
            PathMatch::NginxPrefix("/plain".into()),
            proxy_action("up"),
            plain_settings,
            trap_script.clone(),
            None,
        ),
        script_route(
            "v2-trap-cached",
            PathMatch::NginxPrefix("/cached".into()),
            proxy_action("up"),
            cached_settings,
            trap_script,
            None,
        ),
    ];
    snapshot.reindex();
    shared.publish(snapshot).unwrap();

    let (proxy_addr, _listener) = start_test_proxy(shared.clone(), listen_addr).await;

    let r_plain = test_get(proxy_addr, "/plain", "test").await;
    assert!(r_plain.starts_with("HTTP/1.1 500"), "{r_plain}");
    let plain_errors = shared
        .telemetry
        .plugin_evaluations
        .with_label_values(&["v2-trap-plain", "error"])
        .get();
    assert_eq!(
        plain_errors, 1,
        "FailClosed on_response trap without cache must run once, not again on the 500 error"
    );

    let r_cached = test_get(proxy_addr, "/cached", "test").await;
    assert!(r_cached.starts_with("HTTP/1.1 500"), "{r_cached}");
    let cached_errors = shared
        .telemetry
        .plugin_evaluations
        .with_label_values(&["v2-trap-cached", "error"])
        .get();
    assert_eq!(
        cached_errors, 1,
        "FailClosed on_response trap during cache preview must run once, not again on the 500 error"
    );
}

#[tokio::test]
async fn plain_fast_path_emits_combined_and_json_access_logs() {
    let log_dir = tempfile::tempdir().unwrap();
    let combined_path = log_dir.path().join("combined.log");
    let json_path = log_dir.path().join("json.log");
    let listen_addr = addr("127.0.0.1:18285");

    let mut combined_settings = crate::model::Settings {
        access_log: Some(combined_path.clone()),
        ..Default::default()
    };
    combined_settings.log_policy.json = false;
    let mut json_settings = crate::model::Settings {
        access_log: Some(json_path.clone()),
        ..Default::default()
    };
    json_settings.log_policy.json = true;

    let routes = vec![
        return_route(
            "r-combined",
            PathMatch::Exact("/combined".into()),
            200,
            "ok-combined",
            combined_settings,
        ),
        return_route(
            "r-json",
            PathMatch::Exact("/json".into()),
            201,
            "ok-json",
            json_settings,
        ),
    ];
    let (proxy_addr, listener) = start_routes_proxy(listen_addr, vec![], routes).await;

    assert!(
        is_plain_fast_path(&listener, "/combined", "log.test"),
        "access_log combined route without script must stay on plain fast path"
    );
    assert!(
        is_plain_fast_path(&listener, "/json", "log.test"),
        "access_log json route without script must stay on plain fast path"
    );

    let r1 = test_get_headers(
        proxy_addr,
        "/combined?token=secret123&x=1",
        "log.test",
        "User-Agent: plain-ua\r\nReferer: https://ref.test/?api_key=k\r\n",
    )
    .await;
    assert!(
        r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("ok-combined"),
        "{r1}"
    );

    let r2 = test_get_headers(
        proxy_addr,
        "/json?token=secret456",
        "log.test",
        "User-Agent: plain-json-ua\r\n",
    )
    .await;
    assert!(
        r2.starts_with("HTTP/1.1 201") && r2.ends_with("ok-json"),
        "{r2}"
    );

    let combined_line = wait_log_line(&combined_path).await;
    assert!(
        combined_line.contains("\"GET /combined?token=[REDACTED]&x=1 HTTP/1.1\" 200 11")
            && combined_line.contains("\"https://ref.test/?api_key=[REDACTED]\"")
            && combined_line.contains("\"plain-ua\"")
            && combined_line.contains("route=\"r-combined\""),
        "unexpected combined log line: {combined_line}"
    );
    let json_line = wait_log_line(&json_path).await;
    let parsed: serde_json::Value =
        serde_json::from_str(json_line.trim()).expect("valid JSON access log");
    assert_eq!(parsed["method"], "GET");
    assert_eq!(parsed["uri"], "/json?token=[REDACTED]");
    assert_eq!(parsed["protocol"], "HTTP/1.1");
    assert_eq!(parsed["status"], 201);
    assert_eq!(parsed["bytes"], 7);
    assert_eq!(parsed["route"], "r-json");
    assert_eq!(parsed["user_agent"], "plain-json-ua");
    assert_eq!(parsed["trace_sampled"], false);
    assert!(parsed["grpc_status"].is_null());
}
