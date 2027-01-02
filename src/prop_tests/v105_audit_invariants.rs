//! Security, formal-counterexample, and stability regression invariants from
//! the v1.0.5 full-codebase audit across all 6 subsystems:
//! - Data plane, HTTP/1.1/2/3 protocol boundaries, and TLS SNI-to-Host binding
//! - Cache storage, response buffering, and compression
//! - Identity/forwarding, mTLS, traffic limiting, TLS policy, and Ingress policy
//! - Scripting, Wasm host validation, and OCI artifact supply-chain hardening
//! - XDP / eBPF packet parsing, policy, and ban-handoff security
//! - Control plane, Gateway API conformance/isolation, config parser, and telemetry

use crate::{
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    compression,
    gateway::{
        self,
        routes::{Entry, ListenerRoutes, Policy as GwPolicy, Routing},
        spec::{Match, Redirect},
    },
    identity::{self, IdentityPolicy},
    model::{
        Action, Certificate, PathMatch, RewriteFlag, RewriteRule, Route, RuntimeSnapshot, Settings,
        TlsHost, apply_rewrites,
    },
    proxy::{
        self, filter_trailer_header_values, filter_trailer_map, https_redirect_checked,
        strip_hop_headers, tls_sni_matches_host, validate_connection_header,
        validate_request_transfer_encoding,
    },
    regex_util::BoundedRegex,
    script::{self, RequestData, RequestHeaders, artifact},
    security::mtls,
    telemetry::sharded,
    tenancy::Tenants,
    tls_policy::{KxGroup, PqcMode, TlsPolicy},
    traffic::{Concurrency, ExternalRateLimit, FailureMode, Key, Limiter, Policy as TrafficPolicy},
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use http_body_util::{BodyExt, StreamBody};
use hyper::{Response, body::Frame};
use prometheus::core::Collector;
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, SystemTime},
};

fn self_signed_cert(cn: &str) -> Arc<Certificate> {
    let rsa = openssl::rsa::Rsa::generate(1024).unwrap();
    let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let mut b = openssl::x509::X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    let nb = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
    let na = openssl::asn1::Asn1Time::days_from_now(30).unwrap();
    b.set_not_before(&nb).unwrap();
    b.set_not_after(&na).unwrap();
    b.sign(&pkey, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert_pem = b.build().to_pem().unwrap();
    let key_pem = pkey.private_key_to_pem_pkcs8().unwrap();
    Arc::new(Certificate::parse(&cert_pem, &key_pem).unwrap())
}

// ===========================================================================
// Batch 1: Data Plane, Protocol Compliance & TLS SNI-to-Host Binding
// ===========================================================================

#[test]
fn dp3_dp5_dp9_dp12_connection_obs_text_trailers_redirects_and_transfer_encoding() {
    // DP-3: obs-text / non-ASCII bytes in Connection must be rejected (400),
    // and strip_hop_headers must still strip valid tokens from raw-byte Connection values.
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONNECTION,
        HeaderValue::from_bytes(b"keep-alive, \x80, x-secret").unwrap(),
    );
    headers.insert("x-secret", HeaderValue::from_static("leak"));
    assert!(
        validate_connection_header(&headers).is_err(),
        "DP-3: obs-text in Connection header must fail validation"
    );
    strip_hop_headers(&mut headers);
    assert!(
        !headers.contains_key("x-secret"),
        "DP-3: strip_hop_headers must honor tokens alongside obs-text bytes"
    );

    // DP-5: RFC 9110 §6.5.1 forbidden trailers + route-managed headers must be stripped.
    let blocked = vec![
        HeaderName::from_static("x-auth-user"),
        HeaderName::from_static("x-injected"),
    ];
    let mut trailers = HeaderMap::new();
    for forbidden in [
        "host",
        "authorization",
        "connection",
        "transfer-encoding",
        "content-length",
        "te",
        "trailer",
        "x-auth-user",
        "x-injected",
    ] {
        trailers.insert(
            HeaderName::from_bytes(forbidden.as_bytes()).unwrap(),
            HeaderValue::from_static("spoofed"),
        );
    }
    trailers.insert("x-checksum", HeaderValue::from_static("sha256:abc"));
    filter_trailer_map(&mut trailers, &blocked);
    assert_eq!(trailers.len(), 1);
    assert_eq!(trailers.get("x-checksum").unwrap(), "sha256:abc");

    let mut req_headers = HeaderMap::new();
    req_headers.insert(
        http::header::TRAILER,
        HeaderValue::from_static("Authorization, X-Auth-User, X-Checksum, Host"),
    );
    let filtered = filter_trailer_header_values(&req_headers, &blocked).unwrap();
    assert_eq!(filtered.to_str().unwrap(), "x-checksum");

    // DP-9: Empty Host (e.g. HTTP/1.0) must never produce protocol-relative open redirect.
    assert!(https_redirect_checked("", "//attacker.test/login", 443).is_none());
    assert!(https_redirect_checked("   ", "/path", 8443).is_none());
    assert_eq!(
        https_redirect_checked("app.test", "/path", 443).as_deref(),
        Some("https://app.test/path")
    );
    let gw_policy = GwPolicy {
        redirect: Some(Redirect {
            scheme: Some("https".into()),
            hostname: None,
            port: None,
            status_code: Some(301),
            path: None,
        }),
        ..Default::default()
    };
    let empty_host_req = RequestData {
        host: String::new(),
        path: "/login".into(),
        ..Default::default()
    };
    assert!(
        gw_policy
            .location(
                "/login",
                &empty_host_req,
                &PathMatch::GatewayPrefix("/".into()),
                false
            )
            .is_none(),
        "DP-9: Gateway redirect with empty Host and no hostname override must fail closed"
    );

    // DP-12D: Non-chunked Transfer-Encoding on HTTP/1.1 requests must fail with 501.
    let mut te_ok = HeaderMap::new();
    te_ok.insert(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    assert!(validate_request_transfer_encoding(&te_ok).is_ok());

    let mut te_bad = HeaderMap::new();
    te_bad.insert(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("gzip, chunked"),
    );
    let err = validate_request_transfer_encoding(&te_bad).unwrap_err();
    assert_eq!(err.etype(), &crate::error::ErrorType::HTTPStatus(501));
}

#[test]
fn sec1_tls_sni_host_binding_prevents_mtls_bypass_and_cross_cert_fronting() {
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let cert_a = self_signed_cert("public.test");
    let cert_b = self_signed_cert("admin.test");
    let mtls_required = mtls::Policy {
        mode: mtls::Mode::Required,
        store_id: 42,
        ..Default::default()
    };

    let mut snapshot = RuntimeSnapshot::empty(vec![]);
    snapshot.certificates = vec![
        TlsHost {
            listener: addr,
            name: "public.test".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a.clone()),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "san.test".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a.clone()),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "admin.test".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a.clone()),
            client_auth: mtls_required,
        },
        TlsHost {
            listener: addr,
            name: "tenant-b.test".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_b),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "withdrawn.test".into(),
            ingress: false,
            default: false,
            certificate: None,
            client_auth: mtls::Policy::default(),
        },
    ];
    snapshot.reindex();

    assert!(tls_sni_matches_host(
        &snapshot,
        addr,
        "public.test",
        "public.test",
        true,
    ));
    // Shared certificate + identical mTLS policy permits legitimate HTTP/2 coalescing.
    assert!(tls_sni_matches_host(
        &snapshot,
        addr,
        "public.test",
        "san.test",
        true,
    ));
    // Different mTLS policy must trigger 421 on TCP/H1/H2 even when the leaf cert is identical.
    assert!(
        !tls_sni_matches_host(&snapshot, addr, "public.test", "admin.test", true),
        "SEC-1: SNI public.test (mTLS off) must not coalesce onto admin.test (mTLS on)"
    );
    // HTTP/3 (require_same_client_auth=false) negotiates a listener-wide CA union and
    // checks per-host mTLS authorization separately, while still blocking different/withdrawn certs.
    assert!(tls_sni_matches_host(
        &snapshot,
        addr,
        "public.test",
        "admin.test",
        false,
    ));
    // Different leaf certificate must trigger 421 on all protocols.
    assert!(
        !tls_sni_matches_host(&snapshot, addr, "public.test", "tenant-b.test", true),
        "SEC-1: SNI public.test must not front tenant-b.test with a different certificate"
    );
    assert!(
        !tls_sni_matches_host(&snapshot, addr, "public.test", "tenant-b.test", false),
        "SEC-1: HTTP/3 must still reject different-certificate coalescing"
    );
    // Withdrawn certificate must trigger 421.
    assert!(
        !tls_sni_matches_host(&snapshot, addr, "public.test", "withdrawn.test", true),
        "SEC-1: withdrawn host must never be served over another SNI connection"
    );

    // Gateway API HTTPS listener isolation (GEP-3567): listeners sharing the same certificate
    // must return 421 Misdirected Request when SNI and Host select different listeners.
    let mut gw_snap = RuntimeSnapshot::empty(vec![]);
    gw_snap.gateway = Some(crate::gateway::routes::Routing::default());
    gw_snap.certificates = vec![
        TlsHost {
            listener: addr,
            name: String::new(),
            ingress: false,
            default: true,
            certificate: Some(cert_a.clone()),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "second-example.org".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a.clone()),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "*.wildcard.org".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a.clone()),
            client_auth: mtls::Policy::default(),
        },
        TlsHost {
            listener: addr,
            name: "fourth-example.wildcard.org".into(),
            ingress: false,
            default: false,
            certificate: Some(cert_a),
            client_auth: mtls::Policy::default(),
        },
    ];
    gw_snap.reindex();
    for (sni, host, expect_ok) in [
        ("example.org", "example.org", true),
        ("example.org", "unknown-example.org", true),
        ("example.org", "second-example.org", false),
        ("second-example.org", "second-example.org", true),
        ("second-example.org", "example.org", false),
        ("second-example.org", "unknown-example.org", false),
        (
            "third-example.wildcard.org",
            "fith-example.wildcard.org",
            true,
        ),
        (
            "third-example.wildcard.org",
            "fourth-example.wildcard.org",
            false,
        ),
        ("third-example.wildcard.org", "second-example.org", false),
        (
            "fourth-example.wildcard.org",
            "fourth-example.wildcard.org",
            true,
        ),
        (
            "fourth-example.wildcard.org",
            "fith-example.wildcard.org",
            false,
        ),
        ("unknown-example.org", "example.org", true),
    ] {
        assert_eq!(
            tls_sni_matches_host(&gw_snap, addr, sni, host, true),
            expect_ok,
            "Gateway 421 mismatch for sni={sni} host={host}"
        );
    }
}

// ===========================================================================
// Batch 2: Cache Storage, Buffering & Compression
// ===========================================================================

#[tokio::test]
async fn cache_age_overflow_expires_status_guards_reload_shrink_and_no_destructive_evict() {
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(60));
    let req = HeaderMap::new();

    // CACHE-8: u64 overflow in Age must saturate to u64::MAX (not fall back to 0),
    // duplicate Age headers take max, and non-numeric Age fails closed.
    let mut h_overflow = HeaderMap::new();
    h_overflow.insert(
        http::header::AGE,
        HeaderValue::from_static("999999999999999999999999999999"),
    );
    assert_eq!(cache::initial_age(&h_overflow, cache::now()), u64::MAX);
    h_overflow.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=600"),
    );
    assert!(
        cache::metadata(&policy, cache::digest("overflow"), &req, 200, &h_overflow).is_none(),
        "CACHE-8: overflowed Age must expire response immediately"
    );

    let mut h_dup_age = HeaderMap::new();
    h_dup_age.append(http::header::AGE, HeaderValue::from_static("5"));
    h_dup_age.append(http::header::AGE, HeaderValue::from_static("120"));
    assert_eq!(cache::initial_age(&h_dup_age, cache::now()), 120);

    let mut h_bad_age = HeaderMap::new();
    h_bad_age.insert(http::header::AGE, HeaderValue::from_static("not-a-number"));
    assert!(
        cache::metadata(&policy, cache::digest("bad-age"), &req, 200, &h_bad_age).is_none(),
        "CACHE-8: malformed Age header must fail closed"
    );

    // CACHE-9: 205 excluded, duplicate max-age takes min, invalid secondary Expires expires,
    // 401/403/500 not implicitly cached from origin Cache-Control without policy.valid.
    assert!(cache::metadata(&policy, cache::digest("205"), &req, 205, &HeaderMap::new()).is_none());

    let mut h_dup_ma = HeaderMap::new();
    h_dup_ma.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=0, max-age=3600"),
    );
    assert!(
        cache::metadata(&policy, cache::digest("dup-ma"), &req, 200, &h_dup_ma).is_none(),
        "CACHE-9: duplicate max-age must take minimum (0)"
    );

    let mut h_multi_exp = HeaderMap::new();
    let future = SystemTime::now() + Duration::from_secs(3600);
    h_multi_exp.append(
        http::header::EXPIRES,
        HeaderValue::from_str(&httpdate::fmt_http_date(future)).unwrap(),
    );
    h_multi_exp.append(http::header::EXPIRES, HeaderValue::from_static("0"));
    assert!(
        cache::metadata(&policy, cache::digest("multi-exp"), &req, 200, &h_multi_exp).is_none(),
        "CACHE-9: invalid secondary Expires header must treat response as expired"
    );

    let mut h_err_cc = HeaderMap::new();
    h_err_cc.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    for status in [401u16, 403, 407, 500, 502, 503] {
        assert!(
            cache::metadata(&policy, cache::digest("err"), &req, status, &h_err_cc).is_none(),
            "CACHE-9: status {status} must not be implicitly cached without policy.valid"
        );
    }

    // CACHE-14 & CACHE-15: Zone::update_config updates limits in-place without flock failure,
    // and Zone::evict pre-check avoids wiping innocent entries when a pinned entry blocks fit.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = ZoneConfig {
        name: "z".into(),
        path: dir.path().to_path_buf(),
        keys_size: 128 * 1024,
        max_size: 200 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1, 2],
    };
    let zone = Zone::open(&cfg).unwrap();
    let pinned_key = cache::digest("/pinned");
    let innocent_key = cache::digest("/innocent");
    let mut w1 = zone
        .writer(
            cache::metadata(&policy, pinned_key.clone(), &req, 200, &HeaderMap::new()).unwrap(),
            None,
        )
        .await
        .unwrap();
    w1.write(&vec![b'p'; 80 * 1024]).await.unwrap();
    w1.finish().await.unwrap();
    let mut w2 = zone
        .writer(
            cache::metadata(&policy, innocent_key.clone(), &req, 200, &HeaderMap::new()).unwrap(),
            None,
        )
        .await
        .unwrap();
    w2.write(&vec![b'i'; 20 * 1024]).await.unwrap();
    w2.finish().await.unwrap();

    // Pin the 80 KiB entry; then try to reserve 150 KiB (cannot fit even if innocent is evicted).
    let _pinned_hit = zone.lookup(&pinned_key, &req).await.unwrap();
    let mut w3 = zone
        .writer(
            cache::metadata(
                &policy,
                cache::digest("/too-big"),
                &req,
                200,
                &HeaderMap::new(),
            )
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    assert!(w3.write(&vec![b'x'; 130 * 1024]).await.is_err());
    drop(w3);
    assert!(
        zone.lookup(&innocent_key, &req).await.is_some(),
        "CACHE-15: failed eviction due to pinned entry must not destructively wipe innocent entries"
    );

    // Live config update via update_config shrinks max_size and evicts unpinned entries cleanly.
    drop(_pinned_hit);
    cfg.max_size = 90 * 1024;
    zone.update_config(&cfg);
    assert_eq!(zone.max_size(), 90 * 1024);
    assert!(zone.test_budget().0 <= 90 * 1024);
}

#[tokio::test]
async fn cache_bypass_headers_global_spool_limit_and_compression_invariants() {
    // Non-UTF-8 Cache-Control, max-age=0, min-fresh, multi-token Pragma bypass cache.
    for val in [
        HeaderValue::from_bytes(b"public, \xff").unwrap(),
        HeaderValue::from_static("max-age=0"),
        HeaderValue::from_static("min-fresh=15"),
    ] {
        let mut h = HeaderMap::new();
        h.insert(http::header::CACHE_CONTROL, val);
        assert!(proxy::hyper::cache::has_bypass_request_headers(&h));
    }
    let mut h_pragma = HeaderMap::new();
    h_pragma.insert(
        http::header::PRAGMA,
        HeaderValue::from_static("custom, no-cache"),
    );
    assert!(proxy::hyper::cache::has_bypass_request_headers(&h_pragma));

    // Global spool limit bounds total disk spill and releases upon drop.
    {
        let _spool_guard =
            proxy::hyper::buffering::override_global_spool_limit_for_test(4096).await;
        let dir = tempfile::tempdir().unwrap();
        let policy = CachePolicy {
            buffering: true,
            buffers: 1,
            buffer_size: 16,
            max_temp_file_size: 64 * 1024,
            temp_path: dir.path().to_path_buf(),
            ..Default::default()
        };
        let stream = futures::stream::iter(vec![
            Ok::<_, proxy::hyper::body::BoxError>(Frame::data(Bytes::from(vec![b'a'; 1024]))),
            Ok(Frame::data(Bytes::from(vec![b'b'; 1024]))),
        ]);
        let resp = Response::new(proxy::hyper::body::Payload::Stream(Box::pin(
            StreamBody::new(stream),
        )));
        let wrapped =
            proxy::hyper::buffering::wrap(resp, &policy, Duration::from_secs(5), None, None);
        let body = wrapped.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.len(), 2048);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while proxy::hyper::buffering::global_spool_used_for_test() != 0
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            proxy::hyper::buffering::global_spool_used_for_test(),
            0,
            "global spool bytes must be reclaimed after response body finishes"
        );
    }

    // Compression invariants: CONNECT skipped, no-transform respected, identity q-value, 304 metadata.
    let comp_policy = compression::Compression {
        gzip: 1,
        brotli: 4,
        min_length: 0,
        types: vec!["text/plain".into()],
    };
    let mut req_h = HeaderMap::new();
    req_h.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("br;q=0.5, identity;q=0.9"),
    );
    let (mut head, _) = http::Response::new(()).into_parts();
    head.headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    head.headers.insert(
        http::header::CONTENT_LENGTH,
        HeaderValue::from_static("100"),
    );
    assert!(
        compression::selected_encoding(&Method::CONNECT, &req_h, &head, &comp_policy).is_none(),
        "CONNECT responses must never be compressed"
    );
    assert!(
        compression::selected_encoding(&Method::GET, &req_h, &head, &comp_policy).is_none(),
        "explicit identity;q=0.9 must beat br;q=0.5"
    );

    // 304 metadata: weakens strong ETag and adds Vary: Accept-Encoding.
    let mut req_br = HeaderMap::new();
    req_br.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("br"),
    );
    let (mut head_304, _) = http::Response::new(()).into_parts();
    head_304.status = http::StatusCode::NOT_MODIFIED;
    head_304.headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    head_304
        .headers
        .insert(http::header::ETAG, HeaderValue::from_static("\"abc123\""));
    compression::apply_metadata_headers(&Method::GET, &req_br, &mut head_304, &comp_policy)
        .unwrap();
    assert_eq!(
        head_304.headers.get(http::header::ETAG).unwrap(),
        "W/\"abc123\""
    );
    assert!(
        head_304
            .headers
            .get(http::header::VARY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("accept-encoding")
    );
}

// ===========================================================================
// Batch 3: Identity, Traffic Limiter, TLS Policy & Ingress
// ===========================================================================

#[test]
fn identity_cidr_canonicalization_rtl_xff_traffic_rls_and_ingress_port() {
    // IPv4-mapped IPv6 CIDR canonicalizes to IPv4 CIDR.
    let mapped_net = identity::network("::ffff:10.0.0.0/104").unwrap();
    assert_eq!(mapped_net.to_string(), "10.0.0.0/8");
    assert!(mapped_net.contains(&IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9))));

    // Right-to-left X-Forwarded-For stops at first untrusted hop even with attacker garbage on left.
    let fwd = IdentityPolicy {
        trusted: vec![identity::network("10.0.0.0/8").unwrap()],
        header: "x-forwarded-for".into(),
        recursive: true,
        access: vec![],
    };
    let mut h = HeaderMap::new();
    h.insert(
        "x-forwarded-for",
        HeaderValue::from_static("attacker-garbage, 203.0.113.5, 10.0.0.9"),
    );
    let resolved = fwd
        .resolve_checked(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), &h, None)
        .unwrap();
    assert_eq!(
        resolved,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        "attacker leftmost garbage must not cause fallback to trusted proxy IP"
    );

    // Non-UTF-8 Cookie header must not hide valid ASCII cookies.
    let mut cookie_map = HeaderMap::new();
    cookie_map.insert(
        http::header::COOKIE,
        HeaderValue::from_bytes(b"bad=\xff; session=tok123").unwrap(),
    );
    let rh = RequestHeaders::from_http(&cookie_map);
    assert_eq!(rh.cookie("session"), Some("tok123"));

    // Traffic limiter: RLS FailureMode::Local shares the exact concurrency bucket with local_only().
    let limiter = Arc::new(Limiter::default());
    let full_policy = TrafficPolicy {
        rate: None,
        concurrency: Some(Concurrency {
            limit: 1,
            key: Key::Ip,
        }),
        external_rate: Some(ExternalRateLimit {
            endpoint: "http://rls.platform.svc:8081".into(),
            domain: "edge".into(),
            timeout: Duration::from_millis(50),
            failure: FailureMode::Local,
            key: Key::Ip,
            descriptor_key: "remote_address".into(),
            headers_passthrough: false,
            ca_pem: None,
        }),
    };
    let local_policy = full_policy.local_only();
    let req = RequestData {
        remote_addr: "198.51.100.7".into(),
        ..Default::default()
    };
    let claims = Default::default();
    let _p1 = limiter
        .acquire("route-a", &full_policy, &req, &claims)
        .expect("first acquire succeeds");
    assert!(
        limiter
            .acquire("route-a", &local_policy, &req, &claims)
            .is_err(),
        "RLS Local fallback must share concurrency bucket with primary policy"
    );

    // Ingress auth_service rejects leading-zero and signed ports.
    assert!(crate::ingress::policy::auth_service("app:80/auth").is_ok());
    assert!(crate::ingress::policy::auth_service("app:080/auth").is_err());
    assert!(crate::ingress::policy::auth_service("app:+80/auth").is_err());

    // TLS policy: Preferred mode with OpenSSL-only SecP384r1MLKEM1024 degrades cleanly
    // for rustls upstream probes while strict validate(true) still rejects it for HTTP/3.
    let pqc_policy = TlsPolicy {
        pqc: PqcMode::Preferred,
        groups: Some(vec![KxGroup::SecP384r1MLKEM1024, KxGroup::X25519]),
        ..Default::default()
    };
    assert!(pqc_policy.validate(true).is_err());
    assert!(pqc_policy.rustls_client_kx_groups().is_ok());
}

// ===========================================================================
// Batch 4 & 5: Scripting, Artifact Registry & XDP Hardening
// ===========================================================================

#[test]
fn script_headers_oci_redirect_ssrf_and_xdp_invariants() {
    // Script header validation: Host allowed on valid request Authority, forbidden on response/userinfo.
    assert!(
        script::validate_header_edit_for("host", Some("api.internal:8080".into()), false).is_ok()
    );
    assert!(
        script::validate_header_edit_for("host", Some("user@evil.test".into()), false).is_err()
    );
    assert!(script::validate_header_edit_for("host", None, false).is_err());
    assert!(script::validate_header_edit_for("host", Some("evil.test".into()), true).is_err());
    assert!(
        script::validate_header_edit_for("proxy-authorization", Some("x".into()), false).is_err()
    );
    assert!(script::validate_header_edit_for("http2-settings", Some("x".into()), false).is_err());

    // OCI redirect: trailing dot rejected; expanded reserved IP space blocked; explicit port matching.
    let policy = artifact::ArtifactPolicy {
        allowed_hosts: vec!["cdn.example.test:443".into()],
        ..Default::default()
    };
    let origin = url::Url::parse("https://registry.example.test/v2/a/blobs/sha256:00").unwrap();
    assert!(
        artifact::validate_oci_blob_redirect(&origin, "https://cdn.example.test./blob", &policy)
            .is_err(),
        "trailing dot in OCI redirect host must be rejected"
    );
    for ip in [
        IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 88, 99, 1)),
        IpAddr::V6("fec0::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("2002:0a00:0001::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("100::1".parse::<Ipv6Addr>().unwrap()),
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
    ] {
        assert!(
            artifact::is_forbidden_redirect_ip(ip),
            "reserved IP {ip} must be blocked for OCI redirects"
        );
    }

    let docker_cfg = serde_json::to_vec(&json!({
        "auths": {
            "reg.example.test:5000": { "auth": script::encode_base64(b"u:p") }
        }
    }))
    .unwrap();
    assert!(
        artifact::parse_dockerconfigjson(
            &docker_cfg,
            "oci://reg.example.test:5000/ns/app@sha256:aa"
        )
        .is_ok()
    );
    assert!(
        artifact::parse_dockerconfigjson(
            &docker_cfg,
            "oci://reg.example.test:5001/ns/app@sha256:aa"
        )
        .is_err(),
        "dockerconfigjson credentials for :5000 must not leak to :5001"
    );

    // XDP C source security invariants: strict SYN flags, syncookie_reject, ceiling_rate, IPv6 atomic fragment handling via bounded unrolled loop.
    let entry_c = include_str!("../xdp/entry.c");
    let packet_c = include_str!("../xdp/packet.c");
    assert!(entry_c.contains("(p->tcp_flags & 0x17) == 0x02"));
    assert!(entry_c.contains("syncookie_reject"));
    assert!(entry_c.contains("cfg->ceiling_rate"));
    assert!(packet_c.contains("(frag_off_flags & 0xfff9U) != 0"));
    assert!(packet_c.contains("if (st->seen_frag)"));
    assert!(packet_c.contains("parse_ipv6_ext_step(&st)"));
    assert!(!packet_c.contains("bpf_loop("));
}

// ===========================================================================
// Batch 6: Control Plane, Gateway API, K8s SSRF, Rewrite & Telemetry
// ===========================================================================

#[test]
fn gateway_prefix_trailing_slash_tenant_isolation_grpc_precedence_and_dedup() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();

    // CP-1: Consecutive slashes rejected; Gateway trailing-slash semantics enforced.
    let bad: Match =
        serde_json::from_value(json!({"path":{"type":"PathPrefix","value":"/api////"}})).unwrap();
    assert!(bad.path_match(false).is_err());

    let trailing = PathMatch::GatewayPrefix("/api/".into());
    assert!(!trailing.matches("/api"));
    assert!(trailing.matches("/api/"));
    assert!(trailing.matches("/api/v1"));

    let plain = PathMatch::GatewayPrefix("/api".into());
    assert!(plain.matches("/api"));
    assert!(plain.matches("/api/"));
    assert!(plain.matches("/api/v1"));
    assert!(!plain.matches("/apix"));

    // CP-3: Cross-tenant Gateway hostname fallthrough prevented.
    let tenants = Tenants::default();
    let quota = crate::tenancy::Quota::default();
    let tenant_a = tenants.tenant("tenant-a", &quota);
    let tenant_b = tenants.tenant("tenant-b", &quota);

    let make_entry = |id: &str, host: &str, matcher_json: serde_json::Value, grpc: bool, tenant| {
        let matcher: Match = serde_json::from_value(matcher_json).unwrap();
        let path = matcher.path_match(grpc).unwrap();
        Entry {
            hostname: host.into(),
            matcher,
            grpc,
            order: ("2026-01-01".into(), "ns".into(), id.into(), 0, 0),
            route_id: id.into(),
            route: Arc::new(Route {
                metrics: Default::default(),
                id: id.into(),
                namespace: None,
                tenant,
                rollout: None,
                matcher: path,
                action: Action::Unavailable,
                settings: Settings::default(),
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            }),
        }
    };

    let mut routing = Routing::default();
    routing.listeners.push(ListenerRoutes {
        address: addr,
        hostname: String::new(),
        entries: vec![
            make_entry(
                "tenant-a-api",
                "api.example.test",
                json!({"path":{"type":"PathPrefix","value":"/known"}}),
                false,
                Some(tenant_a),
            ),
            make_entry(
                "tenant-b-wild",
                "*.example.test",
                json!({"path":{"type":"PathPrefix","value":"/"}}),
                false,
                Some(tenant_b),
            ),
        ],
    });
    routing.reindex();

    let req_unmatched = RequestData {
        method: "GET".into(),
        host: "api.example.test".into(),
        path: "/oauth/callback".into(),
        ..Default::default()
    };
    assert!(
        routing.route(addr, &req_unmatched).is_none(),
        "CP-3: unmatched path on Tenant A's exact host must not fall through to Tenant B's wildcard"
    );

    // CP-7: gRPC Exact beats RegularExpression; duplicate header names cannot pad priority.
    let mut grpc_routing = Routing::default();
    grpc_routing.listeners.push(ListenerRoutes {
        address: addr,
        hostname: String::new(),
        entries: vec![
            make_entry(
                "grpc-regex",
                "rpc.test",
                json!({"method":{"type":"RegularExpression","service":"^app\\..*$","method":"^Get.*$"}}),
                true,
                None,
            ),
            make_entry(
                "grpc-exact",
                "rpc.test",
                json!({"method":{"type":"Exact","service":"app.Users"}}),
                true,
                None,
            ),
            make_entry(
                "hdr-padded",
                "hdr.test",
                json!({
                    "path":{"type":"PathPrefix","value":"/v1"},
                    "headers":[
                        {"name":"X-Env","value":"prod"},
                        {"name":"x-env","value":"prod"},
                        {"name":"X-ENV","value":"prod"}
                    ]
                }),
                false,
                None,
            ),
            make_entry(
                "hdr-two-distinct",
                "hdr.test",
                json!({
                    "path":{"type":"PathPrefix","value":"/v1"},
                    "headers":[
                        {"name":"X-Env","value":"prod"},
                        {"name":"X-Tier","value":"gold"}
                    ]
                }),
                false,
                None,
            ),
        ],
    });
    grpc_routing.reindex();

    let grpc_req = RequestData {
        method: "POST".into(),
        host: "rpc.test".into(),
        path: "/app.Users/GetProfile".into(),
        headers: [("content-type".into(), "application/grpc".into())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    assert_eq!(
        grpc_routing.route(addr, &grpc_req).unwrap().id,
        "grpc-exact",
        "CP-7: gRPC Exact method match must strictly outrank RegularExpression"
    );

    let hdr_req = RequestData {
        method: "GET".into(),
        host: "hdr.test".into(),
        path: "/v1/items".into(),
        headers: [
            ("x-env".into(), "prod".into()),
            ("x-tier".into(), "gold".into()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    };
    assert_eq!(
        grpc_routing.route(addr, &hdr_req).unwrap().id,
        "hdr-two-distinct",
        "CP-7: duplicate header match names must not inflate route priority"
    );
}

#[test]
fn k8s_rls_ssrf_external_rewrite_encoding_route_policy_null_and_sharded_hist() {
    // CP-2: Kubernetes external-rate-limit blocks raw IPs, loopback, localhost, and cloud IMDS.
    for bad_ep in [
        "http://127.0.0.1:8081",
        "http://169.254.169.254:80",
        "http://[::1]:8081",
        "http://10.0.0.5:8081",
        "http://localhost:8081",
        "http://metadata.google.internal:80",
    ] {
        let ext = ExternalRateLimit {
            endpoint: bad_ep.into(),
            domain: "d".into(),
            timeout: Duration::from_millis(50),
            failure: FailureMode::Closed,
            key: Key::Ip,
            descriptor_key: "ip".into(),
            headers_passthrough: false,
            ca_pem: None,
        };
        assert!(
            ext.validate_kubernetes().is_err(),
            "CP-2: K8s external-rate-limit must reject {bad_ep}"
        );
    }
    let good_ext = ExternalRateLimit {
        endpoint: "http://rls.platform.svc:8081".into(),
        domain: "d".into(),
        timeout: Duration::from_millis(50),
        failure: FailureMode::Closed,
        key: Key::Ip,
        descriptor_key: "ip".into(),
        headers_passthrough: false,
        ca_pem: None,
    };
    assert!(good_ext.validate_kubernetes().is_ok());

    // CP-9: External rewrite redirects percent-encode `?` and `#` in path captures while rejecting CRLF.
    let rule = RewriteRule {
        regex: BoundedRegex::compile("^/go/(.*)$", false).unwrap(),
        replacement: "https://dest.example.test/p/$1".into(),
        flag: RewriteFlag::Redirect,
    };
    let out = apply_rewrites(std::slice::from_ref(&rule), "/go/a?evil=1#frag", "").unwrap();
    match out {
        crate::model::RewriteOutcome::Redirect { location, .. } => {
            assert_eq!(location, "https://dest.example.test/p/a%3Fevil=1%23frag");
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
    let crlf_rule = RewriteRule {
        regex: BoundedRegex::compile("(?s)^/go/(.*)$", false).unwrap(),
        replacement: "https://dest.example.test/p/$1".into(),
        flag: RewriteFlag::Redirect,
    };
    assert!(apply_rewrites(&[crlf_rule], "/go/bad\r\nInjected: 1", "").is_err());

    // CP-11: RoutePolicy targetRefs with explicit JSON nulls must still match same-namespace route.
    let policy_obj: kube::core::DynamicObject = serde_json::from_value(json!({
        "apiVersion": "rgnix.io/v1beta1",
        "kind": "RoutePolicy",
        "metadata": {"name": "p1", "namespace": "app"},
        "spec": {
            "targetRefs": [{
                "group": "gateway.networking.k8s.io",
                "kind": "HTTPRoute",
                "name": "web",
                "namespace": null,
                "sectionName": null,
                "port": null
            }],
            "traffic": {
                "revision": "rev-1",
                "backends": [
                    {"service": "svc-a:80", "weight": 90},
                    {"service": "svc-b:80", "weight": 10}
                ]
            }
        }
    }))
    .unwrap();
    let rollout = gateway::route_policy::effective_traffic_policy(
        std::iter::once(&policy_obj),
        "app",
        "HTTPRoute",
        "web",
    )
    .unwrap();
    assert!(
        rollout.is_some(),
        "CP-11: RoutePolicy targetRef with explicit JSON nulls must attach"
    );

    // CP-14: Sharded histogram ignores NaN and preserves exact finite sum.
    let hist =
        sharded::Histogram::with_opts(prometheus::HistogramOpts::new("audit_test_hist", "test"), 4)
            .unwrap();
    hist.observe(0.25);
    hist.observe(f64::NAN);
    hist.observe(0.75);
    let mf = hist.collect();
    let h = mf[0].get_metric()[0].get_histogram();
    assert_eq!(h.get_sample_count(), 2);
    assert!((h.get_sample_sum() - 1.0).abs() < 1e-6);
}
