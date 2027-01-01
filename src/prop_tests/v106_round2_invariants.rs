//! Round 2 full-codebase security, formal-counterexample, and stability regression
//! and property tests covering Groups B (Data Plane / HTTP/1.1 / Compression / Cache),
//! C (Auth / TLS / Multi-Tenancy / SSRF / Identity / mTLS / Preview / History),
//! and D (XDP / Wasm & RGL Scripting / Gateway Route Index).

use super::Rng;
use crate::{
    cache::{Policy as CachePolicy, Zone, ZoneConfig, storage},
    compression::{self, BrotliPermit, Compression, Negotiated},
    gateway::{
        self,
        controller::Resources as GwResources,
        routes::{Entry, ListenerRoutes, Routing},
        spec::{Match, NamedMatch},
    },
    history::History,
    identity::IdentityPolicy,
    model::{
        Action, Listener, PathMatch, RewriteFlag, RewriteOutcome, RewriteRule, Route,
        RuntimeSnapshot, Settings, VirtualHost, apply_rewrites,
    },
    proxy::{
        self, filter_response_trailer_header, filter_response_trailer_map,
        validate_request_transfer_encoding,
    },
    runtime::Shared,
    script::{
        self, Compiler, HeaderOp, PluginAbi, RequestData, RequestHeaders, apply_header_ops,
        artifact::{ArtifactPolicy, ArtifactRequest, ArtifactStore},
    },
    tenancy::{self, Domains, Quota, Tenants},
    traffic::{ExternalRateLimit, rls::is_forbidden_dns_ip},
};
use http::{HeaderMap, HeaderValue, Method};
use kube::core::DynamicObject;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn test_req(host: &str, path: &str, query: &str, headers: BTreeMap<String, String>) -> RequestData {
    RequestData {
        method: "GET".into(),
        path: path.into(),
        query: query.into(),
        scheme: "http".into(),
        host: host.into(),
        remote_addr: "127.0.0.1".into(),
        now_ms: 0,
        headers: RequestHeaders::from(headers),
        claims: Default::default(),
        body: None,
        backend_health: BTreeMap::new(),
        defense: Default::default(),
    }
}

// ===========================================================================
// B1 & B2: Encoded-slash + dot-segment bypass & single-decode rewrite safety
// ===========================================================================

#[test]
fn r2_b1_b2_encoded_slash_dot_segment_rejection_and_single_decode_rewrite() {
    // B1: Paths combining `%2f`/`%2F` with dot segments or collapsing into `//`/`.`/`..`
    // MUST be rejected (prevents proxy/backend route, auth, and cache key divergence).
    let malicious = [
        "/public/a%2fb/../../admin",
        "/public/a%2Fb/../secret",
        "/api/%2f..%2fadmin",
        "/api/%2F%2e%2e%2Fadmin",
        "/a/b%2f./c",
        "/a/%2f/b",
        "/%2f",
        "/foo/bar%2f..",
        "/foo/%2e%2e/a%2fb",
    ];
    for path in malicious {
        assert!(
            proxy::normalized_path(path).is_err(),
            "B1: ambiguous encoded-slash traversal path `{path}` must be rejected"
        );
    }

    // Randomized property check: ANY path containing `%2f`/`%2F` alongside `.` / `..` / `%2e`
    // must be rejected by `normalized_path`.
    let mut rng = Rng::from_env(0xB1_0002);
    let segs = ["public", "api", "v1", "items", "admin"];
    let slashes = ["%2f", "%2F"];
    let dots = [".", "..", "%2e", "%2e%2e", "%2E%2E"];
    for _ in 0..200 {
        let s1 = segs[rng.next_usize(segs.len())];
        let s2 = segs[rng.next_usize(segs.len())];
        let sl = slashes[rng.next_usize(slashes.len())];
        let dt = dots[rng.next_usize(dots.len())];
        let path = if rng.next_usize(2) == 0 {
            format!("/{s1}/x{sl}y/{dt}/{s2}")
        } else {
            format!("/{s1}/{dt}/x{sl}y/{s2}")
        };
        assert!(
            proxy::normalized_path(&path).is_err(),
            "B1 property: `{path}` must fail normalization"
        );
    }

    // Benign paths with `%2F` and no dot segments remain valid and preserve encoded slashes.
    for benign in [
        "/api/items/acct%2F42",
        "/files/hello%20world/a%2Fb",
        "/v1/keys/ns%2fname/meta",
    ] {
        assert!(
            proxy::normalized_path(benign).is_ok(),
            "B1: benign encoded-slash path `{benign}` must remain valid"
        );
    }

    // B2: NGINX `rewrite` must NOT double percent-decode captured path segments, and
    // literal `%` (from decoded `%25`) must NOT trigger invalid percent-encoding HTTP 500s.
    let rule = RewriteRule {
        regex: crate::regex_util::BoundedRegex::compile("^/public/(.*)$", false).unwrap(),
        replacement: "/internal/$1".into(),
        flag: RewriteFlag::Break,
    };
    let outcome = apply_rewrites(std::slice::from_ref(&rule), "/public/%2e%2e%2fsecret", "")
        .expect("single-decode rewrite must succeed");
    assert_eq!(
        outcome,
        RewriteOutcome::Continue {
            path: "/internal/%2e%2e%2fsecret".into(),
            query: None,
            last: false,
        },
        "B2: rewrite must not double-decode `%2e%2e%2f` into `/secret` traversal!"
    );

    // Literal percent `%` (e.g. from decoded `%25`) must NOT fail normalization with 500.
    let pct_outcome = apply_rewrites(std::slice::from_ref(&rule), "/public/100%-done", "")
        .expect("B2: literal percent in rewrite must not fail with 500");
    assert_eq!(
        pct_outcome,
        RewriteOutcome::Continue {
            path: "/internal/100%-done".into(),
            query: None,
            last: false,
        }
    );
}

// ===========================================================================
// B4, B5 & B6: HTTP/1.1 CL+TE / duplicate chunked smuggling & response trailers
// ===========================================================================

#[tokio::test]
async fn r2_b4_b5_b6_http1_smuggling_and_response_trailers() {
    // B4 (proxy validation): duplicate `chunked` token on single or split lines rejected.
    let mut dup_single = HeaderMap::new();
    dup_single.insert(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked, chunked"),
    );
    assert!(validate_request_transfer_encoding(&dup_single).is_err());

    let mut dup_split = HeaderMap::new();
    dup_split.append(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    dup_split.append(
        http::header::TRANSFER_ENCODING,
        HeaderValue::from_static("chunked"),
    );
    assert!(validate_request_transfer_encoding(&dup_split).is_err());

    // B4 (Hyper H1 server wire check): CL + TE AND duplicate chunked MUST be rejected with 400!
    for bad_req in [
        b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .as_slice(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n"
            .as_slice(),
        b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .as_slice(),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let io = hyper_util::rt::TokioIo::new(stream);
            let svc = hyper::service::service_fn(
                |_req: hyper::Request<hyper::body::Incoming>| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                    ))
                },
            );
            hyper::server::conn::http1::Builder::new()
                .serve_connection(io, svc)
                .await
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(bad_req).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp)).await;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 400") || server.await.unwrap().is_err(),
            "B4: Hyper H1 server must reject smuggled request, got: {resp_str:?}"
        );
    }

    // B5 (Hyper H1 client wire check): upstream response with CL + TE or 204/304 with
    // malformed/conflicting CL or compound TE MUST be rejected by the HTTP/1.1 client!
    for bad_resp in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n".as_slice(),
        b"HTTP/1.1 204 No Content\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n".as_slice(),
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
            .as_slice(),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let raw = bad_resp.to_vec();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&raw).await;
            let _ = s.shutdown().await;
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = hyper::Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();
        let res = sender.send_request(req).await;
        assert!(
            res.is_err(),
            "B5: Hyper H1 client must reject ambiguous upstream response: {:?}",
            String::from_utf8_lossy(bad_resp)
        );
        let _ = srv.await;
    }

    // B6: Forbidden RFC 9110 §6.5.1 response trailers must be stripped from both
    // the `Trailer:` header and actual trailer frames.
    let mut trailers = HeaderMap::new();
    for forbidden in [
        "set-cookie",
        "cache-control",
        "content-type",
        "content-length",
        "transfer-encoding",
        "location",
        "www-authenticate",
        "authorization",
        "content-encoding",
        "host",
        "vary",
    ] {
        trailers.insert(
            http::header::HeaderName::from_bytes(forbidden.as_bytes()).unwrap(),
            HeaderValue::from_static("injected"),
        );
    }
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers.insert("server-timing", HeaderValue::from_static("db;dur=4"));
    filter_response_trailer_map(&mut trailers);
    assert_eq!(trailers.len(), 2);
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("server-timing").unwrap(), "db;dur=4");

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        http::header::TRAILER,
        HeaderValue::from_static("Set-Cookie, grpc-status, Cache-Control, server-timing"),
    );
    let filtered_trailer = filter_response_trailer_header(&resp_headers)
        .expect("allowed response trailer names must be preserved");
    assert_eq!(filtered_trailer, "grpc-status, server-timing");
}

// ===========================================================================
// B7 & B9: Atomic Brotli permit negotiation & Cache policy forbids_stale
// ===========================================================================

#[tokio::test]
async fn r2_b7_b9_atomic_brotli_negotiation_and_cache_forbids_stale() {
    // B7: Exhaust all 64 Brotli permits and verify atomic fallback behavior.
    let mut held = Vec::new();
    while let Some(p) = BrotliPermit::try_acquire() {
        held.push(p);
    }
    assert!(!held.is_empty(), "must acquire Brotli permits");

    let policy = Compression {
        gzip: 4,
        brotli: 4,
        min_length: 16,
        ..Compression::default()
    };
    let mut resp = http::Response::builder()
        .status(200)
        .body(())
        .unwrap()
        .into_parts()
        .0;
    resp.headers
        .insert("content-type", HeaderValue::from_static("text/plain"));
    resp.headers
        .insert("content-length", HeaderValue::from_static("4096"));

    // Client ONLY accepts `br`: MUST return None (never unnegotiated gzip or 500!).
    let mut br_only = HeaderMap::new();
    br_only.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("br"),
    );
    assert!(
        compression::negotiate_encoding(&Method::GET, &br_only, &resp, &policy).is_none(),
        "B7: exhausted Brotli budget with br-only Accept-Encoding must return None"
    );

    // Client accepts `br, gzip`: MUST atomically fall back to Negotiated::Gzip.
    let mut br_and_gzip = HeaderMap::new();
    br_and_gzip.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("br, gzip"),
    );
    assert!(
        matches!(
            compression::negotiate_encoding(&Method::GET, &br_and_gzip, &resp, &policy),
            Some(Negotiated::Gzip)
        ),
        "B7: exhausted Brotli budget with gzip accepted must fall back to Gzip"
    );

    // Release 1 permit -> `br` atomically acquires Negotiated::Brotli(_).
    held.pop();
    let got = compression::negotiate_encoding(&Method::GET, &br_only, &resp, &policy);
    assert!(
        matches!(got, Some(Negotiated::Brotli(_))),
        "B7: available permit must atomically grant Brotli"
    );
    drop(got);
    drop(held);

    // B9: Cache `Metadata::forbids_stale` captures policy-injected `must-revalidate` even when
    // origin headers omitted it, and persists across disk storage.
    let dir = tempfile::tempdir().unwrap();
    let zone_cfg = ZoneConfig {
        name: "r2-stale".into(),
        path: dir.path().to_path_buf(),
        levels: vec![1, 2],
        keys_size: 1024 * 1024,
        max_size: 1024 * 1024,
        inactive: Duration::from_secs(60),
    };
    let zone = Zone::open(&zone_cfg).unwrap();
    let cache_policy = CachePolicy {
        zone: Some(zone_cfg),
        valid: BTreeMap::from([(200, Duration::from_secs(60))]),
        ..CachePolicy::default()
    };
    let mut origin_headers = HeaderMap::new();
    origin_headers.insert("content-type", HeaderValue::from_static("text/plain"));
    origin_headers.insert("cache-control", HeaderValue::from_static("max-age=60"));
    let mut effective_headers = origin_headers.clone();
    effective_headers.insert(
        "cache-control",
        HeaderValue::from_static("max-age=60, must-revalidate"),
    );
    let meta = storage::metadata_with_policy_headers(
        &cache_policy,
        "k-stale".into(),
        &HeaderMap::new(),
        200,
        &origin_headers,
        &effective_headers,
    )
    .expect("cacheable response must produce Metadata");
    assert!(
        meta.forbids_stale,
        "B9: policy-injected must-revalidate must set Metadata::forbids_stale"
    );
    let mut writer = zone.writer(meta, None).await.unwrap();
    writer.write(b"cached-payload").await.unwrap();
    writer.finish().await.unwrap();
    let hit = zone.lookup("k-stale", &HeaderMap::new()).await.unwrap();
    assert!(
        !storage::forbids_stale(&hit.headers),
        "origin stored headers intentionally omitted must-revalidate"
    );
    assert!(
        hit.metadata.forbids_stale,
        "B9: Metadata::forbids_stale must roundtrip through disk storage"
    );
}

// ===========================================================================
// C2, C3, C4, C6, C8 & C9: SSRF, PROXY Spoofing, Tenancy, Fail-Closed, Preview, History
// ===========================================================================

#[test]
fn r2_c2_c3_c4_c8_c9_ssrf_proxy_tenancy_preview_and_history() {
    // C2: K8s RLS SSRF protection (validate_kubernetes + validate_kubernetes_namespace + DNS IP filter).
    let make_rls = |ep: &str| ExternalRateLimit {
        endpoint: ep.into(),
        domain: "test".into(),
        timeout: Duration::from_millis(50),
        failure: crate::traffic::FailureMode::Closed,
        key: crate::traffic::Key::Ip,
        descriptor_key: "k".into(),
        headers_passthrough: false,
        ca_pem: None,
    };
    for forbidden in [
        "http://metadata.goog:80",
        "http://metadata.google.internal:80",
        "http://localhost:8081",
        "http://sub.localhost:8081",
        "http://169.254.169.254:80",
        "http://[::1]:8081",
        "http://kubernetes.default.svc:443",
        "http://kubernetes.default.svc.cluster.local:443",
        "http://coredns.kube-system.svc.cluster.local:53",
        "http://kube-dns.kube-system:53",
    ] {
        assert!(
            make_rls(forbidden).validate_kubernetes().is_err(),
            "C2: `{forbidden}` must be rejected in Kubernetes"
        );
    }
    assert!(
        make_rls("http://rls.other-ns.svc.cluster.local:8081")
            .validate_kubernetes_namespace("app")
            .is_err(),
        "C2: cross-namespace `.svc` must be rejected in multi-tenant mode"
    );
    assert!(
        make_rls("http://rls.other-ns:8081")
            .validate_kubernetes_namespace("app")
            .is_err(),
        "C2: short cross-namespace `<svc>.<other_ns>` must be rejected in multi-tenant mode"
    );
    assert!(
        make_rls("http://rls.app.svc.cluster.local:8081")
            .validate_kubernetes_namespace("app")
            .is_ok()
    );

    // DNS IP filter must block loopback, unspecified, link-local IMDS, IPv4-mapped IMDS/loopback,
    // AWS IPv6 IMDS, multicast, and broadcast while permitting K8s ClusterIPs (RFC1918/ULA).
    for bad_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::BROADCAST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("fd00:ec2::254".parse().unwrap()),
    ] {
        assert!(
            is_forbidden_dns_ip(bad_ip),
            "C2: DNS IP `{bad_ip}` must be forbidden"
        );
    }
    for ok_ip in [
        IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 1, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
        IpAddr::V6("fd12:3456::10".parse().unwrap()),
    ] {
        assert!(
            !is_forbidden_dns_ip(ok_ip),
            "C2: ClusterIP `{ok_ip}` must be allowed"
        );
    }

    // C3: L4 PROXY protocol IP & scheme anti-spoofing.
    let trusted_l4: IpAddr = "10.0.0.1".parse().unwrap();
    let trusted_l7: IpAddr = "10.0.0.2".parse().unwrap();
    let external_client: IpAddr = "203.0.113.9".parse().unwrap();
    let spoofed_client: IpAddr = "198.51.100.7".parse().unwrap();

    let policy_xff = IdentityPolicy {
        trusted: vec!["10.0.0.0/8".parse().unwrap()],
        header: "x-forwarded-for".into(),
        recursive: true,
        access: vec![],
    };
    let mut spoof_headers = HeaderMap::new();
    spoof_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&spoofed_client.to_string()).unwrap(),
    );
    spoof_headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));

    // Untrusted external client behind trusted L4 NLB MUST NOT spoof XFF or X-Forwarded-Proto!
    let resolved = policy_xff
        .resolve_checked(trusted_l4, &spoof_headers, Some(external_client))
        .unwrap();
    assert_eq!(
        resolved, external_client,
        "C3: untrusted client behind L4 PROXY protocol must not spoof client IP via XFF"
    );
    assert_eq!(
        policy_xff.scheme_with_proxy(trusted_l4, &spoof_headers, false, Some(external_client)),
        "http",
        "C3: untrusted client behind L4 PROXY protocol must not spoof X-Forwarded-Proto"
    );

    // Trusted L7 proxy behind trusted L4 NLB MAY still forward XFF & X-Forwarded-Proto.
    let resolved_chain = policy_xff
        .resolve_checked(trusted_l4, &spoof_headers, Some(trusted_l7))
        .unwrap();
    assert_eq!(resolved_chain, spoofed_client);
    assert_eq!(
        policy_xff.scheme_with_proxy(trusted_l4, &spoof_headers, false, Some(trusted_l7)),
        "https"
    );

    // When header == "proxy_protocol", X-Forwarded-Proto is NEVER trusted even from a trusted peer.
    let policy_pp = IdentityPolicy {
        trusted: vec!["10.0.0.0/8".parse().unwrap()],
        header: "proxy_protocol".into(),
        recursive: false,
        access: vec![],
    };
    assert_eq!(
        policy_pp.scheme_with_proxy(trusted_l4, &spoof_headers, false, Some(trusted_l7)),
        "http",
        "C3: proxy_protocol mode must never trust L7 X-Forwarded-Proto"
    );

    // C4a: Multi-tenant Ingress `names.default` cross-tenant origin isolation.
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let tenants = Tenants::default();
    let tenant_a = tenants.tenant("tenant-a", &Quota::default());
    let tenant_b = tenants.tenant("tenant-b", &Quota::default());
    let tenant_a_route = Arc::new(Route {
        id: "tenant-a-api".into(),
        metrics: OnceLock::new(),
        namespace: None,
        tenant: Some(tenant_a),
        rollout: None,
        matcher: PathMatch::IngressPrefix("/api".into()),
        action: Action::Unavailable,
        settings: Settings::default(),
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });
    let tenant_b_default = Arc::new(Route {
        id: "tenant-b-default".into(),
        metrics: OnceLock::new(),
        namespace: None,
        tenant: Some(tenant_b),
        rollout: None,
        matcher: PathMatch::IngressDefault,
        action: Action::Unavailable,
        settings: Settings::default(),
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });
    let mut snap = RuntimeSnapshot::empty(vec![Listener {
        address: addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]);
    snap.hosts = vec![
        VirtualHost {
            listener: addr,
            names: vec!["a.example.com".into()],
            default: false,
            ingress: true,
            routes: vec![tenant_a_route],
            rewrites: vec![],
        },
        VirtualHost {
            listener: addr,
            names: vec![String::new()],
            default: true,
            ingress: true,
            routes: vec![tenant_b_default],
            rewrites: vec![],
        },
    ];
    snap.reindex();
    assert!(
        snap.route(addr, "a.example.com", "/missing").is_none(),
        "C4: Tenant A's unmatched path must NOT fall back to Tenant B's defaultBackend!"
    );
    assert!(snap.route(addr, "a.example.com", "/api/v1").is_some());

    // C4b: Gateway multi-label wildcard domain isolation (`claim_gateway` & `Domains::validate`).
    let mut owners = BTreeMap::new();
    tenancy::domains::claim_gateway("ns-a", &["*.example.com".into()], None, &mut owners).unwrap();
    for colliding in [
        "api.prod.example.com",
        "*.prod.example.com",
        "a.example.com",
    ] {
        assert!(
            tenancy::domains::claim_gateway("ns-b", &[colliding.into()], None, &mut owners)
                .is_err(),
            "C4: `{colliding}` collides with `*.example.com` owned by ns-a"
        );
    }
    let mut grants_map = BTreeMap::new();
    grants_map.insert("*.com".into(), BTreeSet::from(["ns-a".to_owned()]));
    grants_map.insert("x.a.com".into(), BTreeSet::from(["ns-b".to_owned()]));
    assert!(
        Domains(grants_map).validate().is_err(),
        "C4: overlapping 2-label wildcard `*.com` and `x.a.com` with differing owners must fail validate()"
    );

    // C8: `ArtifactStore::preview_only()` never spawns network fetches.
    let preview_store = Arc::new(ArtifactStore::preview_only());
    let policy = ArtifactPolicy {
        allowed_hosts: vec!["artifacts.example.com".into()],
        ..ArtifactPolicy::default()
    };
    let req = ArtifactRequest {
        url: "https://artifacts.example.com/mod.wasm".into(),
        sha256: [0x11; 32],
        sha256_hex: "11".repeat(32),
        namespace: "app".into(),
        max_bytes: 1024 * 1024,
        pull_auth: None,
        public_key_pem: None,
        inline_signature_b64: None,
    };
    let err = preview_store.fetch_or_get(req, &policy, None).unwrap_err();
    assert!(
        err.is::<script::PendingCompilation>(),
        "C8: preview_only must refuse outbound fetch with PendingCompilation, got: {err:#}"
    );

    // C9: `History::record` rejects non-monotonic versions.
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("rgnix.conf");
    std::fs::write(
        &cfg_path,
        "http { server { listen 127.0.0.1:18099; location / { return 200 ok; } } }",
    )
    .unwrap();
    let compiler = Compiler::new().unwrap();
    let hist_dir = dir.path().join("hist");
    let mut hist = History::open(&hist_dir, &cfg_path).unwrap();
    let snap10 = crate::config::bundle::Bundle::load(&cfg_path, &compiler, 10).unwrap();
    let snap9 = crate::config::bundle::Bundle::load(&cfg_path, &compiler, 9).unwrap();
    hist.record(&snap10).unwrap();
    assert!(
        hist.record(&snap9).is_err(),
        "C9: History::record must reject non-monotonic version 9 after 10"
    );
    assert_eq!(hist.versions(), vec![10]);
}

#[test]
fn r2_c6_gateway_script_configref_failure_installs_fail_closed_unavailable() {
    let addr: SocketAddr = "127.0.0.1:18088".parse().unwrap();
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
        address: addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]));
    let opts = gateway::Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec!["app".into()],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "test".into(),
        http_port: 18088,
        https_port: 18443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
        secret_label_selector: None,
        allowed_secret_names: vec![],
        controller_name: None,
        field_manager: None,
        manage_gateway_class_status: true,
    };
    let obj =
        |val: serde_json::Value| Arc::new(serde_json::from_value::<DynamicObject>(val).unwrap());
    let mut resources = GwResources::default();
    resources.insert(
        "GatewayClass".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "rgnix"},
            "spec": {"controllerName": gateway::CONTROLLER}
        }))],
    );
    resources.insert(
        "Gateway".into(),
        vec![obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"namespace": "edge", "name": "edge", "uid": "gw-1"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [{
                    "name": "http",
                    "protocol": "HTTP",
                    "port": 18088,
                    "allowedRoutes": {"namespaces": {"from": "All"}}
                }]
            }
        }))],
    );
    resources.insert(
        "Service".into(),
        vec![obj(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": "app", "name": "api", "uid": "svc-1"},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
        }))],
    );
    resources.insert(
        "EndpointSlice".into(),
        vec![obj(json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "namespace": "app",
                "name": "api-1",
                "labels": {"kubernetes.io/service-name": "api"}
            },
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.5"], "conditions": {"ready": true}}],
            "ports": [{"port": 8080}]
        }))],
    );
    resources.insert(
        "HTTPRoute".into(),
        vec![
            // Broad catch-all route on `/`.
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"namespace": "app", "name": "public-root", "uid": "rt-root"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["app.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "api", "port": 80}]
                    }]
                }
            })),
            // Protected `/admin` route whose RoutePolicy script references a MISSING configRef ConfigMap!
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"namespace": "app", "name": "admin-route", "uid": "rt-admin"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["app.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/admin"}}],
                        "backendRefs": [{"name": "api", "port": 80}]
                    }]
                }
            })),
            // Plain annotation-scripted `/script` route with invalid replacement ConfigMap (no RoutePolicy/auth):
            // must be rejected (Accepted=False) and fall through to `/` without shadowing `public-root`.
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "namespace": "app",
                    "name": "script-broken",
                    "uid": "rt-script",
                    "annotations": {"rgnix.io/script": "broken-script/main.rgl"}
                },
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["app.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/script"}}],
                        "backendRefs": [{"name": "api", "port": 80}]
                    }]
                }
            })),
        ],
    );
    resources.insert(
        "ConfigMap".into(),
        vec![
            obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"namespace": "app", "name": "auth-script", "uid": "cm-auth"},
                "data": {"auth.rgl": "function on_request() return route.pass() end"}
            })),
            obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"namespace": "app", "name": "broken-script", "uid": "cm-broken-new"},
                "data": {"main.rgl": "invalid replacement"}
            })),
        ],
    );
    resources.insert(
        "RoutePolicy".into(),
        vec![obj(json!({
            "apiVersion": "rgnix.io/v1alpha1",
            "kind": "RoutePolicy",
            "metadata": {"namespace": "app", "name": "admin-auth", "uid": "rp-1"},
            "spec": {
                "targetRefs": [{
                    "group": "gateway.networking.k8s.io",
                    "kind": "HTTPRoute",
                    "name": "admin-route"
                }],
                "script": {
                    "configMapRef": "auth-script",
                    "key": "auth.rgl",
                    "configRef": {"configMapRef": "missing-auth-cfg", "key": "config.json"}
                }
            }
        }))],
    );

    let (mut built, _) = gateway::build::build(&resources, &opts, &shared, Default::default());
    built.snapshot.reindex();
    let routing = built.snapshot.gateway.as_ref().unwrap();
    let root_req = test_req("app.example.com", "/public", "", BTreeMap::new());
    let root_selected = routing
        .route(addr, &root_req)
        .expect("root route must work");
    assert!(
        root_selected.id.contains("public-root")
            && root_selected
                .settings
                .gateway
                .as_ref()
                .is_some_and(|g| !g.backends.is_empty()),
        "public `/` route must still resolve to its backend"
    );
    let req = test_req("app.example.com", "/admin/panel", "", BTreeMap::new());
    let selected = routing
        .route(addr, &req)
        .expect("C6: /admin must match a fail-closed route");
    assert!(
        selected.id.contains("admin-route")
            && matches!(selected.action, Action::Unavailable)
            && selected
                .settings
                .gateway
                .as_ref()
                .is_some_and(|g| g.backends.is_empty())
            && selected.script.is_none(),
        "C6: broken script configRef on /admin MUST fail closed (503, empty backends) instead of falling through to /!"
    );
    let script_req = test_req("app.example.com", "/script", "", BTreeMap::new());
    let script_selected = routing
        .route(addr, &script_req)
        .expect("/script must fall through to public-root when unrecoverable script has no auth/RoutePolicy");
    assert!(
        script_selected.id.contains("public-root"),
        "plain broken rgnix.io/script route without checkpoint/auth must not shadow `/` fallback, got {}",
        script_selected.id
    );
}

// ===========================================================================
// D1, D2, D3, D4 & D5: XDP LPM/BPF, Wasm Host Append & Fuel, Gateway Index
// ===========================================================================

#[test]
fn r2_d3_d4_d5_wasm_host_append_v1_regex_fuel_and_gateway_shadowed_index() {
    // D3a: `apply_header_ops` must never emit duplicate `Host` headers even for `Append`.
    let mut map = HeaderMap::new();
    map.insert(http::header::HOST, HeaderValue::from_static("orig.example"));
    apply_header_ops(
        &mut map,
        &[
            HeaderOp::Append("host".into(), "first.example".into()),
            HeaderOp::Append("host".into(), "second.example".into()),
        ],
    );
    let host_vals: Vec<_> = map
        .get_all(http::header::HOST)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(host_vals, vec!["second.example"]);

    // D3b: Wasm v2 `req_edit_header(..., mode=1 /* Append */)` on `host` MUST trap!
    {
        use wasm_encoder::{
            CodeSection, DataSection, EntityType, ExportKind, ExportSection, Function,
            FunctionSection, ImportSection, Instruction as I, MemorySection, MemoryType,
            Module as WasmModule, TypeSection, ValType,
        };
        let mut module = WasmModule::new();
        let mut types = TypeSection::new();
        // import 0: req_edit_header(name_ptr, name_len, val_ptr, val_len, mode) -> i32
        types.ty().function(
            [
                ValType::I32,
                ValType::I32,
                ValType::I32,
                ValType::I32,
                ValType::I32,
            ],
            [ValType::I32],
        );
        types.ty().function([], [ValType::I32]);
        module.section(&types);

        let mut imports = ImportSection::new();
        imports.import("rgnix_v2", "req_edit_header", EntityType::Function(0));
        module.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(1);
        module.section(&funcs);

        let mut mem = MemorySection::new();
        mem.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&mem);

        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 1);
        module.section(&exports);

        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        // "host" at offset 0 (len 4), "evil.com" at offset 4 (len 8), mode = 1 (Append)
        f.instruction(&I::I32Const(0));
        f.instruction(&I::I32Const(4));
        f.instruction(&I::I32Const(4));
        f.instruction(&I::I32Const(8));
        f.instruction(&I::I32Const(1));
        f.instruction(&I::Call(0));
        f.instruction(&I::Drop);
        f.instruction(&I::I32Const(0));
        f.instruction(&I::End);
        code.function(&f);
        module.section(&code);

        let mut data = DataSection::new();
        data.active(
            0,
            &wasm_encoder::ConstExpr::i32_const(0),
            b"hostevil.com".iter().copied(),
        );
        module.section(&data);

        let compiler = Compiler::new().unwrap();
        let compiled = compiler.from_bytes(&module.finish(), true).unwrap();
        assert_eq!(compiled.abi, PluginAbi::V2);
        let req = test_req("good.com", "/", "", BTreeMap::new());
        assert!(
            compiled.request(req).is_err(),
            "D3: Wasm v2 appending duplicate Host header must fail"
        );
    }

    // D4: RGL v1 `str.regex_match` MUST charge 10,000 fresh-compile fuel per unique pattern.
    {
        let mut src = String::from("function on_request()\n");
        for i in 0..30 {
            src.push_str(&format!(
                "  local m{i} = str.regex_match(\"abcdef\", \"^r2_unique_pat_{i}_[a-z]+$\")\n"
            ));
        }
        src.push_str("  return route.pass()\nend\n");
        let compiler = Compiler::new().unwrap();
        let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();
        let req = test_req("example.com", "/", "", BTreeMap::new());
        // Default fuel is 200_000 -> 30 fresh regex compiles (300_000 fuel) MUST exhaust fuel!
        let err = compiled
            .request(req)
            .err()
            .expect("D4: 30 uncached v1 regex compiles must exceed 200k fuel budget");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("fuel"),
            "D4: expected fuel exhaustion error, got: {msg}"
        );
    }

    // D5: Gateway `Bucket::from_ids` (> 16 routes on same host+path) MUST NOT index a route
    // by a shadowed second Exact query/header match!
    {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mk_route = |id: &str| {
            Arc::new(Route {
                id: id.into(),
                metrics: OnceLock::new(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::GatewayPrefix("/items".into()),
                action: Action::Unavailable,
                settings: Settings::default(),
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::new(),
            })
        };
        let mut entries = Vec::new();
        // Add 18 unrelated exact-query routes so `http_ids.len() > 16` activates bucket indexing.
        for i in 0..18 {
            entries.push(Entry {
                hostname: "shop.example.com".into(),
                matcher: Match {
                    path: None,
                    method: None,
                    headers: vec![],
                    query_params: vec![NamedMatch {
                        type_: "Exact".into(),
                        name: "bucket".into(),
                        value: format!("b{i}"),
                    }],
                },
                grpc: false,
                order: ("0".into(), "app".into(), format!("r{i}"), 0, 0),
                route_id: format!("r{i}"),
                route: mk_route(&format!("r{i}")),
            });
        }
        // Route with shadowed second Exact query param:
        // first `env` is RegularExpression("prod|staging"), second `env` is shadowed Exact("ignored").
        entries.push(Entry {
            hostname: "shop.example.com".into(),
            matcher: Match {
                path: None,
                method: None,
                headers: vec![],
                query_params: vec![
                    NamedMatch {
                        type_: "RegularExpression".into(),
                        name: "env".into(),
                        value: "^(prod|staging)$".into(),
                    },
                    NamedMatch {
                        type_: "Exact".into(),
                        name: "env".into(),
                        value: "ignored".into(),
                    },
                ],
            },
            grpc: false,
            order: ("0".into(), "app".into(), "shadowed-query".into(), 0, 0),
            route_id: "shadowed-query".into(),
            route: mk_route("shadowed-query"),
        });
        // Route with shadowed second Exact header match (case-insensitive):
        entries.push(Entry {
            hostname: "shop.example.com".into(),
            matcher: Match {
                path: None,
                method: None,
                headers: vec![
                    NamedMatch {
                        type_: "RegularExpression".into(),
                        name: "X-Tier".into(),
                        value: "^(gold|silver)$".into(),
                    },
                    NamedMatch {
                        type_: "Exact".into(),
                        name: "x-tier".into(),
                        value: "ignored".into(),
                    },
                ],
                query_params: vec![],
            },
            grpc: false,
            order: ("0".into(), "app".into(), "shadowed-header".into(), 0, 0),
            route_id: "shadowed-header".into(),
            route: mk_route("shadowed-header"),
        });

        let mut routing = Routing::default();
        routing.listeners = vec![ListenerRoutes {
            address: addr,
            hostname: String::new(),
            entries,
        }];
        routing.reindex();

        let q_req = test_req("shop.example.com", "/items", "env=prod", BTreeMap::new());
        let matched_q = routing
            .route(addr, &q_req)
            .expect("D5: env=prod must match route despite shadowed second Exact(env=ignored)");
        assert_eq!(matched_q.id, "shadowed-query");

        let h_req = test_req(
            "shop.example.com",
            "/items",
            "",
            BTreeMap::from([("x-tier".into(), "gold".into())]),
        );
        let matched_h = routing.route(addr, &h_req).expect(
            "D5: x-tier=gold must match route despite shadowed second Exact(x-tier=ignored)",
        );
        assert_eq!(matched_h.id, "shadowed-header");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn r2_d1_d2_xdp_lpm_expiry_propagation_oracle_and_bpf_compile() {
    use crate::xdp::maps::effective_set_entries;

    // Property test: a single BPF LPM_TRIE longest-prefix lookup over `effective_set_entries(raw)`
    // MUST match the exact semantic union of all covering prefixes at EVERY timestamp `t`!
    let mut rng = Rng::from_env(0xD1_0001);
    for _ in 0..200 {
        let mut raw: Vec<(ipnet::IpNet, u64)> = Vec::new();
        let n = 2 + rng.next_usize(10);
        for _ in 0..n {
            let oct3 = (rng.next_usize(4)) as u8;
            let oct4 = (rng.next_usize(8)) as u8;
            let prefix = [8u8, 16, 24, 30, 32][rng.next_usize(5)];
            let net = ipnet::IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, oct3, oct4), prefix)
                    .unwrap()
                    .trunc(),
            );
            let exp = match rng.next_usize(5) {
                0 => 0, // permanent
                k => (k as u64) * 100,
            };
            raw.push((net, exp));
        }

        let processed = effective_set_entries(&raw);
        for _ in 0..25 {
            let ip = IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                rng.next_usize(4) as u8,
                rng.next_usize(8) as u8,
            ));
            for now in [50u64, 100, 150, 250, 500] {
                let oracle = raw
                    .iter()
                    .any(|(c, exp)| c.contains(&ip) && (*exp == 0 || *exp > now));
                // Simulate Linux BPF_MAP_TYPE_LPM_TRIE single longest-prefix lookup!
                let lpm_hit = processed
                    .iter()
                    .filter(|(c, _)| c.contains(&ip))
                    .max_by_key(|(c, _)| c.prefix_len())
                    .is_some_and(|(_, exp)| *exp == 0 || *exp > now);
                assert_eq!(
                    lpm_hit, oracle,
                    "D1: LPM single-lookup diverged from covering-prefix union for ip={ip} now={now} raw={raw:?}"
                );
            }
        }
    }

    // D1/D2 C source invariants + real clang BPF compilation check!
    let policy_c = include_str!("../xdp/policy.c");
    assert!(
        !policy_c.contains("for (int i = 0; i < 129; i++)"),
        "D1: broken 129-iteration LPM lookup loop must not exist in policy.c"
    );
    let packet_c = include_str!("../xdp/packet.c");
    assert!(
        packet_c.contains("0xfff9U"),
        "D2: packet.c must distinguish RFC 6946 IPv6 atomic fragments (offset==0 && M==0)"
    );
    let entry_c = include_str!("../xdp/entry.c");
    assert!(
        entry_c.contains("is_encap_outer_proto"),
        "D2: entry.c must guard outer encapsulated fragments against scope.protocols bypass"
    );

    // Compile a real XDP policy through clang -target bpf to verify zero C errors!
    let dir = tempfile::tempdir().unwrap();
    let rgl = dir.path().join("policy.rgl");
    std::fs::write(
        &rgl,
        "function on_xdp()\n  if pkt.fragmented() then return xdp.drop() end\n  return xdp.pass()\nend\n",
    )
    .unwrap();
    let inputs = crate::xdp::artifact::Inputs::read(&rgl, None).unwrap();
    let candidate = inputs
        .prepare(std::path::Path::new("clang"), None)
        .expect("D1/D2: updated XDP C sources must compile cleanly to BPF ELF via clang");
    assert!(!candidate.object.is_empty());
}
