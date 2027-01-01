//! Round 3 full-codebase security, formal-counterexample, and stability regression
//! and property tests covering Batches 1–5:
//! - Batch 1: Static files non-UTF-8/duplicate conditional validators (R3-A4)
//! - Batch 2: Hyper H1/H2/H2C smuggling & CONNECT stream isolation, Compression Vary/HEAD (R3-B1..B10)
//! - Batch 3: Upstream SNI SSRF (`validate_server_name`), SNI fail-closed (`tls_sni_matches_host`),
//!   multi-alg/key_ops JWKS (R3-C1..C6)
//! - Batch 4: Gateway filter panic (R3-D1), checkpointed domain takeover (R3-D2), zero-quota
//!   squatting & rejected quota bypass (R3-D3), RLS single-label/pod/NAT64 SSRF (R3-D4),
//!   Ingress `Route.namespace` defaultBackend isolation & empty/dot TLS hosts (R3-D8)
//! - Batch 5: XDP O(N) `effective_set_entries` scale + oracle + BPF compile (R3-E1..E3),
//!   Wasm bulk-memory cap & epoch interruption (R3-E5), `encode_path` escaping (R3-E7),
//!   `obs-text` header visibility across v1/v2/fast (R3-E8), OCI realm allowlist (R3-E9)

use super::Rng;
use crate::{
    compression::{self, Compression},
    gateway::{self, controller::Resources as GwResources},
    headers::HeaderExt,
    ingress,
    model::{Action, Listener, PathMatch, Route, RuntimeSnapshot, Settings, TlsHost, VirtualHost},
    proxy::{self, static_files},
    routing::Index,
    runtime::Shared,
    script::{self, Compiler, RequestData, RequestHeaders, artifact::realm_trusted_for_auth},
    tenancy::{Domains, Policy as TenantPolicy, Quota},
    traffic::{ExternalRateLimit, rls::is_forbidden_dns_ip},
};
use http::{HeaderMap, HeaderValue, Method};
use k8s_openapi::api::networking::v1::{
    HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressRule,
    IngressServiceBackend, IngressSpec, IngressTLS, ServiceBackendPort,
};
use kube::core::DynamicObject;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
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
// Batch 1 (R3-A4): Static file non-UTF-8 / duplicate conditional headers
// ===========================================================================

#[test]
fn r3_a4_static_files_non_utf8_and_duplicate_conditional_headers() {
    let dir = tempfile::tempdir().unwrap();
    let payload = b"0123456789abcdef0123456789abcdef";
    std::fs::write(dir.path().join("doc.txt"), payload).unwrap();
    let settings = Settings {
        root: dir.path().to_path_buf(),
        ..Default::default()
    };
    let file = match static_files::open_route(&settings, "/doc.txt", "/").unwrap() {
        static_files::Opened::File(f) => f,
        _ => panic!("static file should open"),
    };

    // Non-UTF-8 If-Match MUST fail closed with 412 Precondition Failed (never treated as absent!).
    let mut bad_if_match = HeaderMap::new();
    bad_if_match.insert(
        http::header::IF_MATCH,
        HeaderValue::from_bytes(b"\"abc\x80\"").unwrap(),
    );
    let sel = static_files::select(&file, &RequestHeaders::from_http(&bad_if_match)).unwrap();
    assert_eq!(
        sel.response.status.as_u16(),
        412,
        "R3-A4: non-UTF-8 If-Match must fail closed with 412"
    );

    // Non-UTF-8 If-Range MUST NOT match -> must serve full 200 instead of 206 Partial Content.
    let mut bad_if_range = HeaderMap::new();
    bad_if_range.insert(
        http::header::IF_RANGE,
        HeaderValue::from_bytes(b"\"etag\xff\"").unwrap(),
    );
    bad_if_range.insert(http::header::RANGE, HeaderValue::from_static("bytes=0-3"));
    let sel = static_files::select(&file, &RequestHeaders::from_http(&bad_if_range)).unwrap();
    assert_eq!(
        sel.response.status.as_u16(),
        200,
        "R3-A4: non-UTF-8 If-Range must serve full 200"
    );
    assert_eq!(sel.length, payload.len() as u64);

    // Duplicate Range headers MUST be ignored (serve full 200, never arbitrary first/last range).
    let mut dup_range = HeaderMap::new();
    dup_range.append(http::header::RANGE, HeaderValue::from_static("bytes=0-3"));
    dup_range.append(http::header::RANGE, HeaderValue::from_static("bytes=4-7"));
    let sel = static_files::select(&file, &RequestHeaders::from_http(&dup_range)).unwrap();
    assert_eq!(
        sel.response.status.as_u16(),
        200,
        "R3-A4: duplicate Range headers must serve full 200"
    );
}

// ===========================================================================
// Batch 2 (R3-B1, R3-B7, R3-B9, R3-B10): Hyper H1/H2 framing, CONNECT, Compression
// ===========================================================================

#[tokio::test]
async fn r3_b1_b7_b9_hyper_h1_connection_close_upstream_cl_and_h2_connect_isolation() {
    use http_body_util::BodyExt;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    // 1. R3-B7: HTTP/1.1 `Connection: close` + `Connection: keep-alive` MUST close the connection.
    let srv_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        if let Ok((stream, _)) = srv_listener.accept().await {
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(true)
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        }
    });

    let mut client = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
    client
        .write_all(
            b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut raw))
        .await
        .expect("R3-B7: server must close connection when Connection: close precedes keep-alive")
        .unwrap();
    let resp_str = String::from_utf8_lossy(&raw);
    assert!(resp_str.starts_with("HTTP/1.1 200"));
    assert!(resp_str.ends_with("ok"));
    let _ = srv_task.await;

    // 2. R3-B1: Hyper HTTP/1.1 client MUST reject comma-separated upstream `Content-Length: 5, 5`.
    let bad_up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_up_addr = bad_up.local_addr().unwrap();
    let bad_up_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = bad_up.accept().await {
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello")
                .await;
        }
    });
    let up_stream = tokio::net::TcpStream::connect(bad_up_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(up_stream))
        .await
        .unwrap();
    let conn_task = tokio::spawn(conn);
    let res = sender
        .send_request(
            hyper::Request::builder()
                .uri("/")
                .header("host", "upstream")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await;
    assert!(
        res.is_err(),
        "R3-B1: Hyper H1 client must reject comma-separated Content-Length: 5, 5"
    );
    let _ = conn_task.await;
    let _ = bad_up_task.await;

    // 3. R3-B9: HTTP/2 CONNECT with Content-Length MUST reset only that stream, NOT kill the H2 connection!
    let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h2_addr = h2_listener.local_addr().unwrap();
    let h2_srv = tokio::spawn(async move {
        if let Ok((stream, _)) = h2_listener.accept().await {
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                    b"alive",
                                )))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        }
    });
    let h2_stream = tokio::net::TcpStream::connect(h2_addr).await.unwrap();
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .handshake(TokioIo::new(h2_stream))
            .await
            .unwrap();
    let h2_conn_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    // Send malformed CONNECT with Content-Length: 5 -> should fail on this stream only.
    let bad_connect = h2_sender
        .send_request(
            hyper::Request::builder()
                .method(Method::CONNECT)
                .uri("example.com:443")
                .header("content-length", "5")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await;
    assert!(
        bad_connect.is_err(),
        "R3-B9: H2 CONNECT with Content-Length must be rejected"
    );

    // Subsequent normal GET on the SAME HTTP/2 connection MUST still succeed!
    let ok_get = h2_sender
        .send_request(
            hyper::Request::builder()
                .method(Method::GET)
                .uri("http://example.com/ok")
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .expect("R3-B9: H2 connection must remain alive after malformed CONNECT stream reset");
    assert_eq!(ok_get.status(), http::StatusCode::OK);
    let body = ok_get.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"alive");
    drop(h2_sender);
    let _ = h2_conn_task.await;
    let _ = h2_srv.await;
}

#[test]
fn r3_b10_compression_vary_without_accept_encoding_and_head_min_length() {
    let policy = Compression {
        gzip: 6,
        brotli: 0,
        min_length: 256,
        types: vec!["text/plain".into()],
    };

    // Eligible 200 response with NO Accept-Encoding MUST still emit Vary: Accept-Encoding.
    let mut resp = crate::headers::response(200).unwrap();
    resp.insert_header("content-type", "text/plain").unwrap();
    resp.insert_header("content-length", "1024").unwrap();
    let no_ae = HeaderMap::new();
    compression::apply_metadata_headers(&Method::GET, &no_ae, &mut resp, &policy).unwrap();
    assert!(
        resp.headers
            .get_all("vary")
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"accept-encoding")),
        "R3-B10: eligible 200 without Accept-Encoding must emit Vary: Accept-Encoding"
    );

    // HEAD response with Content-Length < min_length MUST NOT emit Vary or weaken ETag.
    let mut head_small = crate::headers::response(200).unwrap();
    head_small
        .insert_header("content-type", "text/plain")
        .unwrap();
    head_small.insert_header("content-length", "32").unwrap();
    head_small.insert_header("etag", "\"abc\"").unwrap();
    let mut with_gzip = HeaderMap::new();
    with_gzip.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip"),
    );
    compression::apply_metadata_headers(&Method::HEAD, &with_gzip, &mut head_small, &policy)
        .unwrap();
    assert!(
        head_small.headers.get("vary").is_none(),
        "R3-B10: HEAD below min_length must not emit Vary"
    );
    assert_eq!(
        head_small.headers.get("etag").unwrap().to_str().unwrap(),
        "\"abc\"",
        "R3-B10: HEAD below min_length must not weaken strong ETag"
    );
}

// ===========================================================================
// Batch 3 (R3-C1, R3-C2, R3-C6): ServerName SSRF, SNI fail-closed, JWKS
// ===========================================================================

#[test]
fn r3_c1_c2_c6_server_name_validation_sni_fail_closed_and_jwks_multi_alg() {
    // R3-C1: `validate_server_name` rejects URL-injection, IP literals, wildcards, and NUL.
    for bad in [
        "",
        "attacker.com@backend.internal",
        "backend.internal:8443",
        "backend.internal/path",
        "backend.internal?q=1",
        "backend.internal#frag",
        "$host",
        "*.example.com",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "[::1]",
        "bad\0host.example",
        "bad host.example",
        "-leading.example",
        "trailing-.example",
        "a..b.example",
        "a-1.example.com.",
    ] {
        assert!(
            crate::upstream::validate_server_name(bad).is_err(),
            "R3-C1: validate_server_name must reject `{bad:?}`"
        );
    }
    for ok in [
        "api.internal",
        "svc.app.svc.cluster.local",
        "a-1.example.com",
    ] {
        assert!(
            crate::upstream::validate_server_name(ok).is_ok(),
            "R3-C1: validate_server_name must accept `{ok}`"
        );
    }

    // R3-C2: `tls_sni_matches_host` MUST fail closed (`false`) when `request_host` has no TlsHost.
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let (cert, key, _) =
        crate::certificates::test_self_signed("a.example.com", &["a.example.com"], &[], 1);
    let cert_arc = Arc::new(crate::model::Certificate::from_parts(cert, vec![], key));
    let mut snap = RuntimeSnapshot::empty(vec![Listener {
        address: addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]);
    snap.certificates.push(TlsHost {
        listener: addr,
        name: "a.example.com".into(),
        ingress: true,
        default: false,
        certificate: Some(cert_arc),
        client_auth: Default::default(),
    });
    snap.reindex();
    assert!(proxy::tls_sni_matches_host(
        &snap,
        addr,
        "a.example.com",
        "a.example.com",
        true,
    ));
    assert!(
        !proxy::tls_sni_matches_host(&snap, addr, "a.example.com", "unlisted.example.com", true),
        "R3-C2: tls_sni_matches_host must fail closed when request_host has no TlsHost"
    );
    assert!(
        !proxy::tls_sni_matches_host(&snap, addr, "a.example.com", "unlisted.example.com", false),
        "R3-C2: tls_sni_matches_host must fail closed on HTTP/3 too when request_host has no TlsHost"
    );

    // R3-C6: JWKS parser skips non-matching `alg` keys in multi-alg JWKS AND skips non-Verify `key_ops`.
    let ec_group =
        openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = openssl::ec::EcKey::generate(&ec_group).unwrap();
    let mut bn_ctx = openssl::bn::BigNumContext::new().unwrap();
    let mut x = openssl::bn::BigNum::new().unwrap();
    let mut y = openssl::bn::BigNum::new().unwrap();
    ec_key
        .public_key()
        .affine_coordinates(&ec_group, &mut x, &mut y, &mut bn_ctx)
        .unwrap();
    let b64url = |bytes: &[u8]| {
        crate::script::encode_base64(bytes)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };
    let x_b64 = b64url(&x.to_vec_padded(32).unwrap());
    let y_b64 = b64url(&y.to_vec_padded(32).unwrap());

    let jwks_multi = json!({
        "keys": [
            {
                "kty": "RSA",
                "kid": "rsa-other",
                "use": "sig",
                "alg": "RS256",
                "n": "AQAB",
                "e": "AQAB"
            },
            {
                "kty": "EC",
                "crv": "P-256",
                "kid": "ec-sign-only",
                "use": "sig",
                "alg": "ES256",
                "key_ops": ["sign"],
                "x": x_b64,
                "y": y_b64
            },
            {
                "kty": "EC",
                "crv": "P-256",
                "kid": "ec-verify",
                "use": "sig",
                "alg": "ES256",
                "key_ops": ["verify"],
                "x": x_b64,
                "y": y_b64
            }
        ]
    });
    let dir = tempfile::tempdir().unwrap();
    let jwks_path = dir.path().join("jwks.json");
    std::fs::write(&jwks_path, jwks_multi.to_string()).unwrap();
    let spec = crate::security::jwt::Spec {
        source: jwks_path.display().to_string(),
        issuer: "https://idp.example".into(),
        audience: "api".into(),
        algorithm: "ES256".into(),
    };
    assert!(
        crate::security::jwt::Jwt::load(spec.clone()).is_ok(),
        "R3-C6: multi-alg JWKS with valid ES256 verify key must load cleanly"
    );

    // If ONLY a `key_ops: ["sign"]` key is present (no `verify`), loading must fail (0 usable keys).
    let sign_only_path = dir.path().join("sign-only.json");
    std::fs::write(
        &sign_only_path,
        json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "kid": "ec-sign-only",
                "alg": "ES256",
                "key_ops": ["sign"],
                "x": x_b64,
                "y": y_b64
            }]
        })
        .to_string(),
    )
    .unwrap();
    let sign_only_spec = crate::security::jwt::Spec {
        source: sign_only_path.display().to_string(),
        ..spec
    };
    assert!(
        crate::security::jwt::Jwt::load(sign_only_spec).is_err(),
        "R3-C6: JWKS key with key_ops=[\"sign\"] (without verify) must be skipped"
    );
}

// ===========================================================================
// Batch 4 (R3-D1, R3-D2, R3-D3, R3-D4, R3-D8): Gateway, Tenancy, RLS, Ingress
// ===========================================================================

fn base_gw_resources(addr: SocketAddr, namespaces: &[&str]) -> (GwResources, gateway::Options) {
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
                    "port": addr.port(),
                    "allowedRoutes": {"namespaces": {"from": "All"}}
                }]
            }
        }))],
    );
    let mut svcs = Vec::new();
    let mut slices = Vec::new();
    for &ns in namespaces {
        svcs.push(obj(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": ns, "name": "api", "uid": format!("svc-{ns}")},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
        })));
        slices.push(obj(json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {
                "namespace": ns,
                "name": "api-1",
                "labels": {"kubernetes.io/service-name": "api"}
            },
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.5"], "conditions": {"ready": true}}],
            "ports": [{"port": 8080}]
        })));
    }
    resources.insert("Service".into(), svcs);
    resources.insert("EndpointSlice".into(), slices);
    let opts = gateway::Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: namespaces.iter().map(|s| (*s).into()).collect(),
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "test".into(),
        http_port: addr.port(),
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
    (resources, opts)
}

#[test]
fn r3_d1_d2_d3_gateway_filter_no_panic_revoked_domain_no_takeover_and_quota_bound() {
    let addr: SocketAddr = "127.0.0.1:18089".parse().unwrap();
    let obj =
        |val: serde_json::Value| Arc::new(serde_json::from_value::<DynamicObject>(val).unwrap());
    let empty_snap = || {
        RuntimeSnapshot::empty(vec![Listener {
            address: addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }])
    };

    // R3-D1: Invalid RequestRedirect statusCode: 999 MUST NOT panic!
    {
        let shared = Shared::for_test(empty_snap());
        let (mut resources, opts) = base_gw_resources(addr, &["app"]);
        resources.insert(
            "HTTPRoute".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"namespace": "app", "name": "bad-filter", "uid": "rt-bad-filter"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["bad.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "filters": [{"type": "RequestRedirect", "requestRedirect": {"statusCode": 999}}]
                    }]
                }
            }))],
        );
        let (mut built, _) = gateway::build::build(&resources, &opts, &shared, Default::default());
        built.snapshot.reindex();
        let routing = built.snapshot.gateway.as_ref().unwrap();
        assert!(
            routing
                .route(addr, &test_req("bad.example.com", "/", "", BTreeMap::new()))
                .is_none(),
            "R3-D1: malformed filter route must be rejected cleanly without panicking"
        );
    }

    // R3-D2: Checkpointed previous.spec with a now-revoked domain MUST NOT be retained/programmed!
    {
        let shared = Shared::for_test(empty_snap());
        let mut policy = TenantPolicy {
            profile: Default::default(),
            default: Some(Quota::default()),
            namespaces: BTreeMap::new(),
            domains: Some(Domains(BTreeMap::from([
                (
                    "victim.example.com".into(),
                    BTreeSet::from(["attacker".into()]),
                ),
                (
                    "decoy.example.com".into(),
                    BTreeSet::from(["attacker".into()]),
                ),
            ]))),
            mirror_policy: None,
        };
        let set_tenant_policy = |shared: &Shared, tp: TenantPolicy| {
            shared
                .controls
                .active
                .store(Arc::new(crate::controls::State {
                    credentials: Default::default(),
                    tenant_policy: Some(tp),
                    digest: String::new(),
                    metrics: Default::default(),
                }));
        };
        set_tenant_policy(&shared, policy.clone());

        let (mut resources, opts) = base_gw_resources(addr, &["attacker", "victim"]);
        resources.insert(
            "ConfigMap".into(),
            vec![obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"namespace": "attacker", "name": "plug", "uid": "cm-plug"},
                "data": {"auth.rgl": "function on_request() return route.pass() end"}
            }))],
        );
        resources.insert(
            "HTTPRoute".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "namespace": "attacker",
                    "name": "takeover",
                    "uid": "rt-takeover",
                    "annotations": {"rgnix.io/script": "plug/auth.rgl"}
                },
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["victim.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "api", "port": 80}]
                    }]
                }
            }))],
        );
        let (_, history) = gateway::build::build(&resources, &opts, &shared, Default::default());

        // Admin revokes `victim.example.com` from `attacker` and reassigns it to `victim`.
        policy.domains = Some(Domains(BTreeMap::from([
            (
                "victim.example.com".into(),
                BTreeSet::from(["victim".into()]),
            ),
            (
                "decoy.example.com".into(),
                BTreeSet::from(["attacker".into()]),
            ),
        ])));
        set_tenant_policy(&shared, policy);

        // Attacker breaks script (triggering retention of checkpointed `previous.spec`) while
        // changing live hostname to `decoy.example.com`.
        resources.insert(
            "ConfigMap".into(),
            vec![obj(json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"namespace": "attacker", "name": "plug", "uid": "cm-plug"},
                "data": {"auth.rgl": "syntax error !!!"}
            }))],
        );
        resources.insert(
            "HTTPRoute".into(),
            vec![obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {
                    "namespace": "attacker",
                    "name": "takeover",
                    "uid": "rt-takeover",
                    "annotations": {"rgnix.io/script": "plug/auth.rgl"}
                },
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["decoy.example.com"],
                    "rules": [{
                        "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                        "backendRefs": [{"name": "api", "port": 80}]
                    }]
                }
            }))],
        );
        let (mut built, _) = gateway::build::build(&resources, &opts, &shared, history);
        built.snapshot.reindex();
        let routing = built.snapshot.gateway.as_ref().unwrap();
        assert!(
            routing
                .route(
                    addr,
                    &test_req("victim.example.com", "/", "", BTreeMap::new())
                )
                .is_none(),
            "R3-D2: revoked domain in checkpointed previous.spec must NOT be routed"
        );
    }

    // R3-D3: Rejected routes MUST NOT squat `domain_owners`, and fail-closed `rejected` routes
    // MUST consume namespace quota (`max_ingresses`).
    {
        let shared = Shared::for_test(empty_snap());
        let tight = Quota {
            max_ingresses: 1,
            ..Default::default()
        };
        shared
            .controls
            .active
            .store(Arc::new(crate::controls::State {
                credentials: Default::default(),
                tenant_policy: Some(TenantPolicy {
                    profile: Default::default(),
                    default: Some(tight),
                    namespaces: BTreeMap::new(),
                    domains: None, // first-come domain ownership mode
                    mirror_policy: None,
                }),
                digest: String::new(),
                metrics: Default::default(),
            }));
        let (mut resources, opts) = base_gw_resources(addr, &["attacker", "victim"]);
        resources.insert(
            "HTTPRoute".into(),
            vec![
                // Attacker tries to squat `victim.example.com` using a malformed filter route.
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {
                        "namespace": "attacker",
                        "name": "a-squat",
                        "uid": "rt-squat",
                        "creationTimestamp": "2026-01-01T00:00:00Z"
                    },
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["victim.example.com"],
                        "rules": [{
                            "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                            "filters": [{"type": "RequestRedirect", "requestRedirect": {"statusCode": 999}}]
                        }]
                    }
                })),
                // Legitimate victim route on `victim.example.com` created later MUST still succeed!
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {
                        "namespace": "victim",
                        "name": "z-legit",
                        "uid": "rt-legit",
                        "creationTimestamp": "2026-01-01T00:00:05Z"
                    },
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["victim.example.com"],
                        "rules": [{
                            "matches": [{"path": {"type": "PathPrefix", "value": "/"}}],
                            "backendRefs": [{"name": "api", "port": 80}]
                        }]
                    }
                })),
                // Attacker submits 2 fail-closed auth-missing routes when max_ingresses = 1:
                // at most 1 may be programmed!
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {
                        "namespace": "attacker",
                        "name": "fc-1",
                        "uid": "rt-fc-1",
                        "annotations": {"rgnix.io/jwt-secret": "missing-a/key"}
                    },
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["fc1.example.com"],
                        "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}]}]
                    }
                })),
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {
                        "namespace": "attacker",
                        "name": "fc-2",
                        "uid": "rt-fc-2",
                        "annotations": {"rgnix.io/jwt-secret": "missing-b/key"}
                    },
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["fc2.example.com"],
                        "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/"}}]}]
                    }
                })),
            ],
        );
        let (mut built, _) = gateway::build::build(&resources, &opts, &shared, Default::default());
        built.snapshot.reindex();
        let routing = built.snapshot.gateway.as_ref().unwrap();
        let victim_route = routing
            .route(
                addr,
                &test_req("victim.example.com", "/", "", BTreeMap::new()),
            )
            .expect("R3-D3: rejected attacker route must not squat victim.example.com");
        assert!(victim_route.id.starts_with("victim/"));

        let fc1 = routing.route(addr, &test_req("fc1.example.com", "/", "", BTreeMap::new()));
        let fc2 = routing.route(addr, &test_req("fc2.example.com", "/", "", BTreeMap::new()));
        assert!(
            fc1.is_some() && fc2.is_none(),
            "R3-D3: fail-closed rejected routes must be charged against max_ingresses=1"
        );
    }

    // Cross-namespace shared hostname routing when `tenant_policy.domains` is None:
    // Gateway `allowedRoutes` governs cross-namespace attachment, so `ns-a` (GET) and
    // `ns-b` (POST) may share `scope.example.test`.
    {
        let shared = Shared::for_test(empty_snap());
        shared
            .controls
            .active
            .store(Arc::new(crate::controls::State {
                credentials: Default::default(),
                tenant_policy: Some(TenantPolicy {
                    profile: Default::default(),
                    default: Some(Quota::default()),
                    namespaces: BTreeMap::new(),
                    domains: None,
                    mirror_policy: None,
                }),
                digest: String::new(),
                metrics: Default::default(),
            }));
        let (mut resources, opts) = base_gw_resources(addr, &["ns-a", "ns-b"]);
        resources.insert(
            "HTTPRoute".into(),
            vec![
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"namespace": "ns-a", "name": "scoped-get", "uid": "rt-get"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["scope.example.test"],
                        "rules": [{
                            "matches": [{"method": "GET"}],
                            "backendRefs": [{"name": "api", "port": 80}]
                        }]
                    }
                })),
                obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"namespace": "ns-b", "name": "scoped-post", "uid": "rt-post"},
                    "spec": {
                        "parentRefs": [{"name": "edge", "namespace": "edge"}],
                        "hostnames": ["scope.example.test"],
                        "rules": [{
                            "matches": [{"method": "POST"}],
                            "backendRefs": [{"name": "api", "port": 80}]
                        }]
                    }
                })),
            ],
        );
        let (mut built, _) = gateway::build::build(&resources, &opts, &shared, Default::default());
        built.snapshot.reindex();
        let routing = built.snapshot.gateway.as_ref().unwrap();
        let get_req = test_req("scope.example.test", "/", "", BTreeMap::new());
        let mut post_req = test_req("scope.example.test", "/", "", BTreeMap::new());
        post_req.method = "POST".into();
        assert!(
            routing
                .route(addr, &get_req)
                .is_some_and(|r| r.id.starts_with("ns-a/scoped-get")),
            "GET on shared Gateway host must route to ns-a"
        );
        assert!(
            routing
                .route(addr, &post_req)
                .is_some_and(|r| r.id.starts_with("ns-b/scoped-post")),
            "POST on shared Gateway host must route to ns-b when allowedRoutes admits both namespaces"
        );
    }
}

#[test]
fn r3_d4_d8_rls_ssrf_and_ingress_namespace_isolation_without_tenant_policy() {
    let make_rls = |ep: &str| ExternalRateLimit {
        endpoint: ep.into(),
        domain: "api".into(),
        descriptor_key: "ip".into(),
        key: crate::traffic::Key::Ip,
        timeout: Duration::from_millis(50),
        failure: crate::traffic::FailureMode::Closed,
        headers_passthrough: false,
        ca_pem: None,
    };

    // R3-D4: Single-label and pod DNS names rejected by validate_kubernetes.
    for bad in [
        "http://rls:8081",
        "http://kube-dns:53",
        "http://10-244-0-5.kube-system.pod.cluster.local:8081",
        "http://10-244-0-5.app.pod:8081",
    ] {
        assert!(
            make_rls(bad).validate_kubernetes().is_err(),
            "R3-D4: `{bad}` must be rejected in Kubernetes"
        );
    }
    // Multi-tenant namespace check rejects arbitrary external domains too.
    assert!(
        make_rls("http://evil.example.com:8081")
            .validate_kubernetes_namespace("app")
            .is_err(),
        "R3-D4: external domain must be rejected by validate_kubernetes_namespace"
    );
    assert!(
        make_rls("http://rls.app.svc.cluster.local:8081")
            .validate_kubernetes_namespace("app")
            .is_ok()
    );
    // DNS IP filter blocks NAT64 and deprecated IPv4-compatible IPv6 addresses.
    for bad_ip in [
        IpAddr::V6("64:ff9b::169.254.169.254".parse().unwrap()),
        IpAddr::V6("64:ff9b:1::127.0.0.1".parse().unwrap()),
        IpAddr::V6("::169.254.169.254".parse().unwrap()),
    ] {
        assert!(
            is_forbidden_dns_ip(bad_ip),
            "R3-D4: `{bad_ip}` must be forbidden"
        );
    }

    // R3-D8a: Ingress `Route.namespace` prevents cross-namespace `defaultBackend` hijack
    // EVEN WHEN `route.tenant` is `None` (`--tenant-policy-file` disabled).
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let victim_route = Arc::new(Route {
        id: "victim/app:victim.example.com:/api".into(),
        metrics: OnceLock::new(),
        namespace: Some("victim".into()),
        tenant: None,
        rollout: None,
        matcher: PathMatch::IngressPrefix("/api".into()),
        action: Action::Unavailable,
        settings: Settings::default(),
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });
    let attacker_default = Arc::new(Route {
        id: "attacker/catchall::default".into(),
        metrics: OnceLock::new(),
        namespace: Some("attacker".into()),
        tenant: None,
        rollout: None,
        matcher: PathMatch::IngressDefault,
        action: Action::Unavailable,
        settings: Settings::default(),
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    });
    let hosts = vec![
        VirtualHost {
            listener: addr,
            names: vec!["victim.example.com".into()],
            default: false,
            ingress: true,
            routes: vec![victim_route],
            rewrites: vec![],
        },
        VirtualHost {
            listener: addr,
            names: vec![String::new()],
            default: true,
            ingress: true,
            routes: vec![attacker_default],
            rewrites: vec![],
        },
    ];
    let idx = Index::build(&hosts);
    assert!(
        idx.route(&hosts, addr, "victim.example.com", "/unmatched")
            .is_none(),
        "R3-D8: victim.example.com must NOT fall back to attacker's defaultBackend without tenant_policy"
    );

    // R3-D8b: Empty or dot-only Ingress `spec.tls[].hosts` MUST be rejected (cannot poison fallback TLS).
    let tls_addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener {
        address: tls_addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]));
    let mut ing_class = k8s_openapi::api::networking::v1::IngressClass::default();
    ing_class.metadata.name = Some("rgnix".into());
    ing_class.spec = Some(k8s_openapi::api::networking::v1::IngressClassSpec {
        controller: Some(ingress::CONTROLLER.into()),
        parameters: None,
    });
    let mut bad_tls_ing = Ingress::default();
    bad_tls_ing.metadata.namespace = Some("attacker".into());
    bad_tls_ing.metadata.name = Some("poison-tls".into());
    bad_tls_ing.metadata.uid = Some("ing-poison".into());
    bad_tls_ing.spec = Some(IngressSpec {
        ingress_class_name: Some("rgnix".into()),
        rules: Some(vec![IngressRule {
            host: Some("a.example.com".into()),
            http: Some(HTTPIngressRuleValue {
                paths: vec![HTTPIngressPath {
                    path: Some("/".into()),
                    path_type: "Prefix".into(),
                    backend: IngressBackend {
                        service: Some(IngressServiceBackend {
                            name: "svc".into(),
                            port: Some(ServiceBackendPort {
                                number: Some(80),
                                name: None,
                            }),
                        }),
                        resource: None,
                    },
                }],
            }),
        }]),
        tls: Some(vec![IngressTLS {
            hosts: Some(vec!["".into(), ".".into(), "..".into()]),
            secret_name: Some("missing-sec".into()),
        }]),
        ..Default::default()
    });
    let res = ingress::Resources {
        ingresses: vec![Arc::new(bad_tls_ing)],
        classes: vec![Arc::new(ing_class)],
        services: vec![],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    let opts = ingress::Options {
        class: "rgnix".into(),
        namespaces: vec!["attacker".into()],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "test".into(),
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        secret_label_selector: None,
        allowed_secret_names: vec![],
        controller_name: None,
        field_manager: None,
    };
    let (snap, diagnostics) = ingress::preview_build_for_test(&shared, &opts, res).unwrap();
    assert!(
        snap.certificates.iter().all(|c| !c.name.is_empty()),
        "R3-D8: empty/dot Ingress TLS hosts must never register a fallback TlsHost"
    );
    assert!(
        diagnostics
            .iter()
            .any(|(reason, _)| *reason == "InvalidTLS"),
        "R3-D8: empty/dot Ingress TLS hosts must emit InvalidTLS diagnostic"
    );
}

// ===========================================================================
// Batch 5 (R3-E1, R3-E2, R3-E3, R3-E5, R3-E7, R3-E8, R3-E9): XDP, Wasm, OCI
// ===========================================================================

#[test]
fn r3_e1_e2_e3_xdp_linear_ban_propagation_oracle_scale_and_bpf_compile() {
    use crate::xdp::maps::{cidr_strictly_covers, effective_set_entries, merge_expiry};

    // 1. Property equivalence between O(N * K) `effective_set_entries` and O(N^2) oracle.
    let mut rng = Rng::from_env(0xE1_0003);
    for _ in 0..64 {
        let count = rng.range_usize(1, 24);
        let mut raw: Vec<(ipnet::IpNet, u64)> = Vec::with_capacity(count);
        for _ in 0..count {
            let exp = if rng.bool() {
                0
            } else {
                rng.range_u64(1, 10_000)
            };
            let net = if rng.bool() {
                let ip = Ipv4Addr::new(10, rng.range_u64(0, 3) as u8, rng.range_u64(0, 7) as u8, 1);
                let plen = *rng.pick(&[8u8, 16, 24, 32]);
                ipnet::IpNet::V4(ipnet::Ipv4Net::new(ip, plen).unwrap().trunc())
            } else {
                let b2 = rng.range_u64(0, 3) as u16;
                let b3 = rng.range_u64(0, 7) as u16;
                let ip = Ipv6Addr::new(0x2001, 0xdb8, b2, b3, 0, 0, 0, 1);
                let plen = *rng.pick(&[32u8, 48, 64, 128]);
                ipnet::IpNet::V6(ipnet::Ipv6Net::new(ip, plen).unwrap().trunc())
            };
            raw.push((net, exp));
        }
        // Quadratic reference oracle:
        let mut dedup = BTreeMap::new();
        for &(c, e) in &raw {
            dedup
                .entry(c.trunc())
                .and_modify(|cur| *cur = merge_expiry(*cur, e))
                .or_insert(e);
        }
        let oracle: Vec<(ipnet::IpNet, u64)> = dedup
            .iter()
            .map(|(&c, &e)| {
                let mut best = e;
                for (&other, &oe) in &dedup {
                    if cidr_strictly_covers(other, c) {
                        best = merge_expiry(best, oe);
                    }
                }
                (c, best)
            })
            .collect();
        let fast = effective_set_entries(&raw);
        assert_eq!(
            fast, oracle,
            "R3-E1: fast effective_set_entries diverged from oracle"
        );
    }

    // 2. Scale test: 4,096 IPv6 /64 bans + 1 covering /48 MUST run in milliseconds (not O(N^2))!
    let mut big: Vec<(ipnet::IpNet, u64)> = (0..4096u32)
        .map(|i| {
            let ip = Ipv6Addr::new(
                0x2001,
                0xdb8,
                (i >> 8) as u16,
                (i & 0xff) as u16,
                0,
                0,
                0,
                0,
            );
            (
                ipnet::IpNet::V6(ipnet::Ipv6Net::new(ip, 64).unwrap()),
                1_000,
            )
        })
        .collect();
    big.push((ipnet::IpNet::V6("2001:db8:0::/48".parse().unwrap()), 9_999));
    let t0 = Instant::now();
    let res = effective_set_entries(&big);
    let elapsed = t0.elapsed();
    assert_eq!(res.len(), 4097);
    assert!(
        elapsed < Duration::from_millis(500),
        "R3-E1: effective_set_entries(4097) took {elapsed:?} (expected O(N) < 500ms)"
    );
    let covered = ipnet::IpNet::V6("2001:db8:0:42::/64".parse().unwrap());
    let uncovered = ipnet::IpNet::V6("2001:db8:1:42::/64".parse().unwrap());
    let map: BTreeMap<_, _> = res.into_iter().collect();
    assert_eq!(map[&covered], 9_999);
    assert_eq!(map[&uncovered], 1_000);

    // 3. R3-E3: Dispatcher mode rejects `rate_mode: per_cpu`.
    let disp_cfg = crate::xdp::config::Config {
        rate_mode: crate::xdp::config::RateMode::PerCpu,
        ..Default::default()
    };
    assert!(
        crate::xdp::compiler::translate("function on_xdp() return xdp.pass() end", Some(&disp_cfg))
            .is_err(),
        "R3-E3: dispatcher artifact must reject rate_mode: per_cpu"
    );

    // 4. R3-E2/E3: Real `clang -target bpf` compilation of updated policy.c + entry.c succeeds!
    let dir = tempfile::tempdir().unwrap();
    let rgl = dir.path().join("r3.rgl");
    std::fs::write(
        &rgl,
        "function on_xdp()\n  if pkt.fragmented() then return xdp.drop() end\n  if not xdp.allow(\"per_src\", \"src_ip\", 100, 100) then return xdp.drop() end\n  return xdp.pass()\nend\n",
    )
    .unwrap();
    let inputs = crate::xdp::artifact::Inputs::read(&rgl, None).unwrap();
    let candidate = inputs
        .prepare(std::path::Path::new("clang"), None)
        .expect("R3-E2/E3: clang BPF compilation must succeed");
    assert!(!candidate.object.is_empty());
}

#[test]
fn r3_e5_e7_e8_e9_wasm_bulk_mem_epoch_obs_text_uri_and_oci_realm() {
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
        MemorySection, MemoryType, Module, TypeSection, ValType,
    };

    let compiler = Compiler::new().unwrap();

    // 1. R3-E5a: Static >32 bulk-memory ops in a single function rejected by budget inspection.
    {
        let mut m = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([]);
        for _ in 0..33 {
            f.instruction(&Instruction::I32Const(0));
            f.instruction(&Instruction::I32Const(1));
            f.instruction(&Instruction::I32Const(64));
            f.instruction(&Instruction::MemoryFill(0));
        }
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);
        assert!(
            compiler.from_bytes(&m.finish(), true).is_err(),
            "R3-E5: >32 static bulk-memory ops must be rejected by budget inspection"
        );
    }

    // 2. R3-E5b: Looped `memory.fill` (8 MiB per iteration — tiny fuel, huge wall time) MUST
    //    be terminated cleanly by Wasmtime epoch interruption well under 1 second!
    {
        let mut m = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I64]);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 128, // 8 MiB
            maximum: Some(128),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut f = Function::new([(1, ValType::I32)]);
        // Loop 20,000 times filling 8 MiB (~160 GiB of memset — only ~100k fuel, would take minutes!)
        f.instruction(&Instruction::I32Const(20_000));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::Loop(wasm_encoder::BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0x42));
        f.instruction(&Instruction::I32Const(8 * 1024 * 1024));
        f.instruction(&Instruction::MemoryFill(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(0));
        f.instruction(&Instruction::BrIf(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::End);
        code.function(&f);
        m.section(&code);

        let compiled = compiler.from_bytes(&m.finish(), true).unwrap();
        let t0 = Instant::now();
        let res = compiled.request(RequestData::default());
        let elapsed = t0.elapsed();
        assert!(
            res.is_err(),
            "R3-E5: bulk-memory DoS loop must trap via epoch interruption or fuel"
        );
        assert!(
            elapsed < Duration::from_secs(1),
            "R3-E5: bulk-memory DoS loop took {elapsed:?} (epoch interruption should stop in ~50ms)"
        );
    }

    // 3. R3-E7: `encode_path` & `encode_configured_path` escape `^`, `|`, `\` so URIs always parse.
    for raw in ["/a^b|c\\d", "/foo/bar\\baz", "/x|y^z/1"] {
        let enc = proxy::encode_path(raw);
        assert!(
            !enc.contains('^') && !enc.contains('|') && !enc.contains('\\'),
            "R3-E7: encode_path left forbidden char in `{enc}`"
        );
        assert!(
            enc.parse::<http::Uri>().is_ok(),
            "R3-E7: encode_path output `{enc}` must be a valid http::Uri"
        );
        let enc_cfg = proxy::encode_configured_path(raw);
        assert!(
            enc_cfg.parse::<http::Uri>().is_ok(),
            "R3-E7: encode_configured_path output `{enc_cfg}` must be a valid http::Uri"
        );
    }

    // 4. R3-E8: `obs-text` (`0x80..0xFF`) headers MUST be visible to RequestHeaders, RGL Wasm,
    //    FastRequestPlan, and Wasm v2 (`effective_header_count` / `effective_header_nth_bytes`).
    let mut hmap = HeaderMap::new();
    hmap.insert(
        http::header::HeaderName::from_static("x-internal-auth"),
        HeaderValue::from_bytes(b"admin\x80").unwrap(),
    );
    let rh = RequestHeaders::from_http(&hmap);
    assert!(
        rh.get("x-internal-auth").is_some(),
        "R3-E8: RequestHeaders::from_http must not hide obs-text header"
    );
    assert_eq!(
        script::effective_header_count(&rh, &[], "x-internal-auth"),
        1
    );
    assert_eq!(
        script::effective_header_nth_bytes(&rh, &[], "x-internal-auth", 0),
        Some(&b"admin\x80"[..])
    );

    // Security RGL script that blocks any request with `x-internal-auth` present:
    let compiled_guard = compiler
        .from_bytes(
            b"function on_request() if req.header(\"x-internal-auth\") ~= nil then return resp.reply(403, \"blocked\") end return route.pass() end",
            false,
        )
        .unwrap();
    // Test via Wasm execution:
    let req_data = RequestData {
        method: "GET".into(),
        path: "/".into(),
        host: "example.com".into(),
        headers: rh.clone(),
        ..Default::default()
    };
    let (_, wasm_out) = compiled_guard.request(req_data.clone()).unwrap();
    assert!(
        matches!(
            wasm_out.decision,
            script::Decision::Reply { status: 403, .. }
        ),
        "R3-E8: Wasm v1 script must see obs-text header and block with 403"
    );
    // Test via FastRequestPlan direct execution:
    let fast_plan = compiled_guard
        .fast_request
        .as_ref()
        .expect("simple header guard should compile to FastRequestPlan");
    let fast_out = fast_plan.eval_request_data(&req_data).unwrap();
    assert!(
        matches!(
            fast_out.decision,
            script::Decision::Reply { status: 403, .. }
        ),
        "R3-E8: FastRequestPlan must see obs-text header and block with 403"
    );

    // 5. R3-E9: `realm_trusted_for_auth` blocks sibling-subdomain credential exfiltration.
    let u = |s: &str| url::Url::parse(s).unwrap();
    assert!(realm_trusted_for_auth(
        &u("https://myorg.azurecr.io/v2/"),
        &u("https://myorg.azurecr.io/oauth2/token")
    ));
    assert!(realm_trusted_for_auth(
        &u("https://registry-1.docker.io/v2/"),
        &u("https://auth.docker.io/token")
    ));
    assert!(
        !realm_trusted_for_auth(
            &u("https://myorg.azurecr.io/v2/"),
            &u("https://attacker.azurecr.io/steal")
        ),
        "R3-E9: sibling subdomain on multi-tenant registry must NEVER receive pull credentials"
    );
    assert!(
        !realm_trusted_for_auth(
            &u("https://registry-1.docker.io/v2/"),
            &u("http://auth.docker.io/token")
        ),
        "R3-E9: plaintext HTTP realm must NEVER receive pull credentials"
    );
}
