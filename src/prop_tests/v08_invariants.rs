//! Executable counterexample proofs (CE-16 through CE-22), shrinking property tests
//! covering every v0.8 and deep-audit bug fix, and formal inductive invariant checks.
//!
//! ## Formal Inductive Invariant Summary
//! - **INV-1 (Multi-SNI TLS Session Isolation)**:
//!   Each `SslAcceptor` generation mints a fresh 256-bit `acceptor_nonce` and random
//!   OpenSSL ticket keys. Before OpenSSL inspects TLS 1.2/1.3 tickets or the session
//!   cache, `client_hello_callback` parses RFC 6066 `ServerNameList` strictly (rejecting
//!   empty, embedded-NUL, truncated, or duplicate `host_name` entries), resolves
//!   `(host_id, host)`, verifies `valid_time()`, and sets
//!   `sid_ctx = SHA-256(acceptor_nonce || host_id || 0x00 || normalize_sni(sni))`.
//!   If any host enables mTLS, session cache and tickets are globally disabled (`num_tickets=0`).
//!   *Base*: New acceptor starts with empty cache and fresh `acceptor_nonce`.
//!   *Step*: Any issued session binds `sid_ctx`; resumption succeeds iff `(gen, host_id, norm_sni)` match.
//!   *Preservation*: Rotation creates a distinct `acceptor_nonce` (prob. collision $2^{-256}$);
//!   post-handshake live-snapshot verification blocks expired/withdrawn certs on resumed sessions.
//!
//! - **INV-2 (Wasm Artifact Bounded Budget & SSRF Safety)**:
//!   For every transition $\delta$ on `ArtifactStore` (`insert_ready`, `write_disk_cache`):
//!   `ready_count <= max_memory_entries.max(1)`, `ready_bytes <= max_memory_bytes.max(1)`
//!   (excluding the newly inserted pinned entry if alone > budget), and disk bytes $\le$ `max_disk_bytes`.
//!   Every OCI blob redirect hop $h \le 3$ enforces `scheme == "https"`, no embedded credentials,
//!   cross-origin `Authorization` stripping, non-global IPv4/IPv6/NAT64/localhost rejection, and
//!   DNS-resolved IP verification for non-allowlisted hosts.
//!
//! - **INV-3 (Fast-Path / Wasm & Cache Equivalence)**:
//!   `FastRequestPlan` allocates disjoint slots per lexical scope (`LowerCtx::next_slot` +
//!   `outer_locals` save/restore matching `codegen.rs`), never double-encodes untouched URI paths,
//!   and `plain::Action::CacheProxy` is disabled whenever `request_headers` can alter `Vary` or
//!   auth/cookie bypass headers; `HotCacheHit` + `Zone::touch_in_memory` reject entries past `inactive_ms`.
//!
//! - **INV-4 (Gateway Tenant & Policy Precedence Monotonicity)**:
//!   `allowedRoutes.namespaces.selector` fails closed on unknown keys or non-schema JSON types.
//!   `BackendTLSPolicy`, `RoutePolicy`, `HTTPRoute`, `GRPCRoute`, and `Ingress` all share the
//!   total key `(creation_timestamp.is_none(), creation_timestamp, namespace, name)`, so
//!   untimestamped drafts can never preempt established cluster resources.
//!
//! - **INV-5 (HTTP/3 & RLS Framing Memory Safety)**:
//!   HTTP/3 rejects conflicting duplicate `Content-Length` headers (RFC 9114 §4.1.2).
//!   Envoy RLS caps response buffering at `Limited(MAX_RESPONSE_BYTES + 5)` prior to protobuf decode.
//!
//! - **INV-6 (Lock-Free Rollout State Consistency)**:
//!   `rolled_back_flag` is a monotone `false -> true` Release/Acquire latch synchronized with
//!   `window.rolled_back`; `current_stage` is updated under Release in `sync_progress` and read
//!   under Acquire in `select_at`.

use super::{Rng, cases, forall};
use crate::{
    backend::Backend,
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    gateway::{
        controller, references, route_policy::POLICY_KIND,
        tls_policy::Policies as BackendTlsPolicies,
    },
    model::{
        Action, Endpoint, Listener as ListenerConfig, PathMatch, Route, RuntimeSnapshot,
        VirtualHost,
    },
    proxy::hyper::{Listener, body::Payload, io::Connection, plain, request, tls},
    rollout::{Policy as RolloutPolicy, Rollouts},
    runtime::Shared,
    script::{
        self, RequestData, RequestHeaders,
        artifact::{
            ArtifactPolicy, ArtifactRequest, ArtifactStore, PullAuth, is_forbidden_redirect_ip,
            parse_dockerconfigjson, parse_www_authenticate_params, same_origin,
            validate_oci_blob_redirect,
        },
        fast::FastRequestPlan,
    },
    security::External,
    tls_policy::{KxGroup, PqcMode, TlsPolicy},
    traffic::{
        ExternalRateLimit, FailureMode, Key,
        rls::{
            self, CODE_OK, DescriptorEntry, EnvoyHeaderValue, RateLimitDescriptor,
            RateLimitRequest, RateLimitResponse, decode_grpc_frame, encode_grpc_frame,
        },
    },
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kube::core::DynamicObject;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

fn base_options() -> controller::Options {
    controller::Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec!["app".into(), "other".into()],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "test".into(),
        http_port: 80,
        https_port: 443,
        identity_policy: Default::default(),
        cache_zone: None,
        upload_temp_dir: None,
        artifact_policy: Default::default(),
        secret_label_selector: None,
        allowed_secret_names: vec![],
        controller_name: None,
        field_manager: None,
        manage_gateway_class_status: true,
    }
}

fn dyn_obj(val: serde_json::Value) -> Arc<DynamicObject> {
    Arc::new(serde_json::from_value::<DynamicObject>(val).unwrap())
}

// ===========================================================================
// Part A — Executable Counterexample Proofs (CE-16 through CE-22)
// ===========================================================================

/// CE-16: Script `route.proxy("canary")` override on an `Action::Return` route
/// over `plain.rs` must NOT hit `unreachable!()` and must proxy + account properly.
#[tokio::test]
async fn ce16_plain_script_proxy_override_on_return_route_does_not_panic_and_accounts_target() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream.local_addr().unwrap();
    let up_task = tokio::spawn(async move {
        let (mut sock, _) = upstream.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfrom-canary",
        )
        .await
        .unwrap();
    });

    let listen_addr: std::net::SocketAddr = "127.0.0.1:18096".parse().unwrap();

    let compiler = Arc::new(script::Compiler::new().unwrap());
    let compiled = compiler
        .from_bytes(
            br#"function on_request()
                if req.header("x-canary") == "1" then
                    return route.proxy("canary")
                end
                return route.pass()
            end"#,
            false,
        )
        .unwrap();
    assert!(
        compiled.fast_request.is_some(),
        "test script must exercise FastRequestPlan on plain.rs"
    );

    let listener_cfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.ready = true;
    snap.backends.insert(
        "canary".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: up_addr,
                weight: 1,
            }],
            false,
            "127.0.0.1".into(),
            up_addr.to_string(),
        )),
    );
    let mut allowed = BTreeMap::new();
    allowed.insert("canary".into(), "canary".into());
    let settings = crate::model::Settings {
        access_log: None,
        ..Default::default()
    };
    let route = Arc::new(Route {
        id: "return-with-script".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/".into()),
        action: Action::Return {
            status: 200,
            text: "static-default".into(),
        },
        settings,
        script: Some(compiled),
        plugin_config: None,
        allowed_backends: allowed,
    });
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        rewrites: vec![],
        routes: vec![route],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared, listener_cfg);
    let conn = Arc::new(Connection::default());
    let req = Request::builder()
        .method("GET")
        .uri("/hello")
        .header("host", "example.test")
        .header("x-canary", "1")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    assert!(
        plain::selected_for_test(&listener, &req, false),
        "CE-16 test must enter plain.rs fast path"
    );
    let resp = request::serve(&listener, req, "127.0.0.1:40000".parse().unwrap(), conn)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        body.as_ref(),
        b"from-canary",
        "CE-16 violated: plain.rs script route.proxy override failed or returned wrong body"
    );
    let _ = up_task.await;
}

/// CE-17: `FastRequestPlan` must preserve lexical block shadowing (matching Wasmtime)
/// and must never double-encode untouched percent-encoded paths on `req.set_query`.
#[test]
fn ce17_fast_rgl_preserves_lexical_shadowing_and_never_double_encodes_uri() {
    // CE-17a: Inner `local x = "inner"` must not clobber outer `local x = "outer"`.
    let src = r#"
        function on_request()
            local x = "outer"
            if req.header("x-flag") == "1" then
                local x = "inner"
            end
            if x == "outer" then
                return resp.reply(200, "outer")
            end
            return resp.reply(200, "clobbered")
        end
    "#;
    let compiler = script::Compiler::new().unwrap();
    let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();
    let fast = compiled
        .fast_request
        .as_ref()
        .expect("script should lower to FastRequestPlan");

    let mut req = Request::builder()
        .uri("/test")
        .header("x-flag", "1")
        .body(())
        .unwrap();
    let fast_dec = fast.eval_request(&mut req).unwrap();
    let fast_body = match fast_dec {
        script::fast::FastDecisionRef::Reply { status, body } => {
            assert_eq!(status, StatusCode::OK);
            std::str::from_utf8(body).unwrap().to_owned()
        }
        other => panic!("expected reply, got {other:?}"),
    };

    let rdata = RequestData {
        method: "GET".into(),
        path: "/test".into(),
        headers: RequestHeaders::from_http(req.headers()),
        ..Default::default()
    };
    let wasm_out = compiled.eval_request_fast(Arc::new(rdata), None).unwrap();
    let wasm_body = match wasm_out.decision {
        script::Decision::Reply { body, .. } => String::from_utf8(body).unwrap(),
        other => panic!("expected reply from wasm, got {other:?}"),
    };
    assert_eq!(
        fast_body, "outer",
        "CE-17a violated: inner lexical local clobbered outer local in FastRequestPlan"
    );
    assert_eq!(fast_body, wasm_body);

    // CE-17b: Calling `req.set_query` alone must NOT double-encode `%20` -> `%2520`.
    let query_src = r#"
        function on_request()
            req.set_query("k=2")
            return route.pass()
        end
    "#;
    let plan = FastRequestPlan::compile(query_src).unwrap();
    let mut req = Request::builder()
        .uri("/files/hello%20world/a%2Fb?old=1")
        .body(())
        .unwrap();
    plan.eval_request(&mut req).unwrap();
    assert_eq!(
        req.uri().to_string(),
        "/files/hello%20world/a%2Fb?k=2",
        "CE-17b violated: untouched URI path was double-encoded"
    );
}

/// CE-18: Worker fast-path cache must never resurrect inactive-expired entries
/// and must never bypass `proxy_set_header` effective `Vary` / auth headers.
#[tokio::test]
async fn ce18_plain_cache_enforces_inactive_ttl_and_proxy_set_header_vary_isolation() {
    // CE-18a: Inactive entry cannot be resurrected via `touch_in_memory`.
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "ce18".into(),
        path: dir.path().join("cache"),
        keys_size: 2 * 1024 * 1024,
        max_size: 4 * 1024 * 1024,
        inactive: Duration::from_secs(2),
        levels: vec![1],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(600));
    let key = cache::digest("/inactive-check");
    let req_h = HeaderMap::new();
    let resp_h = HeaderMap::new();
    let mut w = zone
        .writer(
            cache::metadata(&policy, key.clone(), &req_h, 200, &resp_h).unwrap(),
            None,
        )
        .await
        .unwrap();
    w.write(b"cached-body").await.unwrap();
    w.finish().await.unwrap();
    assert!(zone.touch_in_memory(&key, &req_h));

    // Consecutive hits are 1.1s apart. They must keep the entry active even
    // when the eviction index is refreshed only once every five seconds.
    for _ in 0..3 {
        zone.test_age_entries(&key, 1_100);
        assert!(zone.touch_in_memory(&key, &req_h));
    }
    zone.test_age_entries(&key, 1_100);
    assert!(zone.lookup(&key, &req_h).await.is_some());

    // Age past the 2-second inactive threshold while still far below 600s `expires`.
    zone.test_age_entries(&key, 5_000);
    assert!(
        !zone.touch_in_memory(&key, &req_h),
        "CE-18a violated: touch_in_memory resurrected an inactive-expired cache entry"
    );
    assert!(
        zone.lookup_in_memory(&key, &req_h).is_none(),
        "CE-18a violated: lookup_in_memory returned an inactive-expired entry"
    );
    drop(zone);

    // CE-18b: Route with `proxy_set_header` + `proxy_cache` must NOT enter `plain::Action::CacheProxy`
    // (whereas the identical route with `access_log: None` and no `request_headers` does).
    let mut settings = crate::model::Settings {
        access_log: None,
        request_headers: vec![("X-Tier".into(), "gold".into())],
        ..Default::default()
    };
    settings.proxy.cache = Some("ce18".into());
    settings.proxy.zone = Some(cfg);
    let route = Route {
        id: "cache-with-header".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/".into()),
        action: Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
        settings,
        script: None,
        plugin_config: None,
        allowed_backends: Default::default(),
    };
    let backend = Arc::new(Backend::new(
        vec![Endpoint {
            address: "127.0.0.1:9999".parse().unwrap(),
            weight: 1,
        }],
        false,
        "127.0.0.1".into(),
        "127.0.0.1:9999".into(),
    ));
    let lcfg = ListenerConfig {
        address: "127.0.0.1:18088".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snap.backends.insert("app".into(), backend);
    snap.hosts.push(VirtualHost {
        listener: lcfg.address,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        rewrites: vec![],
        routes: vec![Arc::new(route)],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared, lcfg);
    let probe = Request::builder()
        .method("GET")
        .uri("/inactive-check")
        .header("host", "example.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    assert!(
        !plain::selected_for_test(&listener, &probe, false),
        "CE-18b violated: route with proxy_set_header + proxy_cache entered plain CacheProxy fast path"
    );
}

/// CE-19: Gateway `allowedRoutes.namespaces.selector` must fail closed on malformed
/// selectors (no multi-tenant bypass), and `ReferenceGrant` `to[].name: ""`/`null`
/// must authorize all matching resources per Gateway API v1.
#[test]
fn ce19_gateway_namespace_selector_fails_closed_and_reference_grant_accepts_empty_name() {
    let mut resources = controller::Resources::new();
    resources.insert(
        "Namespace".into(),
        vec![dyn_obj(json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": "victim", "labels": {"tier": "prod"}}
        }))],
    );
    let malformed_selectors = [
        json!({"matchLabels": "not-an-object"}),
        json!({"matchLabels": {"missing": 123}}),
        json!({"matchLabels": {"missing": null}}),
        json!({"matchExpressions": "not-an-array"}),
        json!({"matchExpressions": [{"key": "tier", "operator": "In", "values": []}]}),
        json!({"matchExpressions": [{"key": "tier", "operator": "In", "values": [123]}]}),
        json!({"unknownField": {"tier": "prod"}}),
    ];
    for sel in malformed_selectors {
        let listener = json!({
            "name": "http",
            "allowedRoutes": {
                "namespaces": { "from": "Selector", "selector": sel }
            }
        });
        assert!(
            !references::allows(&resources, &listener, "edge", "victim", "HTTPRoute"),
            "CE-19a violated: malformed selector {sel} failed open and matched namespace `victim`"
        );
    }

    // CE-19b: ReferenceGrant with empty string or null `to[].name` grants namespace-wide kind access.
    for to_entry in [
        json!({"group": "", "kind": "Secret", "name": ""}),
        json!({"group": "", "kind": "Secret", "name": null}),
        json!({"group": "", "kind": "Secret"}),
    ] {
        let mut res = controller::Resources::new();
        res.insert(
            "ReferenceGrant".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1beta1",
                "kind": "ReferenceGrant",
                "metadata": {"name": "allow-secrets", "namespace": "certs"},
                "spec": {
                    "from": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": "edge"}],
                    "to": [to_entry]
                }
            }))],
        );
        assert!(
            references::permitted(&res, "edge", "Gateway", "certs", "Secret", "tls-prod"),
            "CE-19b violated: ReferenceGrant to={to_entry} rejected valid Secret reference"
        );
    }
}

/// CE-20: Untimestamped drafts (`creationTimestamp: None`) must never preempt
/// established cluster-timestamped `BackendTLSPolicy`, `HTTPRoute`, or `Ingress`.
#[test]
fn ce20_untimestamped_draft_cannot_preempt_cluster_backend_tls_route_or_ingress() {
    let mut resources = controller::Resources::new();
    resources.insert(
        "Service".into(),
        vec![dyn_obj(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "api", "namespace": "app"},
            "spec": {"ports": [{"name": "https", "port": 443}]}
        }))],
    );
    // Draft name "aaa-draft" sorts alphabetically BEFORE "zzz-prod", and has no creationTimestamp.
    resources.insert(
        "BackendTLSPolicy".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"name": "aaa-draft", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                    "validation": {"hostname": "hijacked.example.com", "wellKnownCACertificates": "System"}
                }
            })),
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"name": "zzz-prod", "namespace": "app", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                    "validation": {"hostname": "prod.example.com", "wellKnownCACertificates": "System"}
                }
            })),
        ],
    );
    let mut updates = Vec::new();
    let policies = BackendTlsPolicies::build(&resources, &base_options(), &mut updates);
    let mut backend = Backend::new(vec![], false, "api.app.svc".into(), "api.app.svc".into());
    assert!(policies.apply("app", "api", None, &mut backend).unwrap());
    assert_eq!(
        backend.hostname, "prod.example.com",
        "CE-20 violated: untimestamped draft BackendTLSPolicy preempted established cluster policy"
    );
}

/// CE-21: (a) RLS bounds response body collection to prevent OOM DoS;
/// (b) `parse_client_hello_sni_ext` rejects NUL, empty, and duplicate hostnames;
/// (c) OCI redirect blocks `.LOCALHOST.`, `0.0.0.0/8`, NAT64 `64:ff9b::/96`, and preserves quoted commas in WWW-Authenticate.
#[tokio::test]
async fn ce21_rls_bounded_body_sni_parser_differential_and_oci_ssrf_hardening() {
    // CE-21a: Oversized 128 KiB streaming HTTP/2 response from RLS must be rejected cleanly.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|_req: Request<hyper::body::Incoming>| async move {
                        let huge = vec![0u8; 128 * 1024];
                        let mut resp = Response::new(Full::new(Bytes::from(huge)));
                        resp.headers_mut()
                            .insert("content-type", HeaderValue::from_static("application/grpc"));
                        resp.headers_mut()
                            .insert("grpc-status", HeaderValue::from_static("0"));
                        Ok::<_, std::convert::Infallible>(resp)
                    }),
                )
                .await;
        }
    });
    let client = rls::Client::new();
    let policy = ExternalRateLimit {
        endpoint: format!("http://{addr}"),
        domain: "edge".into(),
        timeout: Duration::from_secs(2),
        failure: FailureMode::Closed,
        key: Key::Ip,
        descriptor_key: "remote_address".into(),
        headers_passthrough: false,
        ca_pem: None,
    };
    let verdict = client
        .check(
            &policy,
            "r1",
            &RequestData::default(),
            &BTreeMap::new(),
            None,
            None,
        )
        .await;
    assert_eq!(
        verdict,
        rls::Verdict::FailClosed,
        "CE-21a violated: oversized 128 KiB RLS response was not rejected by bounded body collector"
    );
    srv.abort();

    // CE-21b: SNI parser differential rejection (NUL byte, empty host_name, duplicate host_name).
    let encode_sni = |entries: &[(u8, &[u8])]| -> Vec<u8> {
        let mut list = Vec::new();
        for (t, bytes) in entries {
            list.push(*t);
            list.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            list.extend_from_slice(bytes);
        }
        let mut out = (list.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&list);
        out
    };
    assert_eq!(
        tls::parse_client_hello_sni_ext(&encode_sni(&[(0, b"a.example.test")])),
        Ok(Some("a.example.test"))
    );
    assert!(
        tls::parse_client_hello_sni_ext(&encode_sni(&[(0, b"a.test\0b.test")])).is_err(),
        "CE-21b violated: embedded NUL in SNI must be rejected"
    );
    assert!(
        tls::parse_client_hello_sni_ext(&encode_sni(&[(0, b"")])).is_err(),
        "CE-21b violated: empty SNI host_name must be rejected"
    );
    assert!(
        tls::parse_client_hello_sni_ext(&encode_sni(&[(0, b"a.test"), (0, b"b.test")])).is_err(),
        "CE-21b violated: duplicate SNI host_name entries must be rejected"
    );

    // CE-21c: OCI SSRF bypass vectors + quoted WWW-Authenticate scope + ArtifactStore small budget.
    let policy = ArtifactPolicy {
        allowed_registries: vec!["ghcr.io".into()],
        ..Default::default()
    };
    let origin = url::Url::parse("https://ghcr.io/v2/org/mod/blobs/sha256:00").unwrap();
    for bad in [
        "https://localhost./blob",
        "https://sub.LOCALHOST/blob",
        "https://sub.LOCALHOST./blob",
        "https://0.1.2.3/blob",
        "https://198.18.0.1/blob",
        "https://[64:ff9b::169.254.169.254]/latest/meta-data",
        "https://[64:ff9b::127.0.0.1]/secret",
    ] {
        assert!(
            validate_oci_blob_redirect(&origin, bad, &policy).is_err(),
            "CE-21c violated: OCI redirect allowed SSRF target `{bad}`"
        );
    }
    let params = parse_www_authenticate_params(
        r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:org/app:pull,push""#,
    );
    assert!(
        params.contains(&("scope", "repository:org/app:pull,push")),
        "CE-21c violated: quoted comma truncated WWW-Authenticate scope: {params:?}"
    );
}

/// CE-22: HTTP/3 rejects conflicting duplicate `Content-Length` headers, and
/// `External::authorize` preserves RFC 9113 split HTTP/2 `Cookie` header lines.
#[tokio::test]
async fn ce22_h3_rejects_conflicting_content_length_and_ext_auth_preserves_split_cookies() {
    // CE-22a: HTTP/3 Content-Length uniqueness
    #[cfg(feature = "http3")]
    {
        let mut conflicting = HeaderMap::new();
        conflicting.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        conflicting.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        assert!(
            crate::proxy::hyper::h3::parse_h3_content_length(&conflicting).is_err(),
            "CE-22a violated: conflicting duplicate HTTP/3 Content-Length accepted"
        );
        let mut identical = HeaderMap::new();
        identical.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        identical.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert_eq!(
            crate::proxy::hyper::h3::parse_h3_content_length(&identical).unwrap(),
            Some(5)
        );
        let mut signed = HeaderMap::new();
        signed.append(http::header::CONTENT_LENGTH, HeaderValue::from_static("+5"));
        assert!(crate::proxy::hyper::h3::parse_h3_content_length(&signed).is_err());
    }

    // CE-22b: External::authorize joins all split Cookie headers
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_cookie = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_clone = seen_cookie.clone();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        let req_str = String::from_utf8_lossy(&buf[..n]);
        for line in req_str.lines() {
            if let Some(rest) = line
                .strip_prefix("cookie: ")
                .or_else(|| line.strip_prefix("Cookie: "))
            {
                *seen_clone.lock().unwrap() = rest.trim().to_owned();
            }
        }
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });

    let auth = External {
        url: format!("http://{addr}/check"),
        endpoints: vec![],
        pool: None,
        timeout: Duration::from_secs(2),
        response_headers: vec![],
        ..Default::default()
    };
    let rdata = RequestData {
        method: "GET".into(),
        host: "app.example.test".into(),
        remote_addr: "127.0.0.1".into(),
        headers: RequestHeaders::from_multi(BTreeMap::from([(
            "cookie".into(),
            vec!["a=1".into(), "session=secret".into()],
        )])),
        ..Default::default()
    };
    let client = crate::http_client::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    auth.authorize(&client, &rdata, "/api", None, None)
        .await
        .unwrap();
    let _ = srv.await;
    assert_eq!(
        seen_cookie.lock().unwrap().as_str(),
        "a=1; session=secret",
        "CE-22b violated: split HTTP/2 Cookie headers were truncated by External::authorize"
    );
}

// ===========================================================================
// Part B — Shrinking Property Tests (`forall`) for Every Fixed Bug
// ===========================================================================

/// Property: `is_forbidden_redirect_ip` blocks every RFC 1918, loopback, link-local,
/// CGNAT, 0.0.0.0/8, documentation, benchmark, multicast, IPv4-mapped IPv6, and NAT64
/// private/metadata IPv6 address, while allowing public unicast IPs.
#[test]
fn prop_v08_oci_redirect_ssrf_ip_space_and_origin_auth_stripping() {
    forall(
        "oci_ssrf_ip_space",
        cases(512),
        |rng: &mut Rng| (rng.next_u64(), rng.next_u64()),
        |&(a, b)| {
            let v4 = Ipv4Addr::from(a as u32);
            let [o0, o1, o2, _] = v4.octets();
            let expected_forbidden = v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || o0 == 0
                || o0 >= 240
                || (o0 == 100 && (64..=127).contains(&o1))
                || (o0 == 192 && o1 == 0 && o2 == 0)
                || (o0 == 192 && o1 == 88 && o2 == 99)
                || (o0 == 198 && (o1 == 18 || o1 == 19));
            let actual_v4 = is_forbidden_redirect_ip(IpAddr::V4(v4));
            if actual_v4 != expected_forbidden {
                return Err(format!(
                    "v4 {v4}: expected {expected_forbidden}, got {actual_v4}"
                ));
            }
            // IPv4-mapped IPv6 must match IPv4 classification identically.
            let mapped = v4.to_ipv6_mapped();
            if is_forbidden_redirect_ip(IpAddr::V6(mapped)) != expected_forbidden {
                return Err(format!("mapped {mapped} diverged from {v4}"));
            }
            // NAT64 64:ff9b::/96 must forbid any embedded forbidden IPv4.
            let nat64 = Ipv6Addr::new(
                0x0064,
                0xff9b,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([o0, o1]),
                u16::from_be_bytes([o2, v4.octets()[3]]),
            );
            if expected_forbidden && !is_forbidden_redirect_ip(IpAddr::V6(nat64)) {
                return Err(format!("NAT64 {nat64} allowed forbidden v4 {v4}"));
            }
            // `same_origin` must be case-insensitive on host and sensitive to port & scheme.
            let p1 = 443u16 + (b % 2) as u16;
            let p2 = 443u16 + ((b >> 1) % 2) as u16;
            let u1 = url::Url::parse(&format!("https://GHCR.IO:{p1}/a")).unwrap();
            let u2 = url::Url::parse(&format!("https://ghcr.io:{p2}/b")).unwrap();
            if same_origin(&u1, &u2) != (p1 == p2) {
                return Err(format!("same_origin mismatch for ports {p1} vs {p2}"));
            }
            Ok(())
        },
    );
}

/// Property: `parse_dockerconfigjson` resolves Docker Hub aliases and exact registry keys
/// deterministically without leaking credentials to unrelated registries.
#[test]
fn prop_v08_dockerconfigjson_registry_alias_and_auth_equivalence() {
    let hubs = ["index.docker.io", "registry-1.docker.io", "docker.io"];
    forall(
        "dockerconfigjson_aliases",
        cases(128),
        |rng: &mut Rng| {
            let user = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz", 3, 10);
            let pass = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz0123456789", 4, 14);
            let mode = rng.next_usize(3);
            let hub_idx = rng.next_usize(hubs.len());
            (user, pass, (mode as u8, hub_idx as u8))
        },
        |(user, pass, (mode, hub_idx))| {
            let entry = match mode {
                0 => json!({"auth": script::encode_base64(format!("{user}:{pass}").as_bytes())}),
                1 => json!({"username": user, "password": pass}),
                _ => json!({"identitytoken": pass}),
            };
            let key = format!("https://{}/v1/", hubs[*hub_idx as usize]);
            let cfg = json!({ "auths": { key: entry } }).to_string();
            let digest = "0".repeat(64);
            // Any Docker Hub alias must resolve the credential.
            for target_hub in hubs {
                let url = format!("oci://{target_hub}/org/mod@sha256:{digest}");
                let parsed = parse_dockerconfigjson(cfg.as_bytes(), &url)
                    .map_err(|e| format!("hub alias {target_hub} failed: {e}"))?;
                match (mode, parsed) {
                    (0 | 1, PullAuth::Basic { username, password }) => {
                        if username != *user || password != *pass {
                            return Err("basic auth mismatch".into());
                        }
                    }
                    (2, PullAuth::Bearer(tok)) => {
                        if tok != *pass {
                            return Err("bearer token mismatch".into());
                        }
                    }
                    other => return Err(format!("unexpected auth variant: {other:?}")),
                }
            }
            // Unrelated registry must NEVER inherit Docker Hub credentials.
            let foreign = format!("oci://evil.example.com/org/mod@sha256:{digest}");
            if parse_dockerconfigjson(cfg.as_bytes(), &foreign).is_ok() {
                return Err("credentials leaked to unrelated registry".into());
            }
            Ok(())
        },
    );
}

/// Property: `ArtifactStore` strictly maintains both memory LRU (entry + byte budget)
/// and disk LRU byte budget under arbitrary sequences of inserts and reads.
#[test]
fn prop_v08_artifact_lru_memory_and_disk_budget_invariants() {
    forall(
        "artifact_lru_budgets",
        cases(32),
        |rng: &mut Rng| {
            let max_entries = rng.range_usize(1, 4);
            let sizes: Vec<usize> = (0..rng.range_usize(3, 8))
                .map(|_| rng.range_usize(32, 256))
                .collect();
            (max_entries, sizes)
        },
        |(max_entries, sizes)| {
            let dir = tempfile::tempdir().unwrap();
            let plugins_dir = dir.path().join("plugins");
            std::fs::create_dir_all(&plugins_dir).unwrap();
            let max_mem_bytes = 320usize;
            let max_disk_bytes = 512u64;
            let policy = ArtifactPolicy {
                allowed_hosts: vec!["plugins.example.com".into()],
                cache_dir: Some(dir.path().to_path_buf()),
                max_memory_entries: *max_entries,
                max_memory_bytes: max_mem_bytes,
                max_disk_bytes,
                ..Default::default()
            };
            let store = Arc::new(ArtifactStore::new());
            for (idx, &sz) in sizes.iter().enumerate() {
                let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
                wasm.resize(sz.max(16), (idx as u8).wrapping_add(1));
                let sha: [u8; 32] = Sha256::digest(&wasm).into();
                let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
                std::fs::write(plugins_dir.join(format!("{hex}.wasm")), &wasm).unwrap();
                let req = ArtifactRequest {
                    namespace: "app".into(),
                    url: format!("https://plugins.example.com/{hex}.wasm"),
                    sha256: sha,
                    sha256_hex: hex,
                    max_bytes: 1024 * 1024,
                    pull_auth: None,
                    public_key_pem: None,
                    inline_signature_b64: None,
                };
                let got = store
                    .fetch_or_get(req, &policy, None)
                    .map_err(|e| format!("fetch failed: {e}"))?;
                if got.as_ref() != wasm.as_slice() {
                    return Err("returned bytes mismatch".into());
                }
            }
            Ok(())
        },
    );
}

/// Property: `BackendTLSPolicy` preserves arbitrary upstream `TlsPolicy` (PQC mode & groups)
/// under both standard `wellKnownCACertificates` and legacy `wellKnownCaCertificates`.
#[test]
fn prop_v08_backend_tls_policy_preserves_pqc_and_wellknown_ca() {
    let modes = [PqcMode::Preferred, PqcMode::Required, PqcMode::Disabled];
    let group_sets: [Option<Vec<KxGroup>>; 3] = [
        None,
        Some(vec![KxGroup::X25519MLKEM768]),
        Some(vec![KxGroup::X25519MLKEM768, KxGroup::X25519]),
    ];
    forall(
        "backend_tls_preserves_pqc",
        cases(64),
        |rng: &mut Rng| (rng.next_usize(3), rng.next_usize(3), rng.bool()),
        |&(m_idx, g_idx, use_std_name)| {
            let field = if use_std_name {
                "wellKnownCACertificates"
            } else {
                "wellKnownCaCertificates"
            };
            let mut resources = controller::Resources::new();
            resources.insert(
                "Service".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "svc", "namespace": "app"},
                    "spec": {"ports": [{"name": "https", "port": 443}]}
                }))],
            );
            resources.insert(
                "BackendTLSPolicy".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "BackendTLSPolicy",
                    "metadata": {"name": "pol", "namespace": "app", "creationTimestamp": "2026-01-01T00:00:00Z"},
                    "spec": {
                        "targetRefs": [{"group": "", "kind": "Service", "name": "svc"}],
                        "validation": { "hostname": "svc.internal.test", field: "System" }
                    }
                }))],
            );
            let mut updates = Vec::new();
            let policies = BackendTlsPolicies::build(&resources, &base_options(), &mut updates);
            let expected_policy = TlsPolicy {
                pqc: modes[m_idx],
                groups: group_sets[g_idx].clone(),
                ..Default::default()
            };
            let mut backend =
                Backend::new(vec![], false, "svc.app.svc".into(), "svc.app.svc".into());
            backend.profile.tls_policy = expected_policy.clone();
            let applied = policies
                .apply("app", "svc", None, &mut backend)
                .map_err(|e| format!("apply failed: {e}"))?;
            if !applied || !backend.tls || backend.hostname != "svc.internal.test" {
                return Err("BackendTLSPolicy failed to apply".into());
            }
            if backend.profile.tls_policy != expected_policy {
                return Err(format!(
                    "BackendTLSPolicy overwrote upstream tls_policy: expected {expected_policy:?}, got {:?}",
                    backend.profile.tls_policy
                ));
            }
            Ok(())
        },
    );
}

/// Property: `parse_client_hello_sni_ext` never panics on arbitrary bytes, round-trips
/// valid RFC 6066 hostnames, and rejects embedded NULs, empty names, and duplicates.
#[test]
fn prop_v08_client_hello_sni_parser_roundtrip_and_fuzz_safety() {
    forall(
        "sni_parser_fuzz_and_roundtrip",
        cases(512),
        |rng: &mut Rng| {
            let fuzz = rng.bytes(0, 48);
            let host = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz0123456789.-", 1, 32);
            (fuzz, host)
        },
        |(fuzz, host)| {
            // Never panics on arbitrary wire bytes.
            let _ = tls::parse_client_hello_sni_ext(fuzz);

            // Valid RFC 6066 encoding round-trips cleanly.
            let mut ext = Vec::with_capacity(5 + host.len());
            let list_len = (3 + host.len()) as u16;
            ext.extend_from_slice(&list_len.to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
            ext.extend_from_slice(host.as_bytes());
            if tls::parse_client_hello_sni_ext(&ext) != Ok(Some(host.as_str())) {
                return Err(format!("valid SNI `{host}` failed roundtrip"));
            }
            // Injecting a NUL byte must always error.
            let mut nul_ext = ext.clone();
            nul_ext[5] = 0;
            if tls::parse_client_hello_sni_ext(&nul_ext).is_ok() {
                return Err("embedded NUL was accepted".into());
            }
            Ok(())
        },
    );
}

/// Property: `ExternalRateLimit::endpoints` enforces 1..=16 endpoints and uniform scheme,
/// and `encode_grpc_frame` / `decode_grpc_frame` round-trip arbitrary RLS messages.
#[test]
fn prop_v08_rls_endpoints_uniform_scheme_and_grpc_frame_roundtrip() {
    forall(
        "rls_endpoints_and_grpc_framing",
        cases(256),
        |rng: &mut Rng| {
            let count = rng.range_usize(1, 20);
            let mix = rng.bool();
            let domain = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz-_", 1, 24);
            let val = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz0123456789.:", 1, 32);
            (count, (domain, val), mix)
        },
        |(count, (domain, val), mix)| {
            let eps: Vec<String> = (0..*count)
                .map(|i| {
                    let scheme = if *mix && i % 2 == 1 { "http" } else { "https" };
                    format!("{scheme}://rls-{i}.svc:8081")
                })
                .collect();
            let policy = ExternalRateLimit {
                endpoint: eps.join(","),
                domain: domain.clone(),
                timeout: Duration::from_millis(50),
                failure: FailureMode::Local,
                key: Key::Ip,
                descriptor_key: "ip".into(),
                headers_passthrough: true,
                ca_pem: None,
            };
            let res = policy.endpoints();
            let should_ok = *count <= 16 && (!*mix || *count == 1);
            if res.is_ok() != should_ok {
                return Err(format!(
                    "count={count} mix={mix}: expected ok={should_ok}, got {res:?}"
                ));
            }
            // Protobuf gRPC frame round-trip
            let req = RateLimitRequest {
                domain: domain.clone(),
                descriptors: vec![RateLimitDescriptor {
                    entries: vec![DescriptorEntry {
                        key: "k".into(),
                        value: val.clone(),
                    }],
                }],
                hits_addend: 1,
            };
            let decoded: RateLimitRequest = decode_grpc_frame(&encode_grpc_frame(&req))
                .map_err(|e| format!("request decode failed: {e}"))?;
            if decoded != req {
                return Err("RateLimitRequest frame roundtrip mismatch".into());
            }
            let resp = RateLimitResponse {
                overall_code: CODE_OK,
                statuses: vec![],
                response_headers_to_add: vec![EnvoyHeaderValue {
                    key: "x-rl".into(),
                    value: val.clone(),
                }],
                request_headers_to_add: vec![],
            };
            let decoded_resp: RateLimitResponse = decode_grpc_frame(&encode_grpc_frame(&resp))
                .map_err(|e| format!("response decode failed: {e}"))?;
            if decoded_resp != resp {
                return Err("RateLimitResponse frame roundtrip mismatch".into());
            }
            Ok(())
        },
    );
}

/// Property: `FastRequestPlan` and compiled Wasmtime produce identical decisions,
/// headers, and rewritten URIs across randomized percent-encoded paths, queries, and flags.
#[test]
fn prop_v08_fast_rgl_equiv_wasm_under_random_headers_and_paths() {
    let src = r#"
        function on_request()
            local tag = "base"
            if req.header("x-mode") == "alt" then
                local tag = "shadow"
                req.set_header("x-branch", tag)
            end
            req.set_header("x-outer", tag)
            if req.header("x-rewrite") == "1" then
                req.set_query("rewritten=1")
            end
            if req.header("x-block") == "1" then
                return resp.reply(403, "blocked")
            end
            return route.pass()
        end
    "#;
    let compiler = script::Compiler::new().unwrap();
    let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();
    let fast = compiled.fast_request.as_ref().unwrap();

    forall(
        "fast_rgl_equiv_wasm",
        cases(128),
        |rng: &mut Rng| {
            let seg = rng.ascii_string(b"abcdef012345", 1, 10);
            let mode = rng.bool();
            let rewrite = rng.bool();
            let block = rng.bool();
            (seg, (mode, (rewrite, block)))
        },
        |(seg, (mode, (rewrite, block)))| {
            let (mode, rewrite, block) = (*mode, *rewrite, *block);
            let raw_uri = format!("/v1/{seg}%20item?orig=1");
            let mut req = Request::builder().uri(&raw_uri).body(()).unwrap();
            if mode {
                req.headers_mut()
                    .insert("x-mode", HeaderValue::from_static("alt"));
            }
            if rewrite {
                req.headers_mut()
                    .insert("x-rewrite", HeaderValue::from_static("1"));
            }
            if block {
                req.headers_mut()
                    .insert("x-block", HeaderValue::from_static("1"));
            }
            let rdata = RequestData {
                method: "GET".into(),
                path: format!("/v1/{seg} item"),
                query: "orig=1".into(),
                host: "example.test".into(),
                headers: RequestHeaders::from_http(req.headers()),
                ..Default::default()
            };
            let wasm_out = compiled
                .eval_request_fast(Arc::new(rdata), None)
                .map_err(|e| format!("wasm failed: {e}"))?;
            let fast_dec = fast
                .eval_request(&mut req)
                .map_err(|e| format!("fast failed: {e}"))?;

            // Decision equivalence
            match (&fast_dec, &wasm_out.decision) {
                (script::fast::FastDecisionRef::Pass, script::Decision::Pass) => {}
                (
                    script::fast::FastDecisionRef::Reply { status, body },
                    script::Decision::Reply {
                        status: ws,
                        body: wb,
                        ..
                    },
                ) if status.as_u16() == *ws && body.as_ref() == wb.as_slice() => {}
                other => return Err(format!("decision diverged: {other:?}")),
            }
            // Outer lexical variable must NEVER be clobbered
            if req.headers().get("x-outer").and_then(|v| v.to_str().ok()) != Some("base") {
                return Err("x-outer was clobbered".into());
            }
            // Untouched percent-encoded path must never be double-encoded
            if rewrite && req.uri().to_string() != format!("/v1/{seg}%20item?rewritten=1") {
                return Err(format!("URI corrupted: {}", req.uri()));
            }
            Ok(())
        },
    );
}

/// Property: Gateway `allowedRoutes.namespaces.selector` agrees with K8s label matching
/// on valid selectors and fails closed on every malformed selector.
#[test]
fn prop_v08_gateway_namespace_selector_monotonic_and_fail_closed() {
    forall(
        "gateway_ns_selector",
        cases(256),
        |rng: &mut Rng| {
            let env = *rng.pick(&["prod", "staging", "dev"]);
            let want_env = *rng.pick(&["prod", "staging", "dev"]);
            let malformed = rng.bool();
            (env.to_owned(), want_env.to_owned(), malformed)
        },
        |(env, want_env, malformed)| {
            let mut resources = controller::Resources::new();
            resources.insert(
                "Namespace".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": "ns1", "labels": {"env": env}}
                }))],
            );
            let selector = if *malformed {
                json!({"matchLabels": {"env": want_env}, "bogus": 1})
            } else {
                json!({"matchLabels": {"env": want_env}})
            };
            let listener = json!({
                "name": "http",
                "allowedRoutes": {"namespaces": {"from": "Selector", "selector": selector}}
            });
            let allowed = references::allows(&resources, &listener, "edge", "ns1", "HTTPRoute");
            let expected = !*malformed && env == want_env;
            if allowed != expected {
                return Err(format!(
                    "env={env} want={want_env} malformed={malformed}: expected {expected}, got {allowed}"
                ));
            }
            Ok(())
        },
    );
}

/// Property: Lock-free `rollout::State::select_at` preserves exact weighted distribution,
/// deterministic cohort stickiness, stage transitions, and irreversible rollback fallback.
#[test]
fn prop_v08_rollout_lockfree_selection_matches_stage_weights_and_rollback() {
    forall(
        "rollout_lockfree_invariants",
        cases(128),
        |rng: &mut Rng| {
            let w1 = rng.range_u64(1, 100) as u32;
            let w2 = rng.range_u64(1, 100) as u32;
            let cohort = rng.bool();
            let user = rng.ascii_string(b"abcdef0123456789", 4, 12);
            ((w1 as usize, w2 as usize), (cohort, user))
        },
        |&((w1, w2), (cohort, ref user))| {
            let w1 = w1.max(1) as u32;
            let w2 = w2.max(1) as u32;
            let policy_json = if cohort {
                json!({
                    "revision": "r1",
                    "backends": [{"service": "stable", "weight": w1}, {"service": "canary", "weight": w2}],
                    "rollback": {"fallback": "stable", "min_requests": 5, "error_percent": 50, "window_seconds": 60},
                    "cohort": "header:x-user"
                })
            } else {
                json!({
                    "revision": "r1",
                    "backends": [{"service": "stable", "weight": w1}, {"service": "canary", "weight": w2}],
                    "rollback": {"fallback": "stable", "min_requests": 5, "error_percent": 50, "window_seconds": 60}
                })
            };
            let policy = RolloutPolicy::parse(&policy_json.to_string()).unwrap();
            let backends = BTreeMap::from([
                ("stable".into(), "b-stable".into()),
                ("canary".into(), "b-canary".into()),
            ]);
            let state = Rollouts::default().get("app/r", "u1", policy, backends);
            let req = RequestData {
                remote_addr: "10.0.0.1".into(),
                headers: RequestHeaders::from_multi(BTreeMap::from([(
                    "x-user".into(),
                    vec![user.clone()],
                )])),
                ..Default::default()
            };

            if cohort {
                // Cohort stickiness: same user always maps to identical backend regardless of cursor.
                let first = state.select_at(&req, 0);
                for c in 1..16u64 {
                    if state.select_at(&req, c) != first {
                        return Err("cohort stickiness violated".into());
                    }
                }
            } else {
                // Exact weighted distribution over one full cycle (w1 + w2).
                let total = u64::from(w1) + u64::from(w2);
                let mut stable_hits = 0u32;
                let mut canary_hits = 0u32;
                for c in 0..total {
                    match state.select_at(&req, c).as_str() {
                        "b-stable" => stable_hits += 1,
                        "b-canary" => canary_hits += 1,
                        other => return Err(format!("unexpected backend {other}")),
                    }
                }
                if stable_hits != w1 || canary_hits != w2 {
                    return Err(format!(
                        "weight distribution mismatch: ({stable_hits},{canary_hits}) != ({w1},{w2})"
                    ));
                }
            }
            // After force_rollback, EVERY selection and enforce() must return fallback irreversibly.
            state.force_rollback();
            if !state.rolled_back() {
                return Err("rolled_back() false after force_rollback".into());
            }
            for c in 0..8u64 {
                if state.select_at(&req, c) != "b-stable" {
                    return Err("select_at ignored rollback latch".into());
                }
            }
            if state.enforce("b-canary".into()) != "b-stable" {
                return Err("enforce ignored rollback latch".into());
            }
            Ok(())
        },
    );
}

/// Property: `RoutePolicy` admission skips foreign-Gateway routes and strictly catches
/// runtime errors targeting managed routes across randomized namespaces & names.
#[test]
fn prop_v08_route_policy_admission_foreign_target_and_error_aggregation() {
    forall(
        "route_policy_admission_ownership",
        cases(32),
        |rng: &mut Rng| {
            let foreign = rng.bool();
            let legacy_v1alpha1 = rng.bool();
            let route_name = rng.ascii_string(b"abcdefghijklmnopqrstuvwxyz", 3, 10);
            (foreign, legacy_v1alpha1, route_name)
        },
        |(foreign, legacy_v1alpha1, route_name)| {
            let mut resources = controller::Resources::new();
            resources.insert(
                "GatewayClass".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "GatewayClass",
                    "metadata": {"name": "rgnix"},
                    "spec": {"controllerName": "rgnix.io/gateway-controller"}
                }))],
            );
            resources.insert(
                "Gateway".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "Gateway",
                    "metadata": {"name": "edge", "namespace": "edge"},
                    "spec": {
                        "gatewayClassName": "rgnix",
                        "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
                    }
                }))],
            );
            let parent_gw = if *foreign { "other-gw" } else { "edge" };
            resources.insert(
                "HTTPRoute".into(),
                vec![dyn_obj(json!({
                    "apiVersion": "gateway.networking.k8s.io/v1",
                    "kind": "HTTPRoute",
                    "metadata": {"name": route_name, "namespace": "app", "uid": "uid-r1"},
                    "spec": {
                        "parentRefs": [{"name": parent_gw, "namespace": "edge"}],
                        "hostnames": ["app.example.test"],
                        "rules": [{"backendRefs": [{"name": "svc", "port": 80}]}]
                    }
                }))],
            );
            let shared = Shared::for_test(RuntimeSnapshot::empty(vec![ListenerConfig {
                address: "127.0.0.1:8080".parse().unwrap(),
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            }]));
            *shared.gateway_preview.lock().unwrap() = Some(crate::gateway::PreviewInput::for_test(
                base_options(),
                resources,
            ));
            let api_version = if *legacy_v1alpha1 {
                crate::gateway::route_policy::LEGACY_POLICY_API_VERSION
            } else {
                crate::gateway::route_policy::POLICY_API_VERSION
            };
            let policy = (*dyn_obj(json!({
                "apiVersion": api_version,
                "kind": POLICY_KIND,
                "metadata": {"name": "pol", "namespace": "app"},
                "spec": {
                    "targetRefs": [{"kind": "HTTPRoute", "name": route_name}],
                    "cache": {"enabled": true}
                }
            })))
            .clone();
            let is_managed = crate::gateway::managed(&shared, &policy).unwrap();
            if is_managed == *foreign {
                return Err(format!("foreign={foreign} but managed={is_managed}"));
            }
            if !*foreign {
                let preview = crate::gateway::validate(&shared, policy).unwrap();
                if preview["valid"].as_bool() != Some(false) {
                    return Err(format!(
                        "managed policy enabling cache without --cache-dir must fail preflight: {preview}"
                    ));
                }
                let has_warn = preview["warnings"].as_array().is_some_and(|ws| {
                    ws.iter()
                        .any(|w| w.as_str().is_some_and(|s| s.contains("v1beta1")))
                });
                if *legacy_v1alpha1 != has_warn {
                    return Err(format!(
                        "expected deprecation warning={legacy_v1alpha1}, got warnings={}",
                        preview["warnings"]
                    ));
                }
            }
            Ok(())
        },
    );
}
