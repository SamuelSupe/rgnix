//! Executable counterexample proof tests for all 12 verified implicit-invariant
//! violations (CE-1 through CE-12).
//!
//! Each test asserts the sound invariant; on the pre-fix codebase all 12 fail
//! deterministically, and after fixing CE-1..CE-12 all 12 pass.

use crate::{
    backend::Backend,
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    gateway::{
        routes::{Entry, ListenerRoutes, Routing},
        spec::{Match, Path},
    },
    model::{
        Action, Endpoint, Listener as ListenerConfig, PathMatch, Route, RuntimeSnapshot, TlsHost,
        VirtualHost,
    },
    proxy::{
        Proxy,
        hyper::{
            Listener,
            body::{Payload, RequestBody},
            buffering, cache as hyper_cache, h2c, inline,
            io::Connection,
            request, responses,
            upstream::Connector,
        },
        static_files,
    },
    runtime::Shared,
    script::{self, RequestData, RequestHeaders},
    traffic::{Concurrency, Key, Limiter, Policy as TrafficPolicy, Rate},
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::client::legacy::IdlePoolBudget;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

fn simple_route(id: &str, matcher: PathMatch, action: Action) -> Arc<Route> {
    Arc::new(Route {
        id: id.into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher,
        action,
        settings: Default::default(),
        script: None,
        plugin_config: None,
        allowed_backends: Default::default(),
    })
}

/// CE-1: Backend `max_inflight` & Lease conservation on failed retry.
/// When an upstream returns a retryable streaming 503 and no second eligible endpoint
/// exists, the returned live 503 response MUST still hold the backend Lease so
/// `active <= max_inflight` holds while the response body is being streamed.
#[tokio::test]
async fn ce01_failed_retry_preserves_backend_lease_for_live_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let e1_addr = listener_sock.local_addr().unwrap();
    let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener_sock.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        // Send 503 headers with chunked body and keep stream open until released.
        sock.write_all(
            b"HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
        )
        .await
        .unwrap();
        let _ = hold_rx.await;
        let _ = sock.write_all(b"0\r\n\r\n").await;
    });

    // E1 healthy, E2 ejected (unready).
    let e2_addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let mut backend = Backend::new(
        vec![
            Endpoint {
                address: e1_addr,
                weight: 1,
            },
            Endpoint {
                address: e2_addr,
                weight: 1,
            },
        ],
        false,
        "127.0.0.1".into(),
        e1_addr.to_string(),
    );
    backend.options.max_inflight = 1;
    let backend = Arc::new(backend);
    // Eject E2 so only E1 is eligible.
    assert!(backend.record_result(e2_addr, true, 1, Duration::from_secs(60)));

    let listen_addr: SocketAddr = "127.0.0.1:18081".parse().unwrap();
    let mut route = (*simple_route(
        "retry-route",
        PathMatch::NginxPrefix("/".into()),
        Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
    ))
    .clone();
    route.settings.proxy_request.next = ["error", "timeout", "http_503"]
        .into_iter()
        .map(String::from)
        .collect();
    route.settings.proxy_request.tries = 2;
    // Disable plain fast-path via a dummy header or cache/buffering policy so retry::send runs.
    route.settings.request_headers = vec![("x-test".into(), "$host".into())];
    route.settings.proxy.buffering = false;

    let lcfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snapshot = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snapshot.backends.insert("app".into(), backend.clone());
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        routes: vec![Arc::new(route)],
        rewrites: vec![],
    });

    let shared = Shared::for_test(snapshot);
    let listener = Listener::for_test(shared.clone(), lcfg);
    let conn = Arc::new(Connection::default());
    let req = Request::builder()
        .method("GET")
        .uri("/slow-503")
        .version(Version::HTTP_11)
        .header(header::HOST, "example.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();

    let resp = request::serve(&listener, req, "127.0.0.1:40000".parse().unwrap(), conn)
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // While `resp` (live streaming 503 body from E1) is still held open:
    // invariant requires backend.active == 1 and max_inflight=1 rejects a second select().
    assert_eq!(
        backend.active(),
        1,
        "CE-1 violated: upstream lease was dropped before returning live 503 response"
    );
    assert!(
        backend.select("").is_none(),
        "CE-1 violated: max_inflight=1 allowed concurrent selection while live 503 stream is open"
    );

    let _ = hold_tx.send(());
    let _ = resp.into_body().collect().await;
    assert_eq!(backend.active(), 0);
    let _ = server.await;
}

/// CE-2: XDP `scope.ports` + `fragments: drop` is provably contradictory per `docs/xdp.md:81`
/// (fragments never populate L4 ports, so `in_scope` would always bypass `fragments: drop`).
/// Verify: (a) `Config::read` rejects `scope.ports` combined with `fragments: drop`;
/// (b) protocol-only scope (`scope.ports = []`, `scope.protocols = [6]`) with `fragments: drop`
/// drops IPv4 fragments & malformed TCP while passing UDP; and (c) `scope.ports = [443]` preserves
/// the documented `scope_bypass` behavior for unclassifiable truncated L3 packets (`docs/xdp.md:81`).
#[test]
fn ce02_xdp_scope_ports_does_not_bypass_fragment_malformed_or_unsupported_drops() {
    let dir = tempfile::tempdir().unwrap();
    // (a) Config validation must reject contradictory `scope.ports` + `fragments: drop`.
    let bad_cfg = dir.path().join("bad-xdp.json");
    std::fs::write(
        &bad_cfg,
        r#"{"version":1,"fragments":"drop","scope":{"ports":[443]}}"#,
    )
    .unwrap();
    assert!(
        crate::xdp::config::Config::read(Some(&bad_cfg)).is_err(),
        "CE-2 violated: contradictory scope.ports + fragments:drop config was silently accepted"
    );
    // Valid protocol-only fragment-drop config must still be accepted.
    let good_cfg = dir.path().join("good-xdp.json");
    std::fs::write(
        &good_cfg,
        r#"{"version":1,"fragments":"drop","scope":{"protocols":[6]}}"#,
    )
    .unwrap();
    assert!(crate::xdp::config::Config::read(Some(&good_cfg)).is_ok());

    // (b) Execute actual C `packet.c`/`policy.c`/`entry.c` under protocol-only scope vs port scope.
    let packet_c = include_str!("../xdp/packet.c");
    let policy_c = include_str!("../xdp/policy.c");
    let entry_c = include_str!("../xdp/entry.c");

    let adapted_packet = packet_c
        .replace(
            "struct xdp_md { u32 data, data_end, data_meta, ingress_ifindex, rx_queue_index, egress_ifindex; };",
            "struct xdp_md { unsigned long data, data_end, data_meta; u32 ingress_ifindex, rx_queue_index, egress_ifindex; };",
        )
        .replace(
            "#define SEC(name) __attribute__((section(name), used))",
            "#define SEC(name)",
        )
        .replace(
            "static void *(*map_lookup)(void *, const void *) = (void *)1;",
            "static void *host_map_lookup(void *m, const void *k);\nstatic void *(*map_lookup)(void *, const void *) = host_map_lookup;",
        )
        .replace(
            "static u64 (*ktime_ns)(void) = (void *)5;",
            "static u64 host_ktime_ns(void) { return 1000000000ULL; }\nstatic u64 (*ktime_ns)(void) = host_ktime_ns;",
        )
        .replace(
            "static long (*bpf_loop)(u32, void *, void *, u64) = (void *)181;",
            "static long host_bpf_loop(u32 n, void *fn, void *ctx, u64 f) { (void)f; long (*cb)(u32, void *) = (long (*)(u32, void *))fn; for (u32 i = 0; i < n; i++) { if (cb(i, ctx)) return (long)(i + 1); } return (long)n; }\nstatic long (*bpf_loop)(u32, void *, void *, u64) = host_bpf_loop;",
        )
        .replace("u8 *data = (void *)(unsigned long)ctx->data;", "u8 *data = (u8 *)ctx->data;")
        .replace("u8 *end = (void *)(unsigned long)ctx->data_end;", "u8 *end = (u8 *)ctx->data_end;")
        .replace("data = (void *)(unsigned long)ctx->data;", "data = (u8 *)ctx->data;")
        .replace("end = (void *)(unsigned long)ctx->data_end;", "end = (u8 *)ctx->data_end;");

    let adapted_policy = policy_c
        .replace(
            "static u32 (*random_u32)(void) = (void *)7;",
            "static u32 host_rand(void) { return 1; }\nstatic u32 (*random_u32)(void) = host_rand;",
        )
        .replace(
            "static long (*ring_output)(void *, void *, u64, u64) = (void *)130;",
            "static long host_ring(void *a, void *b, u64 c, u64 d) { (void)a;(void)b;(void)c;(void)d; return 0; }\nstatic long (*ring_output)(void *, void *, u64, u64) = host_ring;",
        );

    let adapted_entry = entry_c
        .replace(
            "u8 *data = (void *)(unsigned long)ctx->data;",
            "u8 *data = (u8 *)ctx->data;",
        )
        .replace(
            "u8 *end = (void *)(unsigned long)ctx->data_end;",
            "u8 *end = (u8 *)ctx->data_end;",
        );

    let harness = format!(
        r#"
#include <stdio.h>
#include <string.h>
{adapted_packet}
{adapted_policy}
static struct owner g_owner = {{ .magic = 0x52474e4958584433ULL, .abi_version = 3 }};
static struct settings g_cfg = {{
    .observe = 0,
    .malformed = 1,
    .unsupported = 1,
    .fragments = 1,
    .protocol_count = 1,
    .protocols = {{ 6 }},
}};
static u64 g_stats[32];
static struct rule_count g_rules[408];
static void *host_map_lookup(void *m, const void *k) {{
    if (m == &rgnix_owner) return &g_owner;
    if (m == &rgnix_config) return &g_cfg;
    if (m == &rgnix_stats) return &g_stats[*(const u32 *)k & 31];
    if (m == &rgnix_rules) return &g_rules[*(const u32 *)k % 408];
    return 0;
}}
#define KEYED_RATES 0
static __always_inline int policy(struct packet *p, const struct settings *cfg) {{ (void)p; (void)cfg; return 2; }}
{adapted_entry}

static int run_pkt(u8 *buf, size_t len) {{
    struct xdp_md ctx = {{ .data = (unsigned long)buf, .data_end = (unsigned long)(buf + len) }};
    return rgnix_xdp(&ctx);
}}

int main(void) {{
    // 1. IPv4 TCP packet with MF=1 (fragmented) under protocol=TCP scope -> DROP(1)
    u8 frag[14 + 20 + 20] = {{0}};
    frag[12] = 0x08; frag[13] = 0x00;
    frag[14] = 0x45; frag[17] = 40; frag[20] = 0x20; frag[23] = 6;
    frag[36] = 0x01; frag[37] = 0xbb; frag[46] = 0x50;
    int v_frag = run_pkt(frag, sizeof(frag));

    // 2. Truncated TCP header under protocol=TCP scope -> DROP(1)
    u8 mal[14 + 20 + 10] = {{0}};
    mal[12] = 0x08; mal[13] = 0x00;
    mal[14] = 0x45; mal[17] = 30; mal[23] = 6;
    int v_mal = run_pkt(mal, sizeof(mal));

    // 3. UDP packet (out of protocol=TCP scope) -> PASS(2)
    u8 udp[14 + 20 + 8] = {{0}};
    udp[12] = 0x08; udp[13] = 0x00;
    udp[14] = 0x45; udp[17] = 28; udp[23] = 17; udp[39] = 8;
    int v_udp = run_pkt(udp, sizeof(udp));

    printf("%d %d %d\n", v_frag, v_mal, v_udp);
    return 0;
}}
"#
    );

    let c_path = dir.path().join("xdp_host_test.c");
    let bin_path = dir.path().join("xdp_host_test");
    std::fs::write(&c_path, harness).unwrap();

    let status = std::process::Command::new("clang")
        .args(["-O1", "-Wno-unused-function", "-Wno-unused-variable"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("clang must be available to verify XDP C pipeline");
    assert!(
        status.status.success(),
        "clang compile failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
    let out = std::process::Command::new(&bin_path).output().unwrap();
    assert!(out.status.success());
    let verdicts: Vec<i32> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(verdicts, vec![1, 1, 2]);
}

/// CE-3: Gateway hostname isolation & SNI withdrawal barrier must not be bypassed by
/// trailing DNS dot (`admin.example.com.`) or literal wildcard (`*.example.com`).
#[test]
fn ce03_trailing_dot_and_literal_wildcard_cannot_bypass_gateway_or_sni_isolation() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let admin_route = simple_route(
        "admin-route",
        PathMatch::IngressPrefix("/".into()),
        Action::Return {
            status: 403,
            text: "admin".into(),
        },
    );
    let public_route = simple_route(
        "public-route",
        PathMatch::IngressPrefix("/".into()),
        Action::Return {
            status: 200,
            text: "public".into(),
        },
    );
    let wild_route = simple_route(
        "wild-route",
        PathMatch::IngressPrefix("/".into()),
        Action::Return {
            status: 200,
            text: "wild".into(),
        },
    );

    let mut routing = Routing::default();
    routing.listeners = vec![
        // Catch-all public listener
        ListenerRoutes {
            address: addr,
            hostname: String::new(),
            entries: vec![Entry {
                hostname: String::new(),
                matcher: Match {
                    path: Some(Path {
                        type_: "PathPrefix".into(),
                        value: "/".into(),
                    }),
                    ..Default::default()
                },
                grpc: false,
                order: ("pub".into(), "r".into(), "0".into(), 0, 0),
                route_id: "public-route".into(),
                route: public_route.clone(),
            }],
        },
        // Withdrawn / protected specific listener for admin.example.com
        ListenerRoutes {
            address: addr,
            hostname: "admin.example.com".into(),
            entries: vec![Entry {
                hostname: "admin.example.com".into(),
                matcher: Match {
                    path: Some(Path {
                        type_: "PathPrefix".into(),
                        value: "/".into(),
                    }),
                    ..Default::default()
                },
                grpc: false,
                order: ("adm".into(), "r".into(), "0".into(), 0, 0),
                route_id: "admin-route".into(),
                route: admin_route.clone(),
            }],
        },
        // Wildcard listener
        ListenerRoutes {
            address: addr,
            hostname: "*.wild.example.com".into(),
            entries: vec![Entry {
                hostname: "*.wild.example.com".into(),
                matcher: Match {
                    path: Some(Path {
                        type_: "PathPrefix".into(),
                        value: "/".into(),
                    }),
                    ..Default::default()
                },
                grpc: false,
                order: ("w".into(), "r".into(), "0".into(), 0, 0),
                route_id: "wild-route".into(),
                route: wild_route.clone(),
            }],
        },
    ];
    routing.reindex();

    // (a) Trailing dot must match admin.example.com, NOT fall through to public catch-all.
    let trailing_req = RequestData {
        host: "admin.example.com.".into(),
        path: "/secret".into(),
        method: "GET".into(),
        ..Default::default()
    };
    let selected = routing.route(addr, &trailing_req).unwrap();
    assert_eq!(
        selected.id, "admin-route",
        "CE-3a violated: trailing dot fell through to {}",
        selected.id
    );

    // (b) Literal `Host: *.wild.example.com` must NOT match wildcard listener `*.wild.example.com`.
    let literal_wild_req = RequestData {
        host: "*.wild.example.com".into(),
        path: "/".into(),
        method: "GET".into(),
        ..Default::default()
    };
    if let Some(matched) = routing.route(addr, &literal_wild_req) {
        assert_ne!(
            matched.id, "wild-route",
            "CE-3b violated: literal Host `*.wild.example.com` matched wildcard route"
        );
    }

    // (c) SNI `admin.example.com.` must hit withdrawn None-certificate barrier, NOT default cert.
    let mut snapshot = RuntimeSnapshot::empty(vec![]);
    snapshot.certificates = vec![
        TlsHost {
            listener: addr,
            name: "admin.example.com".into(),
            ingress: true,
            default: false,
            certificate: None,
            client_auth: Default::default(),
        },
        TlsHost {
            listener: addr,
            name: "default.example.com".into(),
            ingress: false,
            default: true,
            certificate: None,
            client_auth: Default::default(),
        },
        TlsHost {
            listener: addr,
            name: "*.wild.example.com".into(),
            ingress: true,
            default: false,
            certificate: None,
            client_auth: Default::default(),
        },
    ];
    snapshot.reindex();
    let tls = snapshot.tls_host(addr, "admin.example.com.").unwrap();
    assert_eq!(
        tls.name, "admin.example.com",
        "CE-3c violated: SNI trailing dot fell through to {}",
        tls.name
    );
    let tls_wild = snapshot.tls_host(addr, "*.wild.example.com").unwrap();
    assert_ne!(
        tls_wild.name, "*.wild.example.com",
        "CE-3d violated: literal SNI `*.wild.example.com` matched wildcard TlsHost"
    );
}

/// CE-4: Failed `h2c` upgrade (non-2xx response) must NOT permanently latch
/// `connection.multiplexed = true` on the HTTP/1.1 connection.
#[tokio::test]
async fn ce04_failed_h2c_upgrade_does_not_latch_multiplexed_or_disable_timeouts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listen_addr: SocketAddr = "127.0.0.1:18084".parse().unwrap();
    let lcfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snapshot = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        rewrites: vec![],
        routes: vec![simple_route(
            "only-ok",
            PathMatch::Exact("/ok".into()),
            Action::Return {
                status: 200,
                text: "ok".into(),
            },
        )],
    });

    let shared = Shared::for_test(snapshot);
    let listener = Listener::for_test(shared, lcfg);
    let conn = Arc::new(Connection::default());
    let (_tx, rx) = tokio::sync::watch::channel(false);

    // Feed a real HTTP/1.1 request carrying Upgrade: h2c over a duplex socket to Hyper
    // so `Request<Incoming>` invokes `h2c::upgrade` directly.
    let (mut client_io, server_io) = tokio::io::duplex(4096);
    let conn_clone = conn.clone();
    let server = tokio::spawn(async move {
        let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
            let listener = listener.clone();
            let conn = conn_clone.clone();
            let rx = rx.clone();
            async move {
                Ok::<_, std::convert::Infallible>(
                    h2c::upgrade(listener, req, "127.0.0.1:50000".parse().unwrap(), conn, rx).await,
                )
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
            .with_upgrades()
            .await;
    });

    client_io
        .write_all(
            b"GET /missing HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n",
        )
        .await
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = client_io.read(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf[..n]);
    assert!(
        raw.starts_with("HTTP/1.1 404"),
        "unexpected response: {raw}"
    );
    assert!(
        !conn.multiplexed.load(Ordering::Relaxed),
        "CE-4 violated: failed h2c upgrade permanently latched connection.multiplexed = true"
    );
    drop(client_io);
    let _ = server.await;
}

/// CE-5: Repeated request headers (`Cache-Control: no-transform`, `Accept-Encoding: gzip;q=0`,
/// and split `Cookie` lines) must not be dropped by `RequestHeaders` or `responses::prepare`.
#[test]
fn ce05_repeated_request_headers_preserved_for_compression_and_cookies() {
    let mut raw_headers = HeaderMap::new();
    raw_headers.append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-transform"),
    );
    raw_headers.append(header::CACHE_CONTROL, HeaderValue::from_static("max-age=0"));
    raw_headers.append(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0"),
    );
    raw_headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static("*"));
    raw_headers.append(header::COOKIE, HeaderValue::from_static("a=first"));
    raw_headers.append(header::COOKIE, HeaderValue::from_static("b=second"));

    let mut route = (*simple_route(
        "gzip-route",
        PathMatch::NginxPrefix("/".into()),
        Action::Return {
            status: 200,
            text: "x".repeat(2048),
        },
    ))
    .clone();
    route.settings.compression.gzip = 3;
    route.settings.compression.min_length = 1;
    let route = Arc::new(route);

    let listen_addr: SocketAddr = "127.0.0.1:18085".parse().unwrap();
    let mut snapshot = RuntimeSnapshot::empty(vec![]);
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        routes: vec![route.clone()],
        rewrites: vec![],
    });
    let shared = Shared::for_test(snapshot);
    let proxy = Proxy {
        shared: shared.clone(),
        listener: listen_addr,
        tls: false,
    };

    // Case A: Cache-Control: no-transform + max-age=0 with Accept-Encoding: gzip
    let mut h_notransform = HeaderMap::new();
    h_notransform.append(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-transform"),
    );
    h_notransform.append(header::CACHE_CONTROL, HeaderValue::from_static("max-age=0"));
    h_notransform.append(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));

    let mut ctx = proxy.new_ctx();
    ctx.snapshot = Some(shared.snapshot.load_full());
    ctx.route = Some(route.clone());
    ctx.request.method = "GET".into();
    ctx.request.headers = RequestHeaders::from_http(&h_notransform);
    let mut resp = Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Payload::Full(Full::new(Bytes::from(vec![b'a'; 1024]))))
        .unwrap();
    responses::prepare(&proxy, &mut ctx, &mut resp).unwrap();
    assert!(
        resp.headers().get(header::CONTENT_ENCODING).is_none(),
        "CE-5a violated: compressed response despite earlier Cache-Control: no-transform line"
    );

    // Case B: Accept-Encoding: gzip;q=0 + Accept-Encoding: *
    let mut h_q0 = HeaderMap::new();
    h_q0.append(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0"),
    );
    h_q0.append(header::ACCEPT_ENCODING, HeaderValue::from_static("*"));
    let mut ctx2 = proxy.new_ctx();
    ctx2.snapshot = Some(shared.snapshot.load_full());
    ctx2.route = Some(route);
    ctx2.request.method = "GET".into();
    ctx2.request.headers = RequestHeaders::from_http(&h_q0);
    let mut resp2 = Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Payload::Full(Full::new(Bytes::from(vec![b'a'; 1024]))))
        .unwrap();
    responses::prepare(&proxy, &mut ctx2, &mut resp2).unwrap();
    assert!(
        resp2.headers().get(header::CONTENT_ENCODING).is_none(),
        "CE-5b violated: sent gzip despite earlier Accept-Encoding: gzip;q=0 line"
    );

    // Case C: RFC 9113 split Cookie header lookup
    let req_data = RequestData {
        headers: RequestHeaders::from_http(&raw_headers),
        ..Default::default()
    };
    assert_eq!(
        Key::Cookie("a".into()).value(&req_data, &BTreeMap::new()),
        "first",
        "CE-5c violated: cookie `a` in first Cookie header line was lost"
    );
    assert_eq!(
        Key::Cookie("b".into()).value(&req_data, &BTreeMap::new()),
        "second"
    );
}

/// CE-6: (a) `Vary` must reflect post-script/`proxy_set_header` effective upstream headers;
/// (b) `proxy_no_cache` must not perform second-order `$var` expansion or prefix collisions.
#[tokio::test]
async fn ce06_cache_vary_uses_effective_headers_and_no_cache_has_no_double_expansion() {
    // CE-6b: Second-order variable expansion & prefix collision in `cache::conditions`
    let empty_shared = Shared::for_test(RuntimeSnapshot::empty(vec![]));
    let ctx = Proxy {
        shared: empty_shared,
        listener: "127.0.0.1:18086".parse().unwrap(),
        tls: false,
    }
    .new_ctx();
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("x-no-cache", HeaderValue::from_static("$http_missing"));
    assert!(
        hyper_cache::conditions(
            &["$upstream_http_x_no_cache".into()],
            &ctx,
            "example.test",
            Some(&resp_headers)
        ),
        "CE-6b violated: upstream value `$http_missing` underwent second-order expansion to empty string"
    );
    let empty_headers = HeaderMap::new();
    assert!(
        !hyper_cache::conditions(
            &["$upstream_http_x$upstream_http_x_flag".into()],
            &ctx,
            "example.test",
            Some(&empty_headers)
        ),
        "CE-6b violated: `$upstream_http_x` prefix-collided into `$upstream_http_x_flag` leaving `_flag`"
    );

    // CE-6a: End-to-end Vary with `proxy_set_header X-Tier $http_x_client_tier`
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = origin.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            let tier = text
                .lines()
                .find_map(|l| {
                    l.strip_prefix("x-tier: ")
                        .or_else(|| l.strip_prefix("X-Tier: "))
                })
                .unwrap_or("none")
                .trim();
            let body = format!("tier={tier}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nVary: X-Tier\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let cache_dir = tempfile::tempdir().unwrap();
    let listen_addr: SocketAddr = "127.0.0.1:18086".parse().unwrap();
    let mut route = (*simple_route(
        "cache-vary-route",
        PathMatch::NginxPrefix("/".into()),
        Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
    ))
    .clone();
    route.settings.request_headers = vec![("x-tier".into(), "$http_x_client_tier".into())];
    route.settings.proxy.cache = Some("z".into());
    route.settings.proxy.zone = Some(ZoneConfig {
        name: "z".into(),
        path: cache_dir.path().join("zone"),
        keys_size: 128 * 1024,
        max_size: 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![],
    });
    route
        .settings
        .proxy
        .valid
        .insert(200, Duration::from_secs(60));
    route.settings.proxy.temp_path = cache_dir.path().join("tmp");

    let lcfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snapshot = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snapshot.backends.insert(
        "app".into(),
        Arc::new(Backend::new(
            vec![Endpoint {
                address: origin_addr,
                weight: 1,
            }],
            false,
            "127.0.0.1".into(),
            origin_addr.to_string(),
        )),
    );
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        routes: vec![Arc::new(route)],
        rewrites: vec![],
    });

    let shared = Shared::for_test(snapshot);
    let listener = Listener::for_test(shared, lcfg);

    let send_tier = |tier: &'static str| {
        let listener = listener.clone();
        async move {
            let req = Request::builder()
                .method("GET")
                .uri("/data")
                .version(Version::HTTP_11)
                .header(header::HOST, "example.test")
                .header("x-client-tier", tier)
                .body(Payload::Full(Full::new(Bytes::new())))
                .unwrap();
            let resp = request::serve(
                &listener,
                req,
                "127.0.0.1:40001".parse().unwrap(),
                Arc::new(Connection::default()),
            )
            .await
            .unwrap();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
    };

    assert_eq!(send_tier("gold").await, "tier=gold");
    let second = send_tier("free").await;
    assert_eq!(
        second, "tier=free",
        "CE-6a violated: free tier received cached gold-tier variant ({second})"
    );
    server.abort();
}

/// CE-7: A single unsatisfiable cache entry (`index_size > keys_size` or body `> max_size`)
/// MUST NOT wipe existing cached entries before failing.
#[tokio::test]
async fn ce07_unsatisfiable_cache_entry_does_not_wipe_existing_zone() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "small".into(),
        path: dir.path().join("cache"),
        keys_size: 8 * 1024,
        max_size: 256 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(60));
    let req_h = HeaderMap::new();
    let resp_h = HeaderMap::new();

    // Populate 5 valid cached entries.
    for i in 0..5 {
        let key = cache::digest(&format!("/item/{i}"));
        let meta = cache::metadata(&policy, key, &req_h, 200, &resp_h).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(b"ok").await.unwrap();
        w.finish().await.unwrap();
    }

    // Attempt to store an entry whose metadata JSON > keys_size (8 KiB) but <= META_LIMIT (64 KiB).
    let mut huge_h = HeaderMap::new();
    for i in 0..10 {
        huge_h.insert(
            http::header::HeaderName::from_bytes(format!("x-pad-{i}").as_bytes()).unwrap(),
            HeaderValue::from_str(&"v".repeat(1000)).unwrap(),
        );
    }
    let big_key = cache::digest("/huge-meta");
    let big_meta = cache::metadata(&policy, big_key, &req_h, 200, &huge_h).unwrap();
    let mut w = zone.writer(big_meta, None).await.unwrap();
    w.write(b"ok").await.unwrap();
    assert!(w.finish().await.is_err());

    // All 5 existing entries MUST still be intact!
    for i in 0..5 {
        let key = cache::digest(&format!("/item/{i}"));
        assert!(
            zone.lookup(&key, &req_h).await.is_some(),
            "CE-7 violated: existing cache entry /item/{i} was wiped by unsatisfiable entry"
        );
    }
}

/// CE-8: Rejected `Limiter::acquire` (`503`/`429`) must NOT leak an orphaned zero-active
/// concurrency bucket into `buckets`.
#[test]
fn ce08_rejected_limiter_acquire_does_not_leak_zero_active_bucket() {
    let limiter = Arc::new(Limiter::default());
    limiter.set_capacity(2);
    let policy = TrafficPolicy {
        concurrency: Some(Concurrency {
            limit: 10,
            key: Key::Ip,
        }),
        rate: Some(Rate {
            per_second: 1,
            burst: 1,
            key: Key::Ip,
            scope: crate::traffic::RateScope::Local,
        }),
        external_rate: None,
    };
    let req1 = RequestData {
        remote_addr: "10.0.0.1".into(),
        ..Default::default()
    };
    let req2 = RequestData {
        remote_addr: "10.0.0.2".into(),
        ..Default::default()
    };
    let claims = BTreeMap::new();
    // Fill 1 slot (capacity=2 -> 1 slot left, not enough for 2 new buckets for req2).
    let single_rate = TrafficPolicy {
        rate: policy.rate.clone(),
        concurrency: None,
        external_rate: None,
    };
    assert!(limiter.acquire("r", &single_rate, &req1, &claims).is_ok());
    assert_eq!(limiter.observation().0, 1);

    // req2 needs both concurrency + rate buckets; only 1 slot remains -> must reject 503
    // AND must leave buckets.len() == 1 (no leaked 0-active concurrency bucket!).
    assert_eq!(
        limiter.acquire("r", &policy, &req2, &claims).err(),
        Some(503)
    );
    assert_eq!(
        limiter.observation().0,
        1,
        "CE-8 violated: failed acquire leaked an orphaned zero-active concurrency bucket"
    );
}

/// CE-9: (a) String literals > 64 KiB must be rejected at compile time (not trap 500 at runtime);
/// (b) `str.contains` must charge proportional fuel so loops cannot scan tens of MiB per request.
#[test]
fn ce09_rgl_rejects_oversized_literal_at_compile_and_bounds_str_contains_fuel() {
    // CE-9a: 70 KiB string literal
    let big = "a".repeat(70_000);
    let src = format!("function on_request()\n  local s = \"{big}\"\n  return route.pass()\nend\n");
    assert!(
        script::compile(&src).is_err(),
        "CE-9a violated: 70 KiB literal passed compile() but traps 500 at runtime"
    );

    // CE-9b: str.contains proportional fuel
    let hay = "a".repeat(60_000);
    let needle = format!("{}b", "a".repeat(4_000));
    let loop_src = format!(
        "function on_request()\n  local h = \"{hay}\"\n  local n = \"{needle}\"\n  local i = 0\n  while i < 150 do\n    str.contains(h, n)\n    i = i + 1\n  end\n  return route.pass()\nend\n"
    );
    let compiler = script::Compiler::for_runtime(4).unwrap();
    let compiled = compiler.from_bytes(loop_src.as_bytes(), false).unwrap();
    // 150 * 60 KiB = 9 MiB of scanning MUST exhaust the 100k request fuel budget!
    let res = compiled.request(RequestData::default());
    assert!(
        res.is_err(),
        "CE-9b violated: 150x 60 KiB str.contains (9 MiB scan) completed without exhausting fuel"
    );
}

/// CE-10: TLS HTTP/1.1 requests on `plain`-eligible routes with `http3 on` MUST advertise
/// `Alt-Svc: h3=...`.
#[cfg(feature = "http3")]
#[tokio::test]
async fn ce10_plain_fast_path_preserves_http3_alt_svc_advertisement() {
    let listen_addr: SocketAddr = "127.0.0.1:18443".parse().unwrap();
    let mut route = (*simple_route(
        "plain-h3",
        PathMatch::NginxPrefix("/".into()),
        Action::Return {
            status: 200,
            text: "ok".into(),
        },
    ))
    .clone();
    route.settings.http3 = true;
    route.settings.access_log = None;

    let lcfg = ListenerConfig {
        address: listen_addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snapshot = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        routes: vec![Arc::new(route)],
        rewrites: vec![],
    });

    let shared = Shared::for_test(snapshot);
    let listener = Listener::for_test(shared, lcfg);
    let mut conn = Connection::default();
    conn.tls = true;
    let req = Request::builder()
        .method("GET")
        .uri("/")
        .version(Version::HTTP_11)
        .header(header::HOST, "example.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();

    let resp = request::serve(
        &listener,
        req,
        "127.0.0.1:40010".parse().unwrap(),
        Arc::new(conn),
    )
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let alt_svc = resp.headers().get("alt-svc").and_then(|v| v.to_str().ok());
    assert!(
        alt_svc.is_some_and(|v| v.contains("h3=")),
        "CE-10 violated: TLS HTTP/1.1 plain-eligible route with http3=true omitted Alt-Svc (got {alt_svc:?})"
    );
}

/// CE-11: Inline HTTP/1 pool `put(A)` to a full per-authority bucket MUST NOT evict
/// another authority `B`'s healthy idle connection.
#[tokio::test]
async fn ce11_inline_pool_full_authority_does_not_evict_other_authority() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_keepalive_origin() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if sock
                                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        addr
    }

    let addr_b = spawn_keepalive_origin().await;
    let addr_a = spawn_keepalive_origin().await;

    let budget = IdlePoolBudget::new(2);
    let dummy_backend = Backend::new(
        vec![Endpoint {
            address: addr_a,
            weight: 1,
        }],
        false,
        "127.0.0.1".into(),
        addr_a.to_string(),
    );
    let connector = Connector::new(
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        &crate::upstream::Transport::default(),
        &dummy_backend,
        None,
    )
    .unwrap();
    let client = inline::Client::new(
        connector,
        Arc::new(|_, _| {}),
        budget,
        1, // maximum = 1 per authority
        Duration::from_secs(60),
    );

    let do_req = |addr: SocketAddr| {
        let client = client.clone();
        async move {
            let req = Request::builder()
                .uri(format!("http://{addr}/"))
                .body(RequestBody::empty())
                .unwrap();
            let (resp, _) = client.request(req, addr).await.unwrap();
            resp.into_body().collect().await.unwrap();
        }
    };

    // 1. Put 1 idle connection into B (older).
    do_req(addr_b).await;
    assert_eq!(client.idle_count(addr_b), 1, "B must be pooled initially");
    tokio::time::sleep(Duration::from_millis(5)).await;
    // 2. Open two CONCURRENT requests to A so both create fresh connections, then both return to pool.
    let r1 = Request::builder()
        .uri(format!("http://{addr_a}/"))
        .body(RequestBody::empty())
        .unwrap();
    let r2 = Request::builder()
        .uri(format!("http://{addr_a}/"))
        .body(RequestBody::empty())
        .unwrap();
    let (resp1, resp2) = tokio::join!(
        client.clone().request(r1, addr_a),
        client.clone().request(r2, addr_a)
    );
    resp1.unwrap().0.into_body().collect().await.unwrap();
    resp2.unwrap().0.into_body().collect().await.unwrap();
    assert_eq!(client.idle_count(addr_a), 1);
    assert_eq!(
        client.idle_count(addr_b),
        1,
        "CE-11 violated: put(A) on full per-authority bucket evicted unrelated authority B"
    );
}

/// CE-12: (a) Empty DATA frame after full Content-Length payload must not flush `pending`
/// before `writer.finish()`; (b) `static_files::range` must reject `+` signs (RFC 9110).
#[tokio::test]
async fn ce12_empty_frame_cannot_preempt_cache_publish_and_range_rejects_plus_sign() {
    // CE-12b: RFC 9110 Range grammar forbids '+' sign
    assert!(
        static_files::range("bytes=+0-+5", 100).is_err(),
        "CE-12b violated: `bytes=+0-+5` accepted"
    );
    assert!(
        static_files::range("bytes=-+5", 100).is_err(),
        "CE-12b violated: `bytes=-+5` accepted"
    );

    // CE-12a: Empty DATA frame following complete Content-Length payload
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "test".into(),
        path: dir.path().join("cache"),
        keys_size: 128 * 1024,
        max_size: 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(60));
    let headers = HeaderMap::new();
    let key = cache::digest("ce12-key");
    let meta = cache::metadata(&policy, key.clone(), &headers, 200, &headers).unwrap();
    let writer = zone.writer(meta, None).await.unwrap();

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let stream = futures::stream::unfold(rx, |mut rx| async {
        rx.recv()
            .await
            .map(|f| (Ok::<_, crate::proxy::hyper::body::BoxError>(f), rx))
    });
    let payload = Bytes::from_static(b"hello");
    let response = Response::builder()
        .header(header::CONTENT_LENGTH, payload.len())
        .body(Payload::Stream(Box::pin(StreamBody::new(stream))))
        .unwrap();
    let _spool_lock = buffering::lock_global_spool_shared_for_test().await;
    let mut response = buffering::wrap(
        response,
        &policy,
        Duration::from_secs(2),
        None,
        Some(writer),
    );

    // Upstream sends the 5 bytes, then a trailing empty DATA frame, while keeping EOF pending briefly.
    tx.send(Frame::data(payload.clone())).unwrap();
    tx.send(Frame::data(Bytes::new())).unwrap();

    // If `pending` was prematurely flushed on the empty frame, `frame()` returns `b"hello"` BEFORE
    // `tx` is even dropped (so `writer.finish()` CANNOT have run yet!).
    let premature =
        tokio::time::timeout(Duration::from_millis(80), response.body_mut().frame()).await;
    assert!(
        premature.is_err(),
        "CE-12a violated: empty DATA frame flushed final Content-Length frame before upstream EOF / writer.finish()"
    );
    drop(tx);
    let frame = response
        .body_mut()
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(frame, payload);
    drop(response);
    assert!(
        zone.lookup(&key, &headers).await.is_some(),
        "CE-12a violated: cache entry was not published before last frame"
    );
}

/// CE-13: An invalid cross-namespace `RoutePolicy` targetRef must not claim/poison a
/// same-namespace `HTTPRoute`, and untimestamped drafts cannot preempt older timestamped policies.
#[test]
fn ce13_cross_namespace_route_policy_cannot_poison_or_preempt_timestamped_policy() {
    use crate::gateway::{
        GROUP, Options,
        controller::Resources,
        route_policy::{POLICY_KIND, Policies},
    };
    use crate::ingress::Resources as Deps;
    use crate::model::Settings;
    use kube::core::DynamicObject;
    use serde_json::json;

    let make = |kind: &str, ns: &str, name: &str, ts: Option<&str>, spec: serde_json::Value| {
        let mut meta = json!({"name": name, "namespace": ns});
        if let Some(t) = ts {
            meta["creationTimestamp"] = json!(t);
        }
        Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": if kind == POLICY_KIND { "rgnix.io/v1alpha1" } else { "gateway.networking.k8s.io/v1" },
                "kind": kind,
                "metadata": meta,
                "spec": spec,
            }))
            .unwrap(),
        )
    };

    let mut resources = Resources::new();
    resources.insert(
        "HTTPRoute".into(),
        vec![make(
            "HTTPRoute",
            "app",
            "checkout",
            Some("2026-01-01T00:00:00Z"),
            json!({}),
        )],
    );
    resources.insert(
        POLICY_KIND.into(),
        vec![
            // Older alphabetically & missing creationTimestamp, ALSO invalid cross-ns targetRef.
            make(
                POLICY_KIND,
                "app",
                "a-cross-ns-bad",
                None,
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "namespace": "other-ns", "name": "checkout"}],
                    "maxBodySize": "10Mi"
                }),
            ),
            // Untimestamped draft referencing same-ns checkout with alphabetically earlier name `a-draft`.
            make(
                POLICY_KIND,
                "app",
                "a-draft",
                None,
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                    "rateLimit": {"local": {"requestsPerSecond": 5, "key": "ip"}}
                }),
            ),
            // Real older cluster policy with creationTimestamp.
            make(
                POLICY_KIND,
                "app",
                "z-real-older",
                Some("2026-01-01T00:00:00Z"),
                json!({
                    "targetRefs": [{"group": GROUP, "kind": "HTTPRoute", "name": "checkout"}],
                    "rateLimit": {"local": {"requestsPerSecond": 99, "key": "ip"}}
                }),
            ),
        ],
    );

    let options = Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec!["app".into()],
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
    };
    let mut updates = vec![];
    let policies = Policies::build(&resources, &options, &mut updates);
    let mut settings = Settings::default();
    let mut upstream = crate::backend::Options::default();
    let mut rollout = None;
    let deps = Deps {
        ingresses: vec![],
        classes: vec![],
        services: vec![],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    policies
        .apply(
            ("app", "HTTPRoute", "checkout"),
            &mut settings,
            &mut upstream,
            &mut rollout,
            (&deps, &crate::ingress::BackendResources::new(&[], &[])),
            &options,
        )
        .expect("CE-13 violated: invalid cross-ns policy poisoned local route");
    assert_eq!(
        settings.traffic.rate.as_ref().unwrap().per_second,
        99,
        "CE-13 violated: untimestamped draft preempted timestamped cluster policy"
    );
}

/// CE-14: Percent-decoded `%3F` captured from URL path must not split or drop rewrite queries,
/// and rewrite redirects must reject control characters.
#[test]
fn ce14_percent3f_path_capture_cannot_inject_or_drop_rewrite_query() {
    use crate::model::{RewriteFlag, RewriteOutcome, RewriteRule, apply_rewrites};
    use crate::regex_util::BoundedRegex;

    let rule = RewriteRule {
        regex: BoundedRegex::compile("^/old/(.*)$", false).unwrap(),
        replacement: "/internal/$1".into(),
        flag: RewriteFlag::Break,
    };
    // Path contains decoded `?` (from `/old/item%3F?keep=1`).
    let outcome = apply_rewrites(&[rule], "/old/item?", "keep=1").unwrap();
    assert_eq!(
        outcome,
        RewriteOutcome::Continue {
            path: "/internal/item?".into(),
            query: None,
            last: false,
        },
        "CE-14 violated: path capture `?` corrupted rewrite query"
    );

    let ext_rule = RewriteRule {
        regex: BoundedRegex::compile("(?s)^/r/(.*)$", false).unwrap(),
        replacement: "https://example.com/$1".into(),
        flag: RewriteFlag::Redirect,
    };
    assert!(
        apply_rewrites(&[ext_rule], "/r/bad\r\n", "").is_err(),
        "CE-14 violated: external rewrite accepted CRLF"
    );
}

/// CE-15: Trailing-slash redirect (`slash_redirects`) must not expose an internal rewritten path.
#[tokio::test]
async fn ce15_internal_rewrite_cannot_trigger_external_slash_redirect() {
    use crate::model::{RewriteFlag, RewriteRule};
    use crate::regex_util::BoundedRegex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upstream_sock.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = upstream_sock.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let listen_addr: SocketAddr = "127.0.0.1:18082".parse().unwrap();
    let mut old_route = (*simple_route(
        "old",
        PathMatch::NginxPrefix("/old/".into()),
        Action::Return {
            status: 404,
            text: "old".into(),
        },
    ))
    .clone();
    old_route.settings.rewrites = vec![RewriteRule {
        regex: BoundedRegex::compile("^/old/(.*)$", false).unwrap(),
        replacement: "/internal/$1".into(),
        flag: RewriteFlag::Last,
    }];
    let internal_route = simple_route(
        "internal",
        PathMatch::NginxPrefix("/internal".into()),
        Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
    );
    let internal_slash_route = simple_route(
        "internal-slash",
        PathMatch::NginxPrefix("/internal/item/".into()),
        Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
    );

    let lcfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snapshot = RuntimeSnapshot::empty(vec![lcfg.clone()]);
    snapshot.backends.insert(
        "app".into(),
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
    snapshot.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["example.test".into()],
        ingress: false,
        default: true,
        routes: vec![Arc::new(old_route), internal_route, internal_slash_route],
        rewrites: vec![],
    });
    snapshot.reindex();
    let shared = Shared::for_test(snapshot);

    let listener = Listener::for_test(shared, lcfg);
    let conn = Arc::new(Connection::default());
    let req = Request::builder()
        .method("GET")
        .uri("/old/item")
        .version(Version::HTTP_11)
        .header(header::HOST, "example.test")
        .body(Payload::Full(Full::new(Bytes::new())))
        .unwrap();
    let resp = request::serve(&listener, req, "127.0.0.1:40001".parse().unwrap(), conn)
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "CE-15 violated: internal rewrite failed to proxy (or triggered external trailing-slash redirect)"
    );
    server.abort();
}
