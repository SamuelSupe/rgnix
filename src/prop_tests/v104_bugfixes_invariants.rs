//! Property-based tests encoding every bug discovered and fixed in the v1.0.4
//! deep security, correctness, and invariant audit (Bugs A1–A20).

use super::{Rng, Shrink, cases, forall};
use crate::{
    backend::Backend,
    cache::ZoneConfig,
    config, diagnostics,
    fleet::State as FleetState,
    gateway::{
        build as gateway_build, controller,
        routes::{Entry, ListenerRoutes, Routing},
        spec::Match,
    },
    identity::{AccessRule, IdentityPolicy, canonical_ip},
    ingress::{self, preview_build_for_test},
    logging::access::Policy as AccessLogPolicy,
    model::{
        Action, Endpoint, Listener as ListenerConfig, PathMatch, Route, RuntimeSnapshot,
        VirtualHost,
    },
    proxy::hyper::{Listener, body::Payload, io::Connection, plain, request},
    rollout::{Policy as RolloutPolicy, Rollouts, Samples},
    runtime::Shared,
    script::{
        Compiler, RequestData, RequestHeaders, artifact::ArtifactPolicy, fast::FastRequestPlan,
        validate_rewrite_uri,
    },
    security::External,
    tls_policy::{CryptoCapabilities, KxGroup, PqcMode, TlsPolicy},
    traffic::{Concurrency, ExternalRateLimit, FailureMode, Key, Limiter, Policy, Rate},
    xdp,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use k8s_openapi::{
    api::{
        core::v1::{Service, ServicePort, ServiceSpec},
        networking::v1::{
            HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressClass,
            IngressClassSpec, IngressRule, IngressServiceBackend, IngressSpec, ServiceBackendPort,
        },
    },
    apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time},
    chrono::{DateTime, Utc},
};
use kube::core::DynamicObject;
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::net::TcpListener;
use wasm_encoder::{
    CodeSection, CustomSection, ExportKind, ExportSection, Function, FunctionSection,
    Instruction as I, Module as WasmModule, TypeSection, ValType,
};

fn dyn_obj(val: serde_json::Value) -> Arc<DynamicObject> {
    Arc::new(serde_json::from_value::<DynamicObject>(val).unwrap())
}

fn base_gw_options() -> controller::Options {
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

fn mk_route(id: &str, matcher: PathMatch, action: Action) -> Route {
    Route {
        id: id.into(),
        metrics: OnceLock::new(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher,
        action,
        settings: Default::default(),
        script: None,
        plugin_config: None,
        allowed_backends: BTreeMap::new(),
    }
}

fn mk_backend(host_header: &str, addr: SocketAddr) -> Arc<Backend> {
    Arc::new(Backend::new(
        vec![Endpoint {
            address: addr,
            weight: 1,
        }],
        false,
        host_header.into(),
        host_header.into(),
    ))
}

fn minimal_v2_plugin(salt: i32) -> Vec<u8> {
    let mut m = WasmModule::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    m.section(&types);
    let mut funcs = FunctionSection::new();
    funcs.function(0);
    m.section(&funcs);
    let mut exports = ExportSection::new();
    exports.export("on_request", ExportKind::Func, 0);
    m.section(&exports);
    let mut code = CodeSection::new();
    let mut f = Function::new([]);
    f.instruction(&I::I32Const(0));
    f.instruction(&I::End);
    code.function(&f);
    m.section(&code);
    m.section(&CustomSection {
        name: std::borrow::Cow::Borrowed("rgnix.abi"),
        data: std::borrow::Cow::Borrowed(b"2"),
    });
    let salt_bytes = salt.to_le_bytes();
    m.section(&CustomSection {
        name: std::borrow::Cow::Borrowed("test.salt"),
        data: std::borrow::Cow::Borrowed(&salt_bytes),
    });
    m.finish()
}

// ---------------------------------------------------------------------------
// Bug A1: Sharded traffic::Limiter AB-BA deadlock under capacity saturation
// ---------------------------------------------------------------------------

#[test]
fn prop_a01_sharded_limiter_no_deadlock_under_capacity_saturation() {
    let mut rng = Rng::from_env(0xa001);
    for _ in 0..8 {
        let cap = rng.range_usize(8, 32);
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(cap);
        let policy = Arc::new(Policy {
            rate: Some(Rate {
                key: Key::Ip,
                per_second: 100,
                burst: 5,
                scope: crate::traffic::RateScope::Local,
            }),
            concurrency: Some(Concurrency {
                key: Key::Ip,
                limit: 4,
            }),
            external_rate: None,
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let workers = 8usize;
        for tid in 0..workers {
            let limiter = limiter.clone();
            let policy = policy.clone();
            let tx = tx.clone();
            let seed = rng.next_u64();
            std::thread::spawn(move || {
                let mut trng = Rng { state: seed };
                let claims = BTreeMap::new();
                for step in 0..120 {
                    let ip = format!(
                        "10.{}.{}.{}",
                        tid,
                        trng.next_usize(4),
                        (step + trng.next_usize(64)) % 250
                    );
                    let req = RequestData {
                        remote_addr: ip,
                        ..Default::default()
                    };
                    let _ = limiter.acquire("r1", &policy, &req, &claims);
                }
                let _ = tx.send(tid);
            });
        }
        drop(tx);
        for _ in 0..workers {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("Bug A1 regression: Limiter::acquire deadlocked under capacity saturation");
        }
        let (buckets, _) = limiter.observation();
        assert!(
            buckets <= cap,
            "Bug A1 invariant violated: buckets {buckets} > capacity {cap}"
        );
    }
}

// ---------------------------------------------------------------------------
// Bug A2: Cross-tenant cache poisoning when default key omits client Host
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prop_a02_gateway_and_ingress_default_cache_key_isolates_hosts() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let host = req
                        .headers()
                        .get(http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("missing")
                        .to_owned();
                    let body = format!("tenant={host}");
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("cache-control", "public, max-age=60")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let listen_addr: SocketAddr = "127.0.0.1:18082".parse().unwrap();
    let mut backends = BTreeMap::new();
    backends.insert(
        "app/svc:80".into(),
        mk_backend("svc.app.svc:80", origin_addr),
    );
    let mut route = mk_route(
        "ingress-cache",
        PathMatch::NginxPrefix("/".into()),
        Action::Proxy {
            backend: "app/svc:80".into(),
            uri: None,
        },
    );
    // Ingress preserves client Host via proxy_set_header Host $host
    route
        .settings
        .request_headers
        .push(("host".into(), "$host".into()));
    route.settings.proxy.cache = Some("controller".into());
    route.settings.proxy.zone = Some(ZoneConfig {
        name: "controller".into(),
        path: dir.path().to_path_buf(),
        keys_size: 2 * 1024 * 1024,
        max_size: 4 * 1024 * 1024,
        inactive: Duration::from_secs(60),
        levels: vec![1, 2],
    });
    route
        .settings
        .proxy
        .valid
        .insert(200, Duration::from_secs(60));
    let route = Arc::new(route);

    let listener_cfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends = backends;
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["*.saas.test".into()],
        default: false,
        ingress: true,
        routes: vec![route],
        rewrites: vec![],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared, listener_cfg);
    let peer: SocketAddr = "127.0.0.1:45000".parse().unwrap();

    let mut rng = Rng::from_env(0xa002);
    let tenants: Vec<String> = (0..12)
        .map(|i| format!("t{}-{}.saas.test", i, rng.next_usize(1000)))
        .collect();
    for round in 0..2 {
        for host in &tenants {
            let req = Request::builder()
                .method("GET")
                .uri("/config")
                .header(http::header::HOST, host.as_str())
                .body(Payload::Full(Full::new(Bytes::new())))
                .unwrap();
            let resp = request::serve(&listener, req, peer, Arc::new(Connection::default()))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = std::str::from_utf8(&bytes).unwrap();
            assert_eq!(
                text,
                format!("tenant={host}"),
                "Bug A2 cross-tenant cache leak on round {round} for {host}: got {text}"
            );
        }
    }
    origin_task.abort();
}

// ---------------------------------------------------------------------------
// Bug A3: Hot-reloading ssl-pqc / ssl-groups must succeed in Shared::publish
// ---------------------------------------------------------------------------

#[test]
fn prop_a03_pqc_tls_policy_hot_reload_publishes_without_restart() {
    let addr: SocketAddr = "127.0.0.1:18443".parse().unwrap();
    let base_listener = ListenerConfig {
        address: addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: TlsPolicy::default(),
    };
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![base_listener.clone()]));
    let caps = CryptoCapabilities::detect();
    let classical = Some(vec![KxGroup::X25519, KxGroup::SecP256r1]);
    for (pqc, groups) in [
        (PqcMode::Disabled, None),
        (
            PqcMode::Preferred,
            Some(vec![KxGroup::X25519MLKEM768, KxGroup::X25519]),
        ),
        (PqcMode::Required, None),
        (PqcMode::Preferred, classical.clone()),
        (PqcMode::Disabled, classical),
        (PqcMode::Preferred, None),
    ] {
        let policy = TlsPolicy {
            pqc,
            groups,
            ..Default::default()
        };
        let mut next = base_listener.clone();
        next.tls_policy = policy.clone();
        let next_snap = RuntimeSnapshot::empty(vec![next]);
        let before = shared.snapshot.load_full();
        let diff = diagnostics::preflight::diff(&before, &next_snap);
        assert_eq!(
            diff["restart_required"],
            json!(false),
            "Bug A3: preflight falsely flagged restart_required for tls_policy change"
        );
        // Strict mode needs every configured group. Preferred mode can fall back
        // to classical groups on older OpenSSL builds.
        let result = shared.publish(next_snap);
        if pqc == PqcMode::Required
            && policy
                .effective_groups()
                .iter()
                .any(|&g| !caps.supports_openssl_group(g))
        {
            assert!(result.is_err());
            assert!(Arc::ptr_eq(&before, &shared.snapshot.load_full()));
        } else {
            result.expect("supported TLS policy must reload without restarting");
            assert_eq!(shared.snapshot.load().listeners[0].tls_policy, policy);
        }
    }

    // Changing actual binding (http2/port/tls) must still require restart.
    let mut changed_binding = base_listener;
    changed_binding.http2 = false;
    let err_snap = RuntimeSnapshot::empty(vec![changed_binding]);
    assert!(shared.publish(err_snap).is_err());
}

// ---------------------------------------------------------------------------
// Bug A4: Wasmtime pool reuse eviction never poisons negative cache
// ---------------------------------------------------------------------------

#[test]
fn prop_a04_wasm_pool_reuse_eviction_never_poisons_negative_cache() {
    let compiler = Compiler::for_runtime(4).unwrap();
    let first = compiler.from_bytes(&minimal_v2_plugin(0), true).unwrap();
    assert!(first.has_reuse_template());

    // Fill reuse shards with idle instances up to pool capacity.
    let mut rng = Rng::from_env(0xa004);
    for _ in 0..16 {
        let _ = first
            .eval_request_fast(Arc::new(RequestData::default()), None)
            .unwrap();
    }

    // Compiling new distinct valid v2 plugins must evict idle reusable instances and succeed.
    for i in 1..=cases(12) {
        let code = (i as i32) + (rng.next_usize(100) as i32);
        let bytes = minimal_v2_plugin(code);
        let compiled = compiler
            .from_bytes(&bytes, true)
            .expect("Bug A4: valid plugin rejected due to idle reuse_shards pool exhaustion");
        let _ = compiled
            .eval_request_fast(Arc::new(RequestData::default()), None)
            .unwrap();
    }
}

// ---------------------------------------------------------------------------
// Bug A5: Connection: <vary-header> cannot poison Vary cache variants
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prop_a05_connection_header_cannot_poison_vary_cache() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let origin_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let lang = req
                        .headers()
                        .get("accept-language")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("default")
                        .to_owned();
                    let tier = req
                        .headers()
                        .get("x-tier")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("free")
                        .to_owned();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(200)
                            .header("cache-control", "public, max-age=60")
                            .header("vary", "accept-language, x-tier")
                            .body(Full::new(Bytes::from(format!("lang={lang};tier={tier}"))))
                            .unwrap(),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let listen_addr: SocketAddr = "127.0.0.1:18085".parse().unwrap();
    let mut backends = BTreeMap::new();
    backends.insert("app".into(), mk_backend("app.internal", origin_addr));
    let mut route = mk_route(
        "vary-cache",
        PathMatch::NginxPrefix("/".into()),
        Action::Proxy {
            backend: "app".into(),
            uri: None,
        },
    );
    route.settings.proxy.cache = Some("z".into());
    route.settings.proxy.zone = Some(ZoneConfig {
        name: "z".into(),
        path: dir.path().to_path_buf(),
        keys_size: 2 * 1024 * 1024,
        max_size: 4 * 1024 * 1024,
        inactive: Duration::from_secs(60),
        levels: vec![1, 2],
    });
    route
        .settings
        .proxy
        .valid
        .insert(200, Duration::from_secs(60));
    let listener_cfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends = backends;
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["vary.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(route)],
        rewrites: vec![],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared, listener_cfg);
    let peer: SocketAddr = "127.0.0.1:45005".parse().unwrap();

    for (hdr, val, expected) in [
        ("accept-language", "fr", "lang=fr;tier=free"),
        ("x-tier", "pro", "lang=default;tier=pro"),
    ] {
        // Attacker attempts to poison cache by nominating the Vary header in Connection.
        let attack = Request::builder()
            .method("GET")
            .uri("/item")
            .header(http::header::HOST, "vary.test")
            .header(http::header::CONNECTION, hdr)
            .header(hdr, val)
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        let _ = request::serve(&listener, attack, peer, Arc::new(Connection::default()))
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();

        // Legitimate victim sends the same header cleanly without Connection nomination.
        let victim = Request::builder()
            .method("GET")
            .uri("/item")
            .header(http::header::HOST, "vary.test")
            .header(hdr, val)
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        let body = request::serve(&listener, victim, peer, Arc::new(Connection::default()))
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            expected,
            "Bug A5: Connection: {hdr} poisoned Vary cache variant!"
        );
    }
    origin_task.abort();
}

// ---------------------------------------------------------------------------
// Bug A6: IPv4-mapped IPv6 canonical equivalence in IdentityPolicy
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct IpPairCase {
    v4: Ipv4Addr,
    trusted_v4: Ipv4Addr,
    denied_v4: Ipv4Addr,
    recursive: bool,
}
impl Shrink for IpPairCase {}

#[test]
fn prop_a06_ipv4_mapped_ipv6_canonical_equivalence() {
    forall(
        "a06_ipv4_mapped_ipv6_equivalence",
        cases(256),
        |rng| IpPairCase {
            v4: Ipv4Addr::new(203, 0, 113, rng.range_u64(1, 254) as u8),
            trusted_v4: Ipv4Addr::new(10, 0, 0, rng.range_u64(1, 10) as u8),
            denied_v4: Ipv4Addr::new(203, 0, 113, rng.range_u64(1, 254) as u8),
            recursive: rng.bool(),
        },
        |c| {
            let policy = IdentityPolicy {
                header: "x-forwarded-for".into(),
                trusted: vec![ipnet::IpNet::from(IpAddr::V4(c.trusted_v4))],
                recursive: c.recursive,
                access: vec![
                    AccessRule {
                        network: Some(ipnet::IpNet::from(IpAddr::V4(c.denied_v4))),
                        allow: false,
                    },
                    AccessRule {
                        network: None,
                        allow: true,
                    },
                ],
            };
            let ip4 = IpAddr::V4(c.v4);
            let ip6_mapped = IpAddr::V6(c.v4.to_ipv6_mapped());
            if policy.allows(ip4) != policy.allows(ip6_mapped) {
                return Err(format!("allows mismatch for {ip4} vs {ip6_mapped}"));
            }
            let trust4 = IpAddr::V4(c.trusted_v4);
            let trust6 = IpAddr::V6(c.trusted_v4.to_ipv6_mapped());
            if policy.trusts(trust4) != policy.trusts(trust6) {
                return Err("trusts mismatch for IPv4 vs IPv4-mapped IPv6".into());
            }
            let mut h_v4 = HeaderMap::new();
            h_v4.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&ip4.to_string()).unwrap(),
            );
            h_v4.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            let mut h_v6 = HeaderMap::new();
            h_v6.insert(
                "x-forwarded-for",
                HeaderValue::from_str(&ip6_mapped.to_string()).unwrap(),
            );
            h_v6.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            let r1 = policy.resolve(trust4, &h_v4, None);
            let r2 = policy.resolve(trust6, &h_v6, None);
            if r1 != r2 || r1 != canonical_ip(ip4) {
                return Err(format!("resolve mismatch: {r1} vs {r2}"));
            }
            if policy.scheme(trust4, &h_v4, false) != policy.scheme(trust6, &h_v6, false) {
                return Err("scheme mismatch for IPv4 vs IPv4-mapped IPv6".into());
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Bug A7: External Auth duplicate Authorization + RequestHeaders multi-value preservation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prop_a07_external_auth_dup_authorization_and_multi_headers() {
    // 7a: Duplicate Authorization must be rejected with 400 before calling upstream auth.
    let ext = External {
        url: "http://127.0.0.1:9/check".into(),
        endpoints: vec![],
        pool: None,
        timeout: Duration::from_secs(1),
        response_headers: vec!["x-user".into()],
        ..Default::default()
    };
    let client = crate::http_client::Client::new();
    let mut rng = Rng::from_env(0xa007);
    for _ in 0..32 {
        let mut hm = HeaderMap::new();
        hm.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer fake-{}", rng.next_usize(1000))).unwrap(),
        );
        hm.append(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer real-{}", rng.next_usize(1000))).unwrap(),
        );
        let req = RequestData {
            method: "GET".into(),
            host: "app.test".into(),
            path: "/secret".into(),
            headers: RequestHeaders::from_http(&hm),
            ..Default::default()
        };
        let res = ext.authorize(&client, &req, "/secret", None, None).await;
        assert_eq!(
            res,
            Err(400),
            "Bug A7a: duplicate Authorization must fail closed with 400"
        );
    }

    // 7b: RequestHeaders::insert and ::remove must preserve multi-value Cookie & Cache-Control.
    for _ in 0..cases(128) {
        let mut hm = HeaderMap::new();
        let c1 = format!("a={}", rng.next_usize(999));
        let c2 = format!("session={}", rng.next_usize(999));
        hm.append(http::header::COOKIE, HeaderValue::from_str(&c1).unwrap());
        hm.append(http::header::COOKIE, HeaderValue::from_str(&c2).unwrap());
        hm.append(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-transform"),
        );
        hm.append(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=0"),
        );

        let mut rh = if rng.bool() {
            RequestHeaders::from_gateway(&hm)
        } else {
            RequestHeaders::from_http(&hm)
        };
        rh.remove("x-user");
        rh.insert("x-injected".into(), "ok".into());
        let cookies: Vec<&str> = rh.iter_all("cookie").collect();
        assert_eq!(
            cookies,
            vec![c1.as_str(), c2.as_str()],
            "Bug A7b: remove/insert dropped split H2 Cookie headers"
        );
        let cc_count = rh
            .http_headers()
            .get_all(http::header::CACHE_CONTROL)
            .iter()
            .count();
        assert_eq!(
            cc_count, 2,
            "Bug A7b: remove/insert collapsed multi-value Cache-Control headers"
        );
        assert_eq!(rh.get("x-injected"), Some("ok"));
    }
}

// ---------------------------------------------------------------------------
// Bug A8: Standalone RLS preserves key headers & applies RLS header edits
// ---------------------------------------------------------------------------

#[test]
fn prop_a08_standalone_rls_preserves_key_headers() {
    let mut rng = Rng::from_env(0xa008);
    let hdr_names = ["x-tenant", "x-api-key", "x-custom-id", "x-org"];
    let listen_addr: SocketAddr = "127.0.0.1:18088".parse().unwrap();
    for _ in 0..cases(32) {
        let name = *rng.pick(&hdr_names);
        let key = if rng.bool() {
            Key::Header(name.into())
        } else {
            Key::Cookie("sid".into())
        };
        let expected_hdr: HeaderName = match &key {
            Key::Header(h) => h.parse().unwrap(),
            Key::Cookie(_) => http::header::COOKIE,
            _ => unreachable!(),
        };
        let mut route = mk_route(
            "rls-route",
            PathMatch::NginxPrefix("/".into()),
            Action::Proxy {
                backend: "up".into(),
                uri: None,
            },
        );
        route.settings.traffic.external_rate = Some(ExternalRateLimit {
            endpoint: "http://127.0.0.1:9001".into(),
            domain: "api".into(),
            key,
            descriptor_key: "tenant".into(),
            timeout: Duration::from_millis(50),
            failure: FailureMode::Open,
            headers_passthrough: true,
            ca_pem: None,
        });
        let mut snap = RuntimeSnapshot::empty(vec![ListenerConfig {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snap.backends.insert(
            "up".into(),
            mk_backend("up", "127.0.0.1:9999".parse().unwrap()),
        );
        snap.hosts.push(VirtualHost {
            listener: listen_addr,
            names: vec!["rls.test".into()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(route)],
            rewrites: vec![],
        });
        let shared = Shared::for_test(snap);
        let live = shared.snapshot.load();
        if let Some(allowed) = live.hyper.as_ref().unwrap().original_headers_for_test(0) {
            assert!(
                allowed.contains(&expected_hdr),
                "Bug A8: original_headers dropped external_rate key header {expected_hdr}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Bug A9: ArtifactPolicy::validate_url blocks path traversal & backslash bypass
// ---------------------------------------------------------------------------

#[test]
fn prop_a09_artifact_url_blocks_path_traversal_and_backslashes() {
    let mut rng = Rng::from_env(0xa009);
    let policy = ArtifactPolicy {
        allowed_registries: vec![
            "oci://ghcr.io/trusted-org/".into(),
            "https://artifacts.internal/trusted-org/".into(),
        ],
        allowed_hosts: vec![],
        ..Default::default()
    };
    let attacks = [
        "oci://ghcr.io/trusted-org/../evil-org/pwn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://ghcr.io/trusted-org/sub/../../evil-org/pwn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://ghcr.io/trusted-org/./../evil-org/pwn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://ghcr.io/trusted-org\\..\\evil-org/pwn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "oci://ghcr.io/trusted-org/%2e%2e/evil-org/pwn@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "https://artifacts.internal/trusted-org/../other-tenant/evil.wasm",
        "https://artifacts.internal/trusted-org/%2E%2E/other-tenant/evil.wasm",
        "https://artifacts.internal/trusted-org/%2f../evil.wasm",
        "https://artifacts.internal/trusted-org/%5c../evil.wasm",
    ];
    for attack in attacks {
        assert!(
            policy.validate_url(attack).is_err(),
            "Bug A9: traversal URL bypassed allowed_registries: {attack}"
        );
    }
    for i in 0..cases(64) {
        let name = format!("plugin-{}-{}", i, rng.next_usize(10000));
        let oci = format!("oci://ghcr.io/trusted-org/{name}@sha256:{}", "a".repeat(64));
        assert!(policy.validate_url(&oci).is_ok());
        let https = format!("https://artifacts.internal/trusted-org/{name}.wasm");
        assert!(policy.validate_url(&https).is_ok());
    }
}

// ---------------------------------------------------------------------------
// Bug A10: FastRequestPlan never silently drops set_path/set_query on bad query
// ---------------------------------------------------------------------------

#[test]
fn prop_a10_fast_request_plan_rejects_invalid_query_without_silent_drop() {
    let source = r#"
function on_request()
  req.set_path("/sandboxed")
  req.set_query("user=" .. req.header("x-user"))
  return route.pass()
end
"#;
    let plan = FastRequestPlan::compile(source).expect("plan should compile");
    let mut rng = Rng::from_env(0xa010);
    let bad_chars = [' ', '\t', '<', '>', '"', '\\', '{', '}', '|', '^', '`'];
    for _ in 0..cases(64) {
        let bad = *rng.pick(&bad_chars);
        let val = format!("alice{bad}bob");
        assert!(validate_rewrite_uri(&format!("user={val}"), false).is_err());
        let mut req = Request::builder()
            .method("GET")
            .uri("/admin/delete")
            .header("host", "app.test")
            .header("x-user", val.as_str())
            .body(())
            .unwrap();
        let res = plan.eval_request(&mut req);
        assert!(
            res.is_err(),
            "Bug A10: FastRequestPlan must error on invalid query instead of leaving /admin/delete"
        );
    }

    let mut good = Request::builder()
        .method("GET")
        .uri("/admin/delete")
        .header("host", "app.test")
        .header("x-user", "alice_123")
        .body(())
        .unwrap();
    plan.eval_request(&mut good).unwrap();
    assert_eq!(good.uri().to_string(), "/sandboxed?user=alice_123");
}

// ---------------------------------------------------------------------------
// Bug A11: Duplicate invalid Gateway listener must not blackhole accepted listener
// ---------------------------------------------------------------------------

#[test]
fn prop_a11_duplicate_invalid_gateway_listener_preserves_accepted_routes() {
    let options = base_gw_options();
    let listen: SocketAddr = "127.0.0.1:80".parse().unwrap();
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![ListenerConfig {
        address: listen,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]));
    let mut rng = Rng::from_env(0xa011);
    for i in 0..cases(16) {
        let host = format!("app{i}-{}.example.com", rng.next_usize(1000));
        let mut resources = controller::Resources::default();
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
                "metadata": {"namespace": "edge", "name": "edge"},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [
                        {"name": "http-ok", "protocol": "HTTP", "port": 80, "hostname": host, "allowedRoutes": {"namespaces": {"from": "All"}}},
                        {"name": "http-dup", "protocol": "HTTP", "port": 80, "hostname": host, "allowedRoutes": {"namespaces": {"from": "All"}}}
                    ]
                }
            }))],
        );
        resources.insert(
            "Service".into(),
            vec![dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"namespace": "app", "name": "api"},
                "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
            }))],
        );
        resources.insert(
            "EndpointSlice".into(),
            vec![dyn_obj(json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {"namespace": "app", "name": "api-1", "labels": {"kubernetes.io/service-name": "api"}},
                "addressType": "IPv4",
                "endpoints": [{"addresses": ["10.0.0.1"], "conditions": {"ready": true}}],
                "ports": [{"port": 8080}]
            }))],
        );
        resources.insert(
            "HTTPRoute".into(),
            vec![dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"namespace": "app", "name": "r1", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"namespace": "edge", "name": "edge", "sectionName": "http-ok"}],
                    "hostnames": [host],
                    "rules": [{"matches": [{"path": {"type": "PathPrefix", "value": "/api"}}], "backendRefs": [{"name": "api", "port": 80}]}]
                }
            }))],
        );
        let (built, _) = gateway_build::build(&resources, &options, &shared, Default::default());
        let mut snap = built.snapshot;
        snap.reindex();
        let req = RequestData {
            method: "GET".into(),
            host: host.clone(),
            path: "/api/test".into(),
            ..Default::default()
        };
        assert!(
            snap.gateway.as_ref().unwrap().route(listen, &req).is_some(),
            "Bug A11: duplicate invalid listener blackholed accepted listener for {host}"
        );
    }
}

// ---------------------------------------------------------------------------
// Bug A12: Gateway Entry::order chronological & draft-isolated across subsec/TZ
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct TsPair(Option<(i64, u32)>, Option<(i64, u32)>);
impl Shrink for TsPair {}

#[test]
fn prop_a12_gateway_entry_order_isomorphic_to_chronological_and_draft_isolation() {
    forall(
        "a12_canonical_timestamp_order",
        cases(512),
        |rng| {
            let gen_ts = |r: &mut Rng| {
                if r.chance(1, 5) {
                    None
                } else {
                    let secs = r.range_u64(1_700_000_000, 1_700_000_010) as i64;
                    let nanos = if r.bool() {
                        0
                    } else {
                        r.range_u64(1, 999_999_999) as u32
                    };
                    Some((secs, nanos))
                }
            };
            TsPair(gen_ts(rng), gen_ts(rng))
        },
        |TsPair(a, b)| {
            let to_time = |p: Option<(i64, u32)>| {
                p.map(|(s, n)| Time(DateTime::<Utc>::from_timestamp(s, n).unwrap()))
            };
            let ta = to_time(*a);
            let tb = to_time(*b);
            let ka = gateway_build::canonical_timestamp_order(ta.clone());
            let kb = gateway_build::canonical_timestamp_order(tb.clone());
            let expected = (ta.is_none(), ta).cmp(&(tb.is_none(), tb));
            if ka.cmp(&kb) != expected {
                return Err(format!(
                    "order mismatch: ({a:?}, {b:?}) -> {ka:?} vs {kb:?}, expected {expected:?}"
                ));
            }
            Ok(())
        },
    );
}

// ---------------------------------------------------------------------------
// Bug A13: Ingress draft non-preemption (CE-20) & mirror-quota TLS policy atomicity
// ---------------------------------------------------------------------------

#[test]
fn prop_a13_ingress_draft_non_preemption_and_quota_atomicity() {
    let class = Arc::new(IngressClass {
        metadata: ObjectMeta {
            name: Some("rgnix".into()),
            ..Default::default()
        },
        spec: Some(IngressClassSpec {
            controller: Some("rgnix.io/ingress-controller".into()),
            ..Default::default()
        }),
    });
    let svc = Arc::new(Service {
        metadata: ObjectMeta {
            name: Some("api".into()),
            namespace: Some("app".into()),
            ..Default::default()
        },
        spec: Some(ServiceSpec {
            ports: Some(vec![ServicePort {
                port: 80,
                ..Default::default()
            }]),
            ..Default::default()
        }),
        ..Default::default()
    });
    let mk_ing = |name: &str, ts: Option<&str>, pqc: &str, mirror: Option<&str>| {
        let mut ann = BTreeMap::new();
        ann.insert("rgnix.io/ssl-pqc".into(), pqc.into());
        if let Some(m) = mirror {
            ann.insert("rgnix.io/mirror-service".into(), m.into());
        }
        Arc::new(Ingress {
            metadata: ObjectMeta {
                name: Some(name.into()),
                namespace: Some("app".into()),
                uid: Some(format!("uid-{name}")),
                creation_timestamp: ts
                    .map(|s| Time(DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc))),
                annotations: Some(ann),
                ..Default::default()
            },
            spec: Some(IngressSpec {
                ingress_class_name: Some("rgnix".into()),
                rules: Some(vec![IngressRule {
                    host: Some("api.example.com".into()),
                    http: Some(HTTPIngressRuleValue {
                        paths: vec![HTTPIngressPath {
                            path: Some("/".into()),
                            path_type: "Prefix".into(),
                            backend: IngressBackend {
                                service: Some(IngressServiceBackend {
                                    name: "api".into(),
                                    port: Some(ServiceBackendPort {
                                        number: Some(80),
                                        ..Default::default()
                                    }),
                                }),
                                ..Default::default()
                            },
                        }],
                    }),
                }]),
                ..Default::default()
            }),
            ..Default::default()
        })
    };
    let listeners = vec![
        ListenerConfig {
            address: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        },
        ListenerConfig {
            address: "127.0.0.1:8443".parse().unwrap(),
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        },
    ];
    let opts = ingress::Options {
        class: "rgnix".into(),
        namespaces: vec!["app".into()],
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

    // Part 1: Untimestamped draft must not preempt established Ingress.
    let shared1 = Shared::for_test(RuntimeSnapshot::empty(listeners.clone()));
    let established = mk_ing("z-prod", Some("2026-01-01T00:00:00Z"), "required", None);
    let draft = mk_ing("a-draft", None, "disabled", None);
    let res = ingress::Resources {
        classes: vec![class.clone()],
        ingresses: vec![draft, established],
        services: vec![svc.clone()],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    let (snap, _) = preview_build_for_test(&shared1, &opts, res).unwrap();
    let https = snap.listeners.iter().find(|l| l.tls).unwrap();
    assert_eq!(
        https.tls_policy.pqc,
        PqcMode::Required,
        "Bug A13a: untimestamped draft preempted established Ingress listener tls_policy"
    );

    // Part 2: Quota-rejected mirroring Ingress must not poison listener_tls_policy.
    let shared2 = Shared::for_test(RuntimeSnapshot::empty(listeners));
    let mut quotas = BTreeMap::new();
    quotas.insert(
        "app".into(),
        crate::tenancy::Quota {
            allow_mirroring: false,
            ..Default::default()
        },
    );
    shared2
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: Default::default(),
            tenant_policy: Some(crate::tenancy::Policy {
                profile: Default::default(),
                default: None,
                namespaces: quotas,
                domains: None,
                mirror_policy: None,
            }),
            digest: "test".into(),
            metrics: Default::default(),
        }));
    let rejected_mirror = mk_ing(
        "a-mirror",
        Some("2025-01-01T00:00:00Z"),
        "disabled",
        Some("api:80"),
    );
    let valid_pqc = mk_ing("b-valid", Some("2026-01-01T00:00:00Z"), "required", None);
    let res2 = ingress::Resources {
        classes: vec![class],
        ingresses: vec![rejected_mirror, valid_pqc],
        services: vec![svc],
        slices: vec![],
        secrets: vec![],
        maps: vec![],
    };
    let (snap2, diags2) = preview_build_for_test(&shared2, &opts, res2).unwrap();
    let https2 = snap2.listeners.iter().find(|l| l.tls).unwrap();
    // In multi-tenant mode (tenant_policy active), neither the quota-rejected Ingress nor
    // any tenant Ingress may override the shared cluster-wide listener TLS/PQC policy.
    assert_eq!(
        https2.tls_policy.pqc,
        PqcMode::Preferred,
        "Bug A13b / C1: tenant Ingress must not override cluster-wide HTTPS listener tls_policy"
    );
    assert!(
        diags2.iter().any(|(r, _)| *r == "InvalidTLSPolicy"),
        "expected InvalidTLSPolicy diagnostic for multi-tenant ssl-pqc override, got {diags2:?}"
    );
}

// ---------------------------------------------------------------------------
// Bug A14: BackendTLSPolicy cross-ns non-poisoning & non-UTF-8 Secret CA status
// ---------------------------------------------------------------------------

#[test]
fn prop_a14_backend_tls_policy_cross_ns_isolation_and_non_utf8_ca_status() {
    let options = base_gw_options();
    let mut resources = controller::Resources::default();
    resources.insert(
        "Service".into(),
        vec![dyn_obj(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": "app", "name": "api"},
            "spec": {"ports": [{"name": "https", "port": 443}]}
        }))],
    );
    let mut builder = openssl::x509::X509Builder::new().unwrap();
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&openssl::asn1::Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let pem = builder.build().to_pem().unwrap();
    let good_b64 = openssl::base64::encode_block(&pem);
    let bad_b64 = openssl::base64::encode_block(&[0x30u8, 0x82, 0xff, 0xfe]);
    resources.insert(
        "Secret".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"namespace": "app", "name": "good-ca"},
                "data": {"ca.crt": good_b64}
            })),
            dyn_obj(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"namespace": "app", "name": "bad-ca"},
                "data": {"ca.crt": bad_b64}
            })),
        ],
    );
    resources.insert(
        "BackendTLSPolicy".into(),
        vec![
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"namespace": "app", "name": "a-cross-ns", "creationTimestamp": "2025-01-01T00:00:00Z"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "namespace": "other", "name": "api"}],
                    "validation": {"hostname": "api.other.svc", "caCertificateRefs": [{"group": "", "kind": "Secret", "name": "good-ca"}]}
                }
            })),
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"namespace": "app", "name": "b-good-local", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                    "validation": {"hostname": "api.app.svc", "caCertificateRefs": [{"group": "", "kind": "Secret", "name": "good-ca"}]}
                }
            })),
            dyn_obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "BackendTLSPolicy",
                "metadata": {"namespace": "app", "name": "c-bad-utf8", "creationTimestamp": "2026-02-01T00:00:00Z"},
                "spec": {
                    "targetRefs": [{"group": "", "kind": "Service", "name": "api", "sectionName": "https"}],
                    "validation": {"hostname": "api.app.svc", "caCertificateRefs": [{"group": "", "kind": "Secret", "name": "bad-ca"}]}
                }
            })),
        ],
    );
    let mut updates = Vec::new();
    let policies = crate::gateway::tls_policy::Policies::build(&resources, &options, &mut updates);
    let mut backend = Backend::new(vec![], false, "api".into(), "api".into());
    assert!(
        policies.apply("app", "api", None, &mut backend).unwrap(),
        "Bug A14a: cross-namespace BackendTLSPolicy poisoned local Service target"
    );
    let bad_update = updates
        .iter()
        .find(|u| u.object.metadata.name.as_deref() == Some("c-bad-utf8"))
        .expect("status update for c-bad-utf8");
    let conds = bad_update.status["ancestors"][0]["conditions"]
        .as_array()
        .unwrap();
    let resolved = conds.iter().find(|c| c["type"] == "ResolvedRefs").unwrap();
    assert_eq!(
        resolved["status"], "False",
        "Bug A14b: non-UTF-8 ca.crt falsely reported ResolvedRefs=True"
    );
    assert_eq!(resolved["reason"], "InvalidCACertificateRef");
}

// ---------------------------------------------------------------------------
// Bug A15: XDP policy() and global_ceiling strictly dominate try_syncookie
// ---------------------------------------------------------------------------

#[test]
fn prop_a15_xdp_policy_dominates_syncookie_in_ebpf_entry() {
    let entry_c = include_str!("../xdp/entry.c");
    let xdp_main = entry_c
        .split("SEC(\"xdp\") int rgnix_xdp")
        .nth(1)
        .expect("rgnix_xdp entry point");
    let ban_pos = xdp_main.find("in_dynamic_ban").expect("dynamic ban check");
    let policy_pos = xdp_main.find("policy(&packet, cfg)").expect("policy call");
    let drop_pos = xdp_main
        .find("if ((verdict & 3) == 1)")
        .expect("verdict drop check");
    let sc_pos = xdp_main
        .find("try_syncookie(ctx, &packet, cfg)")
        .expect("try_syncookie call");
    assert!(
        ban_pos < policy_pos && policy_pos < drop_pos && drop_pos < sc_pos,
        "Bug A15: try_syncookie must execute strictly AFTER dynamic_bans, global_ceiling, and policy() drops"
    );
    assert!(entry_c.contains("sc->valid_count"));
    assert!(entry_c.contains("sc->invalid_count"));
    assert!(entry_c.contains("sc->challenge_count"));
    let mut cfg = xdp::config::Config::default();
    cfg.dynamic_bans.max_entries = 10;
    assert_eq!(cfg.dynamic_bans.max_entries, 10);
}

// ---------------------------------------------------------------------------
// Bug A16: Fleet peer freshness tolerates bounded NTP skew
// ---------------------------------------------------------------------------

#[test]
fn prop_a16_fleet_freshness_tolerates_bounded_ntp_skew() {
    let mut rng = Rng::from_env(0xa016);
    let now = Utc::now().timestamp();
    let policy = RolloutPolicy::parse(
        &json!({
            "revision": "rev-1",
            "backends": [
                {"service": "stable", "weight": 80},
                {"service": "canary", "weight": 20}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": 10,
                "error_percent": 50,
                "window_seconds": 60
            },
            "steps": [
                {"weights": {"stable": 50, "canary": 50}, "duration_seconds": 60, "min_requests": 10}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let rollouts = Rollouts::default();
    let mut rbackends = BTreeMap::new();
    rbackends.insert("stable".into(), "app/stable:80".into());
    rbackends.insert("canary".into(), "app/canary:80".into());
    let rollout = rollouts.get_for("Ingress", "app/web", "uid-web", policy, rbackends);
    let progress = rollout.progress();
    let sample_key = rollout.sample_key_at(&progress);

    for _ in 0..cases(64) {
        let skew = rng.range_u64(0, 60) as i64 - 20; // -20..=40
        let expected_fresh = (-5..=20).contains(&skew);
        let mut samples = BTreeMap::new();
        samples.insert(
            sample_key.clone(),
            Samples {
                count: 100,
                errors: 0,
                slow: 0,
            },
        );
        let report = json!({
            "pod_uid": "pod-1",
            "desired_sha256": "des",
            "observed_sha256": "des",
            "attempt_at": now,
            "completed_at": now,
            "active_sha256": "act",
            "controls_sha256": "ctl",
            "version": 1,
            "ready": true,
            "publication_failed": false,
            "rejected": 0,
            "published_at": now,
            "rollout_samples": samples,
            "rollout_samples_truncated": 0
        });
        let fleet = FleetState::from_view_for_test(json!({
            "enabled": true,
            "observed_at": now,
            "target": report,
            "replicas": [{
                "pod": "p1",
                "uid": "pod-1",
                "state": "converged",
                "heartbeat_age_seconds": skew,
                "report": report
            }]
        }));
        let got = fleet.rollout_samples_for(&rollout, &progress, "act", "ctl");
        assert_eq!(
            got.is_some(),
            expected_fresh,
            "Bug A16: skew={skew} expected_fresh={expected_fresh}, got_some={}",
            got.is_some()
        );
    }
}

// ---------------------------------------------------------------------------
// Bug A17: Gateway gRPC single-entry matches multi-entry indexed oracle
// ---------------------------------------------------------------------------

#[test]
fn prop_a17_grpc_single_entry_matches_indexed_oracle() {
    let listen: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mk_entry = |id: &str, svc: &str| {
        let route = Arc::new(mk_route(
            id,
            PathMatch::NginxPrefix("/".into()),
            Action::Return {
                status: 200,
                text: id.into(),
            },
        ));
        let matcher = Match {
            path: None,
            method: Some(json!({"service": svc})),
            headers: vec![],
            query_params: vec![],
        };
        Entry {
            hostname: "grpc.test".into(),
            matcher,
            grpc: true,
            order: (
                "0:00000000010000000000.000000000".into(),
                "app".into(),
                id.into(),
                0,
                0,
            ),
            route_id: id.into(),
            route,
        }
    };

    let mut single = Routing::default();
    single.listeners = vec![ListenerRoutes {
        address: listen,
        hostname: "grpc.test".into(),
        entries: vec![mk_entry("r1", "pkg.Svc")],
    }];
    single.reindex();

    let mut multi = Routing::default();
    multi.listeners = vec![ListenerRoutes {
        address: listen,
        hostname: "grpc.test".into(),
        entries: vec![mk_entry("r1", "pkg.Svc"), mk_entry("r2", "other.Svc")],
    }];
    multi.reindex();

    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static("application/grpc"));
    let paths = [
        "/pkg.Svc/Do",
        "/pkg.Svc/Do/extra",
        "/pkg.Svc/",
        "//Do",
        "/pkg.Svc",
        "/",
        "/pkg.Svc/a/b/c",
    ];
    for path in paths {
        let req = RequestData {
            method: "POST".into(),
            host: "grpc.test".into(),
            path: path.into(),
            headers: RequestHeaders::from_gateway(&headers),
            ..Default::default()
        };
        let s = single.route(listen, &req).map(|r| r.id.clone());
        let m = multi.route(listen, &req).map(|r| r.id.clone());
        assert_eq!(
            s, m,
            "Bug A17: gRPC 1-entry fast path ({s:?}) diverged from indexed path ({m:?}) for {path}"
        );
    }
}

// ---------------------------------------------------------------------------
// Bug A18: plain::serve_h1 enforces max_body before scripts for all header counts
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prop_a18_plain_h1_enforces_max_body_before_script() {
    let compiler = Compiler::new().unwrap();
    let script = compiler
        .from_bytes(
            b"function on_request()\n  return resp.reply(200, \"ok\")\nend\n",
            false,
        )
        .unwrap();
    let listen_addr: SocketAddr = "127.0.0.1:18098".parse().unwrap();
    let mut route = mk_route(
        "plain-script",
        PathMatch::NginxPrefix("/".into()),
        Action::Proxy {
            backend: "up".into(),
            uri: None,
        },
    );
    route.script = Some(script);
    route.settings.max_body = 10;
    route.settings.access_log = None;
    let listener_cfg = ListenerConfig {
        address: listen_addr,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let mut snap = RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snap.backends.insert(
        "up".into(),
        mk_backend("up", "127.0.0.1:9998".parse().unwrap()),
    );
    snap.hosts.push(VirtualHost {
        listener: listen_addr,
        names: vec!["plain.test".into()],
        default: true,
        ingress: false,
        routes: vec![Arc::new(route)],
        rewrites: vec![],
    });
    let shared = Shared::for_test(snap);
    let listener = Listener::for_test(shared, listener_cfg);
    let peer: SocketAddr = "127.0.0.1:45018".parse().unwrap();

    for extra_headers in [0usize, 1, 5, 14, 15, 16, 20] {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/")
            .header(http::header::HOST, "plain.test")
            .header(http::header::CONTENT_LENGTH, "1000");
        for i in 0..extra_headers {
            builder = builder.header(format!("x-pad-{i}"), "v");
        }
        let req = builder
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(
            plain::selected_for_test(&listener, &req, false),
            "test must exercise plain::serve_h1 fast path"
        );
        let resp = request::serve(&listener, req, peer, Arc::new(Connection::default()))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "Bug A18: plain::serve_h1 skipped 413 check before script with {extra_headers} extra headers"
        );
    }
}

// ---------------------------------------------------------------------------
// Bug A19: h2c upgrade TE filtering & hop-header hygiene
// ---------------------------------------------------------------------------

#[test]
fn prop_a19_h2c_upgrade_filters_non_trailers_te() {
    let h2c_src = include_str!("../proxy/hyper/h2c.rs");
    assert!(
        h2c_src.contains("strip_hop_headers(request.headers_mut())"),
        "Bug A19: h2c upgrade must strip Connection-nominated hop headers before removing Connection"
    );
    assert!(
        h2c_src.contains("rebind_connection(state.clone())"),
        "Bug A19: h2c upgrade must rebind ResponseBody to tracked Connection state"
    );
    assert!(
        h2c_src.contains(
            r#"name.as_str() != "te" || value.as_bytes().eq_ignore_ascii_case(b"trailers")"#
        ),
        "Bug A19: h2c::encode must strip non-trailers TE headers"
    );
}

// ---------------------------------------------------------------------------
// Bug A20: Access log 22 fields, compression level off-safety, sticky prefix, JSON null
// ---------------------------------------------------------------------------

#[test]
fn prop_a20_access_log_fields_compression_sticky_and_json_null() {
    // 20a: All 31 valid access log fields (including experiment, git_commit, warmup & script fields) accepted simultaneously.
    let policy = AccessLogPolicy {
        fields: AccessLogPolicy::ALLOWED_FIELDS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        ..Default::default()
    };
    assert_eq!(policy.fields.len(), 31);
    policy
        .validate_fields()
        .expect("Bug A20a: all 31 allowed access log fields must validate");

    // 20b: gzip off; gzip_comp_level N keeps gzip == 0; gzip_comp_level N; gzip on sets N.
    let dir = tempfile::tempdir().unwrap();
    let compiler = Compiler::new().unwrap();
    for level in 1..=9 {
        let cfg_off = format!(
            "http {{ server {{ listen 127.0.0.1:18200; server_name a.test; gzip off; gzip_comp_level {level}; brotli off; brotli_comp_level {level}; location / {{ return 200 ok; }} }} }}"
        );
        let p_off = dir.path().join(format!("off_{level}.conf"));
        std::fs::write(&p_off, cfg_off).unwrap();
        let snap_off = config::load(&p_off, &compiler, 1).unwrap();
        let comp_off = &snap_off.hosts[0].routes[0].settings.compression;
        assert_eq!(
            comp_off.gzip, 0,
            "Bug A20b: gzip_comp_level re-enabled gzip"
        );
        assert_eq!(
            comp_off.brotli, 0,
            "Bug A20b: brotli_comp_level re-enabled brotli"
        );

        let cfg_on = format!(
            "http {{ server {{ listen 127.0.0.1:18200; server_name a.test; gzip_comp_level {level}; gzip on; brotli_comp_level {level}; brotli on; location / {{ return 200 ok; }} }} }}"
        );
        let p_on = dir.path().join(format!("on_{level}.conf"));
        std::fs::write(&p_on, cfg_on).unwrap();
        let snap_on = config::load(&p_on, &compiler, 1).unwrap();
        let comp_on = &snap_on.hosts[0].routes[0].settings.compression;
        assert_eq!(comp_on.gzip, level);
        assert_eq!(comp_on.brotli, level);
    }

    // 20c: "sticky sticky sid" rejected by Ingress balance parser.
    let mut ann = BTreeMap::new();
    ann.insert("rgnix.io/balance".into(), "sticky sticky sid".into());
    assert!(
        crate::ingress::policy::parse(&ann).is_err(),
        "Bug A20d: doubled sticky prefix must be rejected"
    );

    // 20d: Explicit JSON null for parametersRef and HTTP listener tls accepted.
    let options = base_gw_options();
    let shared = Shared::for_test(RuntimeSnapshot::empty(vec![ListenerConfig {
        address: "127.0.0.1:80".parse().unwrap(),
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }]));
    let mut resources = controller::Resources::default();
    resources.insert(
        "GatewayClass".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "rgnix"},
            "spec": {"controllerName": "rgnix.io/gateway-controller", "parametersRef": null}
        }))],
    );
    resources.insert(
        "Gateway".into(),
        vec![dyn_obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "Gateway",
            "metadata": {"namespace": "edge", "name": "edge"},
            "spec": {
                "gatewayClassName": "rgnix",
                "listeners": [
                    {"name": "http", "protocol": "HTTP", "port": 80, "tls": null}
                ]
            }
        }))],
    );
    let (built, _) = gateway_build::build(&resources, &options, &shared, Default::default());
    assert!(
        built.snapshot.ready,
        "Bug A20c: explicit JSON null parametersRef/tls must be accepted"
    );
}
