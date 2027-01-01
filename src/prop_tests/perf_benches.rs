//! Paired BEFORE/AFTER release-mode microbenchmarks for the 11 verified
//! algorithmic & scale bottlenecks (P1–P11).
//!
//! Run with:
//! `cargo test --release --locked --features http3 prop_tests::perf_benches -- --ignored --nocapture --test-threads=1`

use crate::{
    backend::{Backend, Balance},
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    gateway::{
        routes::{Entry, ListenerRoutes, Routing},
        spec::{Match, NamedMatch, Path},
    },
    logging::access::Policy as AccessPolicy,
    model::{Action, Endpoint, PathMatch, Route, RuntimeSnapshot, TlsHost},
    script::{self, RequestData},
    telemetry::sharded,
    tenancy::Domains,
    traffic::{Key, Limiter, Policy as TrafficPolicy, Rate},
};
use http::HeaderMap;
use std::{
    collections::{BTreeMap, BTreeSet},
    hint::black_box,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

fn dummy_route(id: &str, matcher: PathMatch) -> Arc<Route> {
    Arc::new(Route {
        id: id.into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher,
        action: Action::Return {
            status: 200,
            text: "ok".into(),
        },
        settings: Default::default(),
        script: None,
        plugin_config: None,
        allowed_backends: Default::default(),
    })
}

/// P1: Cache eviction under pressure (`Zone::evict` O(N*K) scan vs O(log N) LRU).
/// Populates 4,000 cached entries and triggers 500 evictions via new fills.
#[ignore]
#[tokio::test]
async fn bench_p01_cache_eviction_churn() {
    let dir = tempfile::tempdir().unwrap();
    // Each entry metadata+body is ~500B; 4000 entries ≈ 2 MiB; set keys_size tight to force steady eviction.
    let cfg = ZoneConfig {
        name: "bench".into(),
        path: dir.path().join("cache"),
        keys_size: 2_000 * 600, // holds ~2,000 entries in index budget
        max_size: 64 * 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(600));
    let req_h = HeaderMap::new();
    let resp_h = HeaderMap::new();

    // Fill cache to capacity (~2000 entries).
    for i in 0..2_000usize {
        let key = cache::digest(&format!("/seed/{i}"));
        let meta = cache::metadata(&policy, key, &req_h, 200, &resp_h).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(b"payload").await.unwrap();
        w.finish().await.unwrap();
    }

    // Now measure 400 new fills that each force eviction against the 2,000-entry index.
    let t0 = Instant::now();
    for i in 0..400usize {
        let key = cache::digest(&format!("/churn/{i}"));
        let meta = cache::metadata(&policy, key, &req_h, 200, &resp_h).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        w.write(b"payload").await.unwrap();
        w.finish().await.unwrap();
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P01 cache_eviction_churn (2000-entry zone, 400 evictions): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / 400.0
    );
}

/// P2: Rate limiter at table capacity (`Limiter::acquire` O(C=16384) full scan + JSON/SHA256).
#[ignore]
#[test]
fn bench_p02_limiter_at_capacity() {
    let limiter = Arc::new(Limiter::default());
    limiter.set_capacity(16_384);
    let policy = TrafficPolicy {
        rate: Some(Rate {
            per_second: 1_000_000,
            burst: 1_000_000,
            key: Key::Ip,
            scope: crate::traffic::RateScope::Local,
        }),
        concurrency: None,
        external_rate: None,
    };
    let claims = BTreeMap::new();
    // Saturate all 16,384 slots with fresh keys.
    for i in 0..16_384u32 {
        let req = RequestData {
            remote_addr: format!("10.{}.{}.{}", (i >> 16) & 255, (i >> 8) & 255, i & 255),
            ..Default::default()
        };
        let _ = limiter.acquire("route-a", &policy, &req, &claims);
    }
    let hot_req = RequestData {
        remote_addr: "10.0.0.1".into(),
        ..Default::default()
    };
    let n = 2_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let res = limiter.acquire("route-a", &policy, &hot_req, &claims);
        black_box(res).unwrap();
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P02 limiter_at_capacity (16384 full buckets, {n} calls): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P3: Retry endpoint count lookup at 500 endpoints (`observation()` locks 500 health mutexes).
#[ignore]
#[test]
fn bench_p03_retry_endpoint_count() {
    let endpoints: Vec<_> = (0..500u16)
        .map(|i| Endpoint {
            address: format!("10.0.{}.{}:8080", i / 250, (i % 250) + 1)
                .parse()
                .unwrap(),
            weight: 1,
        })
        .collect();
    let backend = Arc::new(Backend::new(
        endpoints,
        false,
        "svc.local".into(),
        "svc.local:8080".into(),
    ));
    let n = 50_000usize;
    let t0 = Instant::now();
    let mut sum = 0usize;
    for _ in 0..n {
        sum += black_box(backend.endpoint_count().min(1024));
    }
    black_box(sum);
    let dt = t0.elapsed();
    println!(
        "BENCH P03 backend_endpoint_count (500 endpoints, {n} calls): {:.3} ms ({:.4} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P4: TLS SNI lookup across 2,000 certificates (`RuntimeSnapshot::tls_host`).
#[ignore]
#[test]
fn bench_p04_tls_sni_lookup() {
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let mut snapshot = RuntimeSnapshot::empty(vec![]);
    for i in 0..2_000usize {
        snapshot.certificates.push(TlsHost {
            listener: addr,
            name: format!("app-{i}.tenant.example.com"),
            ingress: true,
            default: i == 0,
            certificate: None,
            client_auth: Default::default(),
        });
    }
    snapshot.reindex();
    let n = 20_000usize;
    let t0 = Instant::now();
    for i in 0..n {
        let host = if i % 2 == 0 {
            "app-1999.tenant.example.com"
        } else {
            "APP-500.TENANT.EXAMPLE.COM"
        };
        black_box(snapshot.tls_host(addr, host));
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P04 tls_sni_lookup (2000 certs, {n} calls): {:.3} ms ({:.4} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P5: Gateway gRPC & shared-path query-matched route lookup across 4,000 routes.
#[ignore]
#[test]
fn bench_p05_gateway_grpc_and_query_routing() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut grpc_entries = Vec::with_capacity(4_000);
    for i in 0..4_000usize {
        let r = dummy_route(&format!("grpc-{i}"), PathMatch::IngressPrefix("/".into()));
        grpc_entries.push(Entry {
            hostname: "grpc.example.com".into(),
            matcher: Match {
                method: Some(serde_json::json!({
                    "service": format!("pkg.Service{i}"),
                    "method": format!("Call{i}")
                })),
                ..Default::default()
            },
            grpc: true,
            order: ("ns".into(), format!("g{i:05}"), "0".into(), 0, 0),
            route_id: format!("grpc-{i}"),
            route: r,
        });
    }
    let mut query_entries = Vec::with_capacity(4_000);
    for i in 0..4_000usize {
        let r = dummy_route(&format!("q-{i}"), PathMatch::IngressPrefix("/api".into()));
        query_entries.push(Entry {
            hostname: "api.example.com".into(),
            matcher: Match {
                path: Some(Path {
                    type_: "PathPrefix".into(),
                    value: "/api".into(),
                }),
                query_params: vec![NamedMatch {
                    type_: "Exact".into(),
                    name: "tenant".into(),
                    value: format!("t{i}"),
                }],
                ..Default::default()
            },
            grpc: false,
            order: ("ns".into(), format!("q{i:05}"), "0".into(), 0, 0),
            route_id: format!("q-{i}"),
            route: r,
        });
    }
    let mut routing = Routing::default();
    routing.listeners = vec![
        ListenerRoutes {
            address: addr,
            hostname: "grpc.example.com".into(),
            entries: grpc_entries,
        },
        ListenerRoutes {
            address: addr,
            hostname: "api.example.com".into(),
            entries: query_entries,
        },
    ];
    routing.reindex();

    let n = 5_000usize;
    let mut grpc_headers = HeaderMap::new();
    grpc_headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    let grpc_req = RequestData {
        host: "grpc.example.com".into(),
        path: "/pkg.Service3999/Call3999".into(),
        method: "POST".into(),
        headers: crate::script::RequestHeaders::from_http(&grpc_headers),
        ..Default::default()
    };
    let t0 = Instant::now();
    for _ in 0..n {
        let matched = routing.route(addr, &grpc_req).unwrap();
        black_box(&matched.id);
    }
    let dt_grpc = t0.elapsed();

    let query_req = RequestData {
        host: "api.example.com".into(),
        path: "/api/items".into(),
        query: "tenant=t3999".into(),
        method: "GET".into(),
        ..Default::default()
    };
    let t1 = Instant::now();
    for _ in 0..n {
        let matched = routing.route(addr, &query_req).unwrap();
        black_box(&matched.id);
    }
    let dt_query = t1.elapsed();
    println!(
        "BENCH P05a gateway_grpc_route (4000 routes, {n} calls): {:.3} ms ({:.4} us/op)",
        dt_grpc.as_secs_f64() * 1e3,
        dt_grpc.as_secs_f64() * 1e6 / n as f64
    );
    println!(
        "BENCH P05b gateway_query_route (4000 routes, {n} calls): {:.3} ms ({:.4} us/op)",
        dt_query.as_secs_f64() * 1e3,
        dt_query.as_secs_f64() * 1e6 / n as f64
    );
}

/// P6: Tenancy `Domains::validate` (4,000 grants, O(D^2) vs O(D log D)).
#[ignore]
#[test]
fn bench_p06_domains_validate() {
    let mut map = BTreeMap::new();
    let ns: BTreeSet<String> = ["team-a".to_string()].into_iter().collect();
    for i in 0..4_000usize {
        map.insert(format!("svc-{i}.prod.example.com"), ns.clone());
    }
    let domains = Domains(map);
    let t0 = Instant::now();
    domains.validate().unwrap();
    let dt = t0.elapsed();
    println!(
        "BENCH P06 domains_validate (4000 grants): {:.3} ms",
        dt.as_secs_f64() * 1e3
    );
}

/// P7: Config loading + `RuntimeSnapshot::fingerprint` (500 routes x 300 upstreams).
#[ignore]
#[test]
fn bench_p07_config_load_and_fingerprint() {
    let mut cfg = String::from("http {\n");
    for b in 0..300usize {
        cfg.push_str(&format!(
            "  upstream up_{b} {{ server 127.0.0.1:{}; }}\n",
            20000 + b
        ));
    }
    cfg.push_str("  server {\n    listen 127.0.0.1:8080;\n    server_name bench.test;\n");
    for r in 0..500usize {
        cfg.push_str(&format!(
            "    location /r/{r} {{ proxy_pass http://up_{}; }}\n",
            r % 300
        ));
    }
    cfg.push_str("  }\n}\n");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bench.conf");
    std::fs::write(&path, cfg).unwrap();

    let compiler = crate::script::Compiler::for_runtime(4).unwrap();
    let t0 = Instant::now();
    let snap = crate::config::load(&path, &compiler, 1).unwrap();
    let dt_load = t0.elapsed();
    let t1 = Instant::now();
    let fp = snap.fingerprint().unwrap();
    let dt_fp = t1.elapsed();
    black_box(fp);
    println!(
        "BENCH P07 config_load (500 routes x 300 upstreams): load={:.3} ms, fingerprint={:.3} ms",
        dt_load.as_secs_f64() * 1e3,
        dt_fp.as_secs_f64() * 1e3
    );
}

/// P8: Consistent-hash / sticky selection across 500 endpoints on sticky session keys.
#[ignore]
#[test]
fn bench_p08_sticky_hash_selection() {
    let endpoints: Vec<_> = (0..500u16)
        .map(|i| Endpoint {
            address: format!("10.1.{}.{}:8080", i / 250, (i % 250) + 1)
                .parse()
                .unwrap(),
            weight: (u32::from(i) % 5) + 1,
        })
        .collect();
    let mut backend = Backend::new(endpoints, false, "sticky".into(), "sticky:8080".into());
    backend.options.balance = Balance::Sticky("sid".into());
    let backend = Arc::new(backend);
    let keys: Vec<String> = (0..64)
        .map(|i| format!("session-cookie-user-{i}"))
        .collect();
    let n = 5_000usize;
    let t0 = Instant::now();
    for i in 0..n {
        let lease = backend.select(&keys[i & 63]).unwrap();
        black_box(lease.address);
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P08 sticky_hash_selection (500 endpoints, 64 hot keys, {n} calls): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P9: Access log rendering (`Policy::render` combined format).
#[ignore]
#[test]
fn bench_p09_access_log_render() {
    let policy = AccessPolicy::default();
    let n = 20_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        black_box(policy.render_combined(
            "2026-12-06T18:00:00Z",
            "203.0.113.42",
            "GET",
            "/api/v1/orders?page=2&token=secret123&sort=desc",
            "HTTP/1.1",
            200,
            4096,
            "https://app.example.com/dashboard?api_key=mykey",
            "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36",
            "api-orders",
            "orders-svc",
            "10.0.1.15:8080",
            "abcdef123456",
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00f067aa0ba902b7",
            "-",
            "11f067aa0ba902b8",
            true,
        ));
    }
    let dt = t0.elapsed();
    let t1 = Instant::now();
    for _ in 0..n {
        let v = serde_json::json!({
            "timestamp": "2026-12-06T18:00:00Z",
            "client": "203.0.113.42",
            "method": "GET",
            "uri": "/api/v1/orders?page=2&token=secret123&sort=desc",
            "protocol": "HTTP/1.1",
            "status": 200,
            "bytes": 4096,
            "referer": "https://app.example.com/dashboard?api_key=mykey",
            "user_agent": "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36",
            "route": "api-orders",
            "backend": "orders-svc",
            "upstream": "10.0.1.15:8080",
            "config": "abcdef123456",
            "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            "span_id": "00f067aa0ba902b7",
            "parent_span_id": "-",
            "upstream_span_id": "11f067aa0ba902b8",
            "trace_sampled": true
        });
        black_box(policy.render(v));
    }
    let dt_json = t1.elapsed();
    println!(
        "BENCH P09 access_log_render (combined direct, {n} lines): {:.3} ms ({:.2} us/op); Value::render={:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64,
        dt_json.as_secs_f64() * 1e3,
        dt_json.as_secs_f64() * 1e6 / n as f64
    );
}

/// P10: Sharded CounterVec observation across 32 shards (`with_label_values` all-shard lock vs single shard).
#[ignore]
#[test]
fn bench_p10_sharded_metric_observe() {
    let vec = sharded::CounterVec::new(
        prometheus::Opts::new("bench_backend_req", "bench"),
        &["backend", "class"],
        32,
    )
    .unwrap();
    let n = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        vec.inc_with_label_values(&["orders-svc", "2xx"]);
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P10 sharded_counter_vec (32 shards, {n} calls): {:.3} ms ({:.4} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P11: RGL JSON Pointer multi-field lookup & parser expression chain depth.
#[ignore]
#[test]
fn bench_p11_rgl_json_and_parser() {
    // Build a ~40 KiB nested JSON body with 500 sibling keys and a deep target.
    let mut obj = String::from("{");
    for i in 0..400usize {
        obj.push_str(&format!("\"padding_field_{i:04}\":\"{}\",", "x".repeat(64)));
    }
    obj.push_str("\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"target\":\"found_value\"}}}}}}");
    let body = obj.as_bytes();
    let n = 1_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let v = script::json::value_at(body, "/a/b/c/d/e/target").unwrap();
        black_box(v);
    }
    let dt_json = t0.elapsed();

    // Parser flat binary operator chain of 120 ops.
    let mut expr = String::from("1");
    for _ in 0..120 {
        expr.push_str(" + 1");
    }
    let src = format!("function on_request()\n  local x = {expr}\n  return route.pass()\nend\n");
    let m = 2_000usize;
    let t1 = Instant::now();
    for _ in 0..m {
        let parsed = script::syntax::parse_located(&src, "on_request").unwrap();
        black_box(parsed.functions.len());
    }
    let dt_parse = t1.elapsed();
    println!(
        "BENCH P11a rgl_json_pointer (~35 KiB, depth 6, {n} calls): {:.3} ms ({:.2} us/op)",
        dt_json.as_secs_f64() * 1e3,
        dt_json.as_secs_f64() * 1e6 / n as f64
    );
    println!(
        "BENCH P11b rgl_parser_chain (120 binary ops, {m} parses): {:.3} ms ({:.2} us/op)",
        dt_parse.as_secs_f64() * 1e3,
        dt_parse.as_secs_f64() * 1e6 / m as f64
    );
}

/// P12: Multi-regex route matching (sequential `O(N * |path|)` scan vs single-pass `RegexSet`).
#[ignore]
#[test]
fn bench_p12_multi_regex_routing() {
    use crate::model::VirtualHost;
    use crate::regex_util::BoundedRegex;
    use crate::routing::Index;

    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut routes = Vec::with_capacity(128);
    let mut regexes = Vec::with_capacity(128);
    for i in 0..127 {
        let re =
            BoundedRegex::compile(&format!(r"^/svc-{i:03}/v([0-9]+)/.*$"), i % 2 == 1).unwrap();
        regexes.push((re.clone(), i));
        routes.push(dummy_route(&format!("rx-{i}"), PathMatch::NginxRegex(re)));
    }
    let tail_re = BoundedRegex::compile(r"\.(webp|avif)$", true).unwrap();
    regexes.push((tail_re.clone(), 127));
    routes.push(dummy_route("rx-tail", PathMatch::NginxRegex(tail_re)));

    let vhosts = vec![VirtualHost {
        listener: addr,
        names: vec!["bench.test".into()],
        default: true,
        ingress: false,
        routes,
        rewrites: vec![],
    }];
    let index = Index::build(&vhosts);
    let probe = "/assets/hero/BANNER.AVIF";
    let iters = 20_000usize;

    let t_seq = Instant::now();
    for _ in 0..iters {
        let mut matched = None;
        for (re, id) in &regexes {
            if re.is_match(black_box(probe)) {
                matched = Some(*id);
                break;
            }
        }
        black_box(matched);
    }
    let dt_seq = t_seq.elapsed();

    let t_set = Instant::now();
    for _ in 0..iters {
        black_box(index.route(&vhosts, addr, "bench.test", black_box(probe)));
    }
    let dt_set = t_set.elapsed();
    let speedup = dt_seq.as_secs_f64() / dt_set.as_secs_f64().max(1e-12);
    println!(
        "BENCH P12 multi_regex_routing (128 regexes, {iters} lookups): seq={:.3} ms vs RegexSet={:.3} ms ({:.2}x speedup)",
        dt_seq.as_secs_f64() * 1e3,
        dt_set.as_secs_f64() * 1e3,
        speedup
    );
}

/// P13: Wasm v2 `eval_request_fast` + header/cookie/config/meta ABI calls.
#[ignore]
#[test]
fn bench_p13_wasm_v2_hotpath() {
    use wasm_encoder::{
        CodeSection, CustomSection, EntityType, ExportKind, ExportSection, Function,
        FunctionSection, ImportSection, Instruction as I, MemorySection, MemoryType,
        Module as WasmModule, TypeSection, ValType,
    };
    let mut module = WasmModule::new();
    let mut types = TypeSection::new();
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I64]); // 0: (ptr, len) -> i64
    types.ty().function(
        [
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
            ValType::I32,
        ],
        [ValType::I64],
    ); // 1: (ptr, len, idx, out, cap) -> i64
    types.ty().function(
        [ValType::I32, ValType::I32, ValType::I32, ValType::I32],
        [ValType::I64],
    ); // 2: (ptr, len, out, cap) -> i64
    types
        .ty()
        .function([ValType::I32, ValType::I32], [ValType::I64]); // 3: (out, cap) -> i64
    types.ty().function([], [ValType::I32]); // 4: () -> i32
    module.section(&types);

    let mut imps = ImportSection::new();
    imps.import("rgnix_v2", "req_header_count", EntityType::Function(0)); // 0
    imps.import("rgnix_v2", "req_header_get", EntityType::Function(1)); // 1
    imps.import("rgnix_v2", "req_cookie_get", EntityType::Function(2)); // 2
    imps.import("rgnix_v2", "config_lookup", EntityType::Function(2)); // 3
    imps.import("rgnix_v2", "req_meta", EntityType::Function(3)); // 4
    imps.import("rgnix_v2", "decide_pass", EntityType::Function(4)); // 5
    module.section(&imps);

    let mut funcs = FunctionSection::new();
    funcs.function(4);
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

    let mut exps = ExportSection::new();
    exps.export("memory", ExportKind::Memory, 0);
    exps.export("on_request", ExportKind::Func, 6);
    module.section(&exps);

    let mut code = CodeSection::new();
    let mut f = Function::new([]);
    for ins in [
        I::I32Const(0),
        I::I32Const(12),
        I::Call(0),
        I::Drop,
        I::I32Const(0),
        I::I32Const(12),
        I::I32Const(0),
        I::I32Const(512),
        I::I32Const(128),
        I::Call(1),
        I::Drop,
        I::I32Const(16),
        I::I32Const(3),
        I::I32Const(768),
        I::I32Const(128),
        I::Call(2),
        I::Drop,
        I::I32Const(32),
        I::I32Const(7),
        I::I32Const(1024),
        I::I32Const(128),
        I::Call(3),
        I::Drop,
        I::I32Const(1280),
        I::I32Const(256),
        I::Call(4),
        I::Drop,
        I::Call(5),
        I::End,
    ] {
        f.instruction(&ins);
    }
    code.function(&f);
    module.section(&code);

    let mut data_bytes = vec![0u8; 64];
    data_bytes[0..12].copy_from_slice(b"X-Tenant-Env");
    data_bytes[16..19].copy_from_slice(b"sid");
    data_bytes[32..39].copy_from_slice(b"vip-key");
    let mut ds = wasm_encoder::DataSection::new();
    ds.active(0, &wasm_encoder::ConstExpr::i32_const(0), data_bytes);
    module.section(&ds);
    module.section(&CustomSection {
        name: "rgnix.abi".into(),
        data: b"2".as_slice().into(),
    });

    let compiler = script::Compiler::for_runtime(4).unwrap();
    let wasm = compiler.from_bytes(&module.finish(), true).unwrap();
    let cfg = Arc::new(script::PluginConfig::from_json_bytes(br#"{"vip-key":"canary"}"#).unwrap());
    let mut hm = HeaderMap::new();
    hm.insert("x-tenant-env", "prod".parse().unwrap());
    hm.append("cookie", "a=1; sid=xyz; b=2".parse().unwrap());
    hm.insert("user-agent", "bench/1.0".parse().unwrap());
    let req = Arc::new(RequestData {
        method: "GET".into(),
        path: "/api/v2/orders".into(),
        query: "a=1&b=2".into(),
        host: "api.example.com".into(),
        remote_addr: "10.0.0.5".into(),
        scheme: "https".into(),
        now_ms: 1_700_000_000_000,
        headers: script::RequestHeaders::from_http(&hm),
        ..Default::default()
    });

    let n = 20_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let out = wasm
            .eval_request_fast(black_box(req.clone()), black_box(Some(cfg.clone())))
            .unwrap();
        black_box(out.decision);
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P13 wasm_v2_hotpath (6 ABI calls/req, {n} calls): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P14: TLS handshake telemetry recording (`record_tls_handshake`).
#[ignore]
#[test]
fn bench_p14_tls_handshake_telemetry() {
    let tel = crate::telemetry::Telemetry::with_workers(
        crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        },
        4,
    )
    .unwrap();
    let n = 500_000usize;
    let t0 = Instant::now();
    for i in 0..n {
        let grp = if i & 1 == 0 {
            Some("X25519MLKEM768")
        } else {
            Some("X25519")
        };
        tel.record_tls_handshake("downstream", "h2", "1.3", black_box(grp));
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P14 tls_handshake_telemetry ({n} calls): {:.3} ms ({:.4} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P15: Sharded 64-bucket `Limiter` multi-thread scaling under concurrency.
#[ignore]
#[test]
fn bench_p15_limiter_concurrent_sharded() {
    let limiter = Arc::new(Limiter::default());
    limiter.set_capacity(65_536);
    let policy = TrafficPolicy {
        rate: Some(Rate {
            per_second: 1_000_000,
            burst: 1_000_000,
            key: Key::Ip,
            scope: crate::traffic::RateScope::Local,
        }),
        concurrency: None,
        external_rate: None,
    };
    let claims = BTreeMap::new();
    let per_thread = 25_000usize;
    let threads = 8usize;
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for tid in 0..threads {
            let lim = &limiter;
            let pol = &policy;
            let cls = &claims;
            s.spawn(move || {
                for i in 0..per_thread {
                    let ip = format!("10.{}.{}.1", tid, i & 255);
                    let req = RequestData {
                        remote_addr: ip,
                        ..Default::default()
                    };
                    let _ = black_box(lim.acquire("bench-r", pol, &req, cls));
                }
            });
        }
    });
    let dt = t0.elapsed();
    let total = threads * per_thread;
    println!(
        "BENCH P15 limiter_concurrent_sharded ({threads}x{per_thread}={total} ops): {:.3} ms ({:.3} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / total as f64
    );
}

/// P16: Lock-free `Jwt::verify` throughput across 8 concurrent worker threads.
#[ignore]
#[test]
fn bench_p16_jwt_verify_concurrent() {
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pem = openssl::pkey::PKey::from_ec_key(ec.clone())
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    let mut ctx = openssl::bn::BigNumContext::new().unwrap();
    let mut x = openssl::bn::BigNum::new().unwrap();
    let mut y = openssl::bn::BigNum::new().unwrap();
    ec.public_key()
        .affine_coordinates_gfp(&group, &mut x, &mut y, &mut ctx)
        .unwrap();
    let b64u = |bn: &openssl::bn::BigNum| {
        let mut raw = bn.to_vec();
        while raw.len() < 32 {
            raw.insert(0, 0);
        }
        openssl::base64::encode_block(&raw)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };
    let jwks = serde_json::json!({
        "keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256", "x": b64u(&x), "y": b64u(&y)}]
    })
    .to_string();
    let jwt = crate::security::jwt::Jwt::from_bytes(
        crate::security::jwt::Spec {
            source: "https://jwks.example.internal/keys.json".into(),
            issuer: "https://issuer.example".into(),
            audience: "api".into(),
            algorithm: "ES256".into(),
        },
        jwks.as_bytes(),
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    h.kid = Some("k1".into());
    let token = jsonwebtoken::encode(
        &h,
        &serde_json::json!({"iss": "https://issuer.example", "aud": "api", "exp": now + 600}),
        &jsonwebtoken::EncodingKey::from_ec_pem(&pem).unwrap(),
    )
    .unwrap();
    let n = 4_000usize;
    let threads = 8usize;
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let jwt = &jwt;
            let tok = &token;
            s.spawn(move || {
                for _ in 0..n {
                    black_box(jwt.verify(black_box(tok)).unwrap());
                }
            });
        }
    });
    let dt = t0.elapsed();
    let total = threads * n;
    println!(
        "BENCH P16 jwt_verify_concurrent ({threads}x{n}={total} ops): {:.3} ms ({:.2} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / total as f64
    );
}

/// P17: O(1) K8s `ServiceIndex` + `gateway::controller::Resources::find` at 1,000 services/routes.
#[ignore]
#[test]
fn bench_p17_k8s_1k_services_reconcile_lookup() {
    use k8s_openapi::api::{
        core::v1::{Service, ServicePort, ServiceSpec},
        discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice},
        networking::v1::{IngressServiceBackend, ServiceBackendPort},
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    let mut services = Vec::with_capacity(1_000);
    let mut slices = Vec::with_capacity(1_000);
    let mut gw_res = crate::gateway::controller::Resources::new();
    let mut dyn_secrets = Vec::with_capacity(1_000);
    for i in 0..1_000usize {
        let name = format!("svc-{i}");
        let ns = format!("ns-{}", i % 10);
        services.push(Arc::new(Service {
            metadata: ObjectMeta {
                name: Some(name.clone()),
                namespace: Some(ns.clone()),
                uid: Some(format!("u-{i}")),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                ports: Some(vec![ServicePort {
                    name: Some("http".into()),
                    port: 8080,
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        }));
        let mut labels = BTreeMap::new();
        labels.insert("kubernetes.io/service-name".into(), name.clone());
        slices.push(Arc::new(EndpointSlice {
            metadata: ObjectMeta {
                name: Some(format!("{name}-s")),
                namespace: Some(ns.clone()),
                labels: Some(labels),
                ..Default::default()
            },
            address_type: "IPv4".into(),
            endpoints: vec![Endpoint {
                addresses: vec![format!("10.{}.{}.1", (i >> 8) & 255, i & 255)],
                conditions: Some(EndpointConditions {
                    ready: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ports: Some(vec![EndpointPort {
                name: Some("http".into()),
                port: Some(8080),
                ..Default::default()
            }]),
        }));
        dyn_secrets.push(Arc::new(
            serde_json::from_value(serde_json::json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name, "namespace": ns}
            }))
            .unwrap(),
        ));
    }
    gw_res.insert("Secret".into(), dyn_secrets);
    let refs: Vec<_> = (0..1_000usize)
        .map(|i| {
            (
                format!("ns-{}", i % 10),
                format!("svc-{i}"),
                IngressServiceBackend {
                    name: format!("svc-{i}"),
                    port: Some(ServiceBackendPort {
                        name: None,
                        number: Some(8080),
                    }),
                },
            )
        })
        .collect();

    let t0 = Instant::now();
    let idx = crate::ingress::BackendResources::new(&services, &slices);
    for (ns, name, r) in &refs {
        black_box(idx.resolve(ns, r));
        black_box(gw_res.find("Secret", ns, name));
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P17 k8s_1k_indexed_reconcile (1000 Services+Slices+Secrets): {:.3} ms ({:.2} us/route)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / 1_000.0
    );
}

/// P18: Cache batched 64 KiB `Writer::write` + batched `Zone::open` reload.
#[ignore]
#[tokio::test]
async fn bench_p18_cache_batch_write_and_open() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "batch".into(),
        path: dir.path().join("cache"),
        keys_size: 4 * 1024 * 1024,
        max_size: 16 * 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(600));
    let req_h = HeaderMap::new();
    let resp_h = HeaderMap::new();
    let chunk = vec![b'a'; 4096];

    let t0 = Instant::now();
    for i in 0..50usize {
        let key = cache::digest(&format!("/stream/{i}"));
        let meta = cache::metadata(&policy, key, &req_h, 200, &resp_h).unwrap();
        let mut w = zone.writer(meta, None).await.unwrap();
        for _ in 0..32 {
            w.write(&chunk).await.unwrap();
        }
        w.finish().await.unwrap();
    }
    let write_dt = t0.elapsed();
    drop(zone);
    let t1 = Instant::now();
    let reloaded = Zone::open(&cfg).unwrap();
    let reload_dt = t1.elapsed();
    black_box(reloaded);
    println!(
        "BENCH P18 cache_batch_write_and_open (50x128KiB chunked writes + reload): write={:.3} ms reload={:.3} ms",
        write_dt.as_secs_f64() * 1e3,
        reload_dt.as_secs_f64() * 1e3
    );
}

/// P19: Gateway warm reconcile with cached typed K8s objects + O(1) Secret index
/// vs cold double-serde (`to_value` + `from_value`) of 500 Services + 500 EndpointSlices + 500 Secrets.
#[ignore]
#[test]
fn bench_p19_gateway_typed_reconcile_cache() {
    use crate::gateway::{build, controller};
    use kube::core::DynamicObject;
    use serde_json::json;

    let mut resources = controller::Resources::new();
    resources.insert(
        "GatewayClass".into(),
        vec![Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "GatewayClass",
                "metadata": {"name": "rgnix"},
                "spec": {"controllerName": "rgnix.io/gateway-controller"}
            }))
            .unwrap(),
        )],
    );
    resources.insert(
        "Gateway".into(),
        vec![Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "Gateway",
                "metadata": {"name": "edge", "namespace": "edge"},
                "spec": {
                    "gatewayClassName": "rgnix",
                    "listeners": [{"name": "http", "protocol": "HTTP", "port": 80, "allowedRoutes": {"namespaces": {"from": "All"}}}]
                }
            }))
            .unwrap(),
        )],
    );
    let mut services = Vec::with_capacity(500);
    let mut slices = Vec::with_capacity(500);
    let mut secrets = Vec::with_capacity(500);
    for i in 0..500usize {
        services.push(Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": format!("svc-{i}"), "namespace": "app", "uid": format!("uid-svc-{i}")},
                "spec": {"ports": [{"name": "http", "port": 80, "targetPort": 8080}]}
            }))
            .unwrap(),
        ));
        slices.push(Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "discovery.k8s.io/v1",
                "kind": "EndpointSlice",
                "metadata": {
                    "name": format!("svc-{i}-abc"),
                    "namespace": "app",
                    "labels": {"kubernetes.io/service-name": format!("svc-{i}")},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": format!("svc-{i}"), "uid": format!("uid-svc-{i}")}]
                },
                "addressType": "IPv4",
                "ports": [{"name": "http", "port": 8080}],
                "endpoints": [{"addresses": [format!("10.0.{}.{}", (i / 250) + 1, (i % 250) + 1)], "conditions": {"ready": true}}]
            }))
            .unwrap(),
        ));
        secrets.push(Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": format!("sec-{i}"), "namespace": "app"},
                "type": "Opaque",
                "data": {"ca.crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg=="}
            }))
            .unwrap(),
        ));
    }
    resources.insert("Service".into(), services);
    resources.insert("EndpointSlice".into(), slices);
    resources.insert("Secret".into(), secrets);
    resources.insert(
        "HTTPRoute".into(),
        vec![Arc::new(
            serde_json::from_value::<DynamicObject>(json!({
                "apiVersion": "gateway.networking.k8s.io/v1",
                "kind": "HTTPRoute",
                "metadata": {"name": "app", "namespace": "app", "uid": "route-1", "creationTimestamp": "2026-01-01T00:00:00Z"},
                "spec": {
                    "parentRefs": [{"name": "edge", "namespace": "edge"}],
                    "hostnames": ["app.example.test"],
                    "rules": [{"backendRefs": [{"name": "svc-499", "port": 80}]}]
                }
            }))
            .unwrap(),
        )],
    );

    let shared =
        crate::runtime::Shared::for_test(RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: "127.0.0.1:8080".parse().unwrap(),
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]));
    let options = controller::Options {
        namespace: "edge".into(),
        name: "edge".into(),
        namespaces: vec![],
        publish_namespace: "edge".into(),
        publish_service: "edge".into(),
        identity: "bench".into(),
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

    let iters = 20usize;
    // BEFORE baseline: fresh History every reconcile (full double-serde of 1500 objects)
    let t0 = Instant::now();
    for _ in 0..iters {
        let (built, _) = build::build(&resources, &options, &shared, build::History::default());
        black_box(built.snapshot.ready);
    }
    let cold_dt = t0.elapsed();

    // AFTER: reuse History with Arc::ptr_eq typed object cache
    let (_, mut history) = build::build(&resources, &options, &shared, build::History::default());
    let t1 = Instant::now();
    for _ in 0..iters {
        let (built, next) = build::build(&resources, &options, &shared, history);
        black_box(built.snapshot.ready);
        history = next;
    }
    let warm_dt = t1.elapsed();

    println!(
        "BENCH P19 gateway_typed_reconcile (1500 K8s objs, {iters} builds): cold={:.3} ms vs warm_cached={:.3} ms ({:.2}x speedup)",
        cold_dt.as_secs_f64() * 1e3,
        warm_dt.as_secs_f64() * 1e3,
        cold_dt.as_secs_f64() / warm_dt.as_secs_f64().max(1e-9)
    );
}

/// P20: Wasm artifact `fetch_or_get` with disk cache + Ed25519 signature verification:
/// BEFORE (disk read + SHA-256 + Ed25519 verify every call) vs AFTER (memory-first LRU + sig memo).
#[ignore]
#[test]
fn bench_p20_artifact_memory_first_and_sig_memo() {
    use crate::script::artifact::{ArtifactPolicy, ArtifactRequest, ArtifactStore};
    use sha2::{Digest, Sha256};

    let dir = tempfile::tempdir().unwrap();
    let plugins_dir = dir.path().join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    wasm.resize(512 * 1024, 0x42); // 512 KiB Wasm artifact
    let digest: [u8; 32] = Sha256::digest(&wasm).into();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(plugins_dir.join(format!("{hex}.wasm")), &wasm).unwrap();

    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let pub_pem = String::from_utf8(key.public_key_to_pem().unwrap()).unwrap();
    let mut signer = openssl::sign::Signer::new_without_digest(&key).unwrap();
    let sig = signer.sign_oneshot_to_vec(&wasm).unwrap();
    std::fs::write(plugins_dir.join(format!("{hex}.wasm.sig")), &sig).unwrap();

    let policy = ArtifactPolicy {
        allowed_hosts: vec!["plugins.example.com".into()],
        cache_dir: Some(dir.path().to_path_buf()),
        ..Default::default()
    };
    let make_req = || ArtifactRequest {
        namespace: "app".into(),
        url: format!("https://plugins.example.com/{hex}.wasm"),
        sha256: digest,
        sha256_hex: hex.clone(),
        max_bytes: 2 * 1024 * 1024,
        pull_auth: None,
        public_key_pem: Some(pub_pem.as_bytes().to_vec()),
        inline_signature_b64: None,
    };

    let n = 200usize;
    // BEFORE baseline: fresh store each call forces disk read + SHA-256 + Ed25519 verify
    let t0 = Instant::now();
    for _ in 0..n {
        let cold_store = Arc::new(ArtifactStore::new());
        black_box(cold_store.fetch_or_get(make_req(), &policy, None).unwrap());
    }
    let before_dt = t0.elapsed();

    // AFTER: warm store hits memory-first LRU + verified signature memo cache
    let warm_store = Arc::new(ArtifactStore::new());
    let _ = warm_store.fetch_or_get(make_req(), &policy, None).unwrap();
    let t1 = Instant::now();
    for _ in 0..n {
        black_box(warm_store.fetch_or_get(make_req(), &policy, None).unwrap());
    }
    let after_dt = t1.elapsed();

    println!(
        "BENCH P20 artifact_fetch_or_get (512KiB + Ed25519, {n} calls): disk_verify={:.3} ms vs mem_memo={:.3} ms ({:.2}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P21: Hot-path zero-parse dispatch for `rollout::State::select_at` + `rls::Client::cached_endpoints`.
#[ignore]
#[test]
fn bench_p21_rollout_and_rls_hotpath() {
    use crate::rollout::{Policy as RolloutPolicy, Rollouts};
    use crate::traffic::{ExternalRateLimit, FailureMode, Key, rls};

    let policy = RolloutPolicy::parse(
        r#"{
            "revision": "v2",
            "backends": [{"service": "stable", "weight": 80}, {"service": "canary", "weight": 20}],
            "cohort": "header:X-Tenant-Id"
        }"#,
    )
    .unwrap();
    let backends = BTreeMap::from([
        ("stable".into(), "backend-stable".into()),
        ("canary".into(), "backend-canary".into()),
    ]);
    let state = Rollouts::default().get("app/api", "uid-1", policy, backends);
    let req = RequestData {
        remote_addr: "10.1.2.3".into(),
        headers: crate::script::RequestHeaders::from_multi(BTreeMap::from([(
            "x-tenant-id".into(),
            vec!["tenant-42".into()],
        )])),
        ..Default::default()
    };

    let n = 100_000usize;
    let t0 = Instant::now();
    for i in 0..n {
        black_box(state.select_at(&req, i as u64));
    }
    let rollout_dt = t0.elapsed();

    let ext = ExternalRateLimit {
        endpoint: "https://rls-1.svc:8081,https://rls-2.svc:8081,https://rls-3.svc:8081".into(),
        domain: "edge".into(),
        timeout: Duration::from_millis(50),
        failure: FailureMode::Local,
        key: Key::Ip,
        descriptor_key: "remote_address".into(),
        headers_passthrough: true,
        ca_pem: None,
    };
    let rls_client = rls::Client::new();
    let m = 50_000usize;
    let t1 = Instant::now();
    for _ in 0..m {
        black_box(ext.endpoints().unwrap());
    }
    let uncached_rls_dt = t1.elapsed();
    let _ = rls_client.cached_endpoints(&ext).unwrap();
    let t2 = Instant::now();
    for _ in 0..m {
        black_box(rls_client.cached_endpoints(&ext).unwrap());
    }
    let cached_rls_dt = t2.elapsed();

    println!(
        "BENCH P21a rollout_select_lockfree ({n} calls): {:.3} ms ({:.3} us/op)",
        rollout_dt.as_secs_f64() * 1e3,
        rollout_dt.as_secs_f64() * 1e6 / n as f64
    );
    println!(
        "BENCH P21b rls_endpoint_dispatch (3 HTTPS endpoints, {m} calls): reparse={:.3} ms vs cached={:.3} ms ({:.2}x speedup)",
        uncached_rls_dt.as_secs_f64() * 1e3,
        cached_rls_dt.as_secs_f64() * 1e3,
        uncached_rls_dt.as_secs_f64() / cached_rls_dt.as_secs_f64().max(1e-9)
    );
}

/// P22: Wasm v2 `host_regex_match` thread-local `Arc<BoundedRegex>` cache vs per-call compile.
#[ignore]
#[test]
fn bench_p22_v2_regex_cached_vs_recompile() {
    let pat = r"^/api/v([0-9]+)/(orders|invoices|payments)/[a-f0-9-]{8,36}$";
    let text = "/api/v2/orders/deadbeef-1234-5678";
    let n = 10_000usize;

    let t0 = Instant::now();
    for _ in 0..n {
        let re = crate::regex_util::BoundedRegex::compile(pat, false).unwrap();
        black_box(re.is_match(text));
    }
    let before_dt = t0.elapsed();

    let _ = crate::regex_util::cached_arc(pat, false).unwrap();
    let t1 = Instant::now();
    for _ in 0..n {
        let re = crate::regex_util::cached_arc(pat, false).unwrap();
        black_box(re.is_match(text));
    }
    let after_dt = t1.elapsed();
    println!(
        "BENCH P22 v2_regex_match ({n} calls): compile={:.3} ms vs cached_arc={:.3} ms ({:.1}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P23: `serve_full` RGL `FastRequestPlan` native eval vs fresh Wasmtime instantiate.
#[ignore]
#[test]
fn bench_p23_serve_full_rgl_fast_plan_vs_wasm_instantiate() {
    let src = r#"
function on_request()
  if req.header("x-canary") == "1" then
    req.set_header("x-routed", "canary")
    return route.proxy("canary")
  end
  return route.pass()
end
"#;
    let compiler = crate::script::Compiler::new().unwrap();
    let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();
    let fast_plan = compiled.fast_request.as_ref().unwrap();
    let mut hm = http::HeaderMap::new();
    hm.insert("x-canary", http::HeaderValue::from_static("1"));
    let req = Arc::new(RequestData {
        method: "GET".into(),
        host: "app.test".into(),
        path: "/api/v1/items".into(),
        headers: crate::script::RequestHeaders::from_http(&hm),
        ..Default::default()
    });
    let n = 2_000usize;

    let t0 = Instant::now();
    for _ in 0..n {
        let (exec, out) = compiled.request_with_config(req.clone(), None).unwrap();
        black_box(out);
        drop(exec);
    }
    let before_dt = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..n {
        let out = fast_plan.eval_request_data(&req).unwrap();
        black_box(out);
    }
    let after_dt = t1.elapsed();
    println!(
        "BENCH P23 serve_full_rgl ({n} calls): wasm_instantiate={:.3} ms vs fast_plan={:.3} ms ({:.1}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P24: Lock-free O(1) equal-weight RoundRobin on E=500 endpoints across 8 threads.
#[ignore]
#[test]
fn bench_p24_backend_equal_rr_lockfree_500_endpoints() {
    let e = 500usize;
    let eps: Vec<Endpoint> = (0..e)
        .map(|i| Endpoint {
            address: SocketAddr::from(([10, 0, (i / 250) as u8, (i % 250) as u8], 8080)),
            weight: 1,
        })
        .collect();
    let backend = Arc::new(Backend::new(eps.clone(), false, "svc".into(), "svc".into()));
    let _ = backend.select(""); // warm fast_selection

    // Simulate legacy O(E) SWRR under single Mutex across 8 threads.
    let threads = 8usize;
    let per_thread = 25_000usize;
    let legacy_state = Arc::new(std::sync::Mutex::new(vec![0i128; e]));
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let st = legacy_state.clone();
            s.spawn(move || {
                for _ in 0..per_thread {
                    let mut cur = st.lock().unwrap();
                    let mut best = 0usize;
                    let mut best_w = i128::MIN;
                    for (idx, w) in cur.iter_mut().enumerate() {
                        *w += 1;
                        if *w > best_w {
                            best_w = *w;
                            best = idx;
                        }
                    }
                    cur[best] -= e as i128;
                    black_box(best);
                }
            });
        }
    });
    let before_dt = t0.elapsed();

    let t1 = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            let b = backend.clone();
            s.spawn(move || {
                for _ in 0..per_thread {
                    let lease = b.select("").unwrap();
                    black_box(lease.address);
                    drop(lease);
                }
            });
        }
    });
    let after_dt = t1.elapsed();
    println!(
        "BENCH P24 backend_rr_500ep_8t ({} ops): legacy_mutex_swrr={:.3} ms vs lockfree_o1={:.3} ms ({:.1}x speedup)",
        threads * per_thread,
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P25: mTLS keep-alive `Policy::authorize` cached vs uncached OpenSSL X.509 verify.
#[ignore]
#[test]
fn bench_p25_mtls_keepalive_verify_cached_vs_x509() {
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        stack::Stack,
        x509::{X509Builder, X509NameBuilder, X509StoreContext, extension::BasicConstraints},
    };
    let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name.append_entry_by_text("CN", "Bench CA").unwrap();
    let ca_name = ca_name.build();
    let mut ca_b = X509Builder::new().unwrap();
    ca_b.set_version(2).unwrap();
    ca_b.set_subject_name(&ca_name).unwrap();
    ca_b.set_issuer_name(&ca_name).unwrap();
    ca_b.set_pubkey(&ca_key).unwrap();
    ca_b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ca_b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    ca_b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let ca = ca_b.build();

    let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut leaf_name = X509NameBuilder::new().unwrap();
    leaf_name.append_entry_by_text("CN", "client").unwrap();
    let leaf_name = leaf_name.build();
    let mut leaf_b = X509Builder::new().unwrap();
    leaf_b.set_version(2).unwrap();
    leaf_b.set_subject_name(&leaf_name).unwrap();
    leaf_b.set_issuer_name(&ca_name).unwrap();
    leaf_b.set_pubkey(&leaf_key).unwrap();
    leaf_b
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    leaf_b
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    leaf_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let leaf = leaf_b.build();

    let mut policy = crate::security::mtls::Policy {
        mode: crate::security::mtls::Mode::Required,
        ..Default::default()
    };
    policy
        .set_ca(String::from_utf8(ca.to_pem().unwrap()).unwrap())
        .unwrap();
    let peer = crate::security::mtls::Peer::new(leaf, Stack::new().unwrap());
    let store = policy.store.as_ref().unwrap();
    let n = 5_000usize;

    let t0 = Instant::now();
    for _ in 0..n {
        let mut ctx = X509StoreContext::new().unwrap();
        let ok = ctx
            .init(store, &peer.leaf, &peer.chain, |c| c.verify_cert())
            .unwrap();
        assert!(ok);
        black_box(ok);
    }
    let before_dt = t0.elapsed();

    assert!(policy.authorize(Some(&peer)));
    let t1 = Instant::now();
    for _ in 0..n {
        black_box(policy.authorize(Some(&peer)));
    }
    let after_dt = t1.elapsed();
    println!(
        "BENCH P25 mtls_keepalive_authorize ({n} reqs): x509_verify={:.3} ms vs cached={:.3} ms ({:.1}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P28: Gateway `GatewayRegex` routing `RegexSet` vs linear `BoundedRegex::is_match` scan.
#[ignore]
#[test]
fn bench_p28_gateway_regex_set_vs_linear() {
    use crate::gateway::{
        routes::{Entry, ListenerRoutes, Routing},
        spec::Match,
    };
    let listen: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let n_routes = 256usize;
    let mut entries = Vec::with_capacity(n_routes);
    let mut regexes = Vec::with_capacity(n_routes);
    for i in 0..n_routes {
        let pat = format!(r"^/svc-{i}/v[0-9]+/items/[a-z0-9]+$");
        let re = crate::regex_util::BoundedRegex::compile(&pat, false).unwrap();
        regexes.push(re.clone());
        let route = Arc::new(Route {
            id: format!("r-{i}"),
            metrics: std::sync::OnceLock::new(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher: PathMatch::GatewayRegex(re),
            action: Action::Return {
                status: 200,
                text: "ok".into(),
            },
            settings: Default::default(),
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::new(),
        });
        entries.push(Entry {
            hostname: "api.test".into(),
            matcher: Match::default(),
            grpc: false,
            order: (
                format!("0:{:020}.000000000", 1_700_000_000 + i),
                "app".into(),
                format!("r-{i}"),
                0,
                0,
            ),
            route_id: format!("r-{i}"),
            route,
        });
    }
    let mut routing = Routing::default();
    routing.listeners = vec![ListenerRoutes {
        address: listen,
        hostname: "api.test".into(),
        entries,
    }];
    routing.reindex();

    let req = RequestData {
        method: "GET".into(),
        host: "api.test".into(),
        path: "/svc-255/v2/items/abc123".into(),
        ..Default::default()
    };
    let iters = 5_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let hit = regexes.iter().position(|re| re.is_match(&req.path));
        black_box(hit);
    }
    let before_dt = t0.elapsed();

    let t1 = Instant::now();
    for _ in 0..iters {
        let hit = routing.route(listen, &req);
        black_box(hit);
    }
    let after_dt = t1.elapsed();
    println!(
        "BENCH P28 gateway_regex_routing ({n_routes} routes, {iters} lookups): linear={:.3} ms vs regex_set={:.3} ms ({:.1}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

/// P30: `Jwt::verify` sharded verified-token cache vs full RS256 asymmetric verify.
#[ignore]
#[test]
fn bench_p30_jwt_verify_cached_vs_rs256() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pem = rsa.private_key_to_pem().unwrap();
    let n_b64 = openssl::base64::encode_block(&rsa.n().to_vec())
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned();
    let e_b64 = openssl::base64::encode_block(&rsa.e().to_vec())
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_owned();
    let jwks = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "kid": "k1",
            "use": "sig",
            "alg": "RS256",
            "n": n_b64,
            "e": e_b64
        }]
    })
    .to_string();
    let spec = crate::security::jwt::Spec {
        source: "file:///jwks.json".into(),
        issuer: "https://issuer.test".into(),
        audience: "api".into(),
        algorithm: "RS256".into(),
    };
    let jwt = crate::security::jwt::Jwt::from_bytes(spec, jwks.as_bytes()).unwrap();
    let mut hdr = Header::new(Algorithm::RS256);
    hdr.kid = Some("k1".into());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = serde_json::json!({
        "iss": "https://issuer.test",
        "aud": "api",
        "sub": "user-42",
        "exp": now + 3600
    });
    let token = encode(&hdr, &claims, &EncodingKey::from_rsa_pem(&pem).unwrap()).unwrap();
    let n = 2_000usize;

    // Uncached baseline: fresh Jwt instance (cold cache) per verify, or direct decode.
    let dec_key = jsonwebtoken::DecodingKey::from_rsa_components(&n_b64, &e_b64).unwrap();
    let mut val = jsonwebtoken::Validation::new(Algorithm::RS256);
    val.set_issuer(&["https://issuer.test"]);
    val.set_audience(&["api"]);
    let t0 = Instant::now();
    for _ in 0..n {
        let d = jsonwebtoken::decode::<BTreeMap<String, serde_json::Value>>(&token, &dec_key, &val)
            .unwrap();
        black_box(d);
    }
    let before_dt = t0.elapsed();

    let _ = jwt.verify(&token).unwrap();
    let t1 = Instant::now();
    for _ in 0..n {
        black_box(jwt.verify(&token).unwrap());
    }
    let after_dt = t1.elapsed();
    println!(
        "BENCH P30 jwt_verify_rs256 ({n} reqs): uncached_rs256={:.3} ms vs cached={:.3} ms ({:.1}x speedup)",
        before_dt.as_secs_f64() * 1e3,
        after_dt.as_secs_f64() * 1e3,
        before_dt.as_secs_f64() / after_dt.as_secs_f64().max(1e-9)
    );
}

const AGENT_PILOT_RGL: &str = r#"
function on_request()
    if not req.body_complete() then
        return route.pass()
    end
    if req.json_string_or("/query_type", "") ~= "dql_readonly" then
        return route.pass()
    end
    local ws = req.header_or("x-workspace-uuid", "anon")
    local salt = config.get_or("salt", "exp001")
    local bucket = cohort.bucket(ws, salt, 10000)
    local mirror_bps = config.int("mirror_bps", 500)
    local mode = req.arg_or("mode", "normal")
    if mode == "force" or bucket < mirror_bps then
        if backend.healthy("query-v2:8080") then
            route.add_mirror("query-v2:8080")
        end
        if backend.healthy("query-v3:8080") then
            route.add_mirror("query-v3:8080")
        end
        exp.set_reason("dql_readonly_shadow")
    end
    return route.pass()
end
"#;

/// P31: Agent RGL scheduling script evaluation (Wasmtime baseline vs native FastRequestPlan).
#[ignore]
#[test]
fn bench_p31_agent_rgl_eval() {
    let compiler = script::Compiler::for_runtime(4).unwrap();
    let compiled = compiler
        .from_bytes(AGENT_PILOT_RGL.as_bytes(), false)
        .unwrap();
    let cfg = Arc::new(
        script::PluginConfig::from_value(
            &serde_json::json!({"salt": "exp001", "mirror_bps": 10000}),
            None,
        )
        .unwrap(),
    );
    let mut hm = HeaderMap::new();
    hm.insert("x-workspace-uuid", "ws-tenant-42".parse().unwrap());
    let req = Arc::new(RequestData {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: "mode=normal&limit=100".into(),
        host: "query.observability.svc".into(),
        remote_addr: "10.0.1.7".into(),
        scheme: "http".into(),
        now_ms: 1_766_000_000_000,
        headers: script::RequestHeaders::from_http(&hm),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"dql_readonly","limit":100}"#),
            complete: true,
        }),
        backend_health: BTreeMap::from([
            ("query-v1:8080".into(), true),
            ("query-v2:8080".into(), true),
            ("query-v3:8080".into(), true),
        ]),
        ..Default::default()
    });
    let n = 20_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let out = compiled
            .eval_request_fast(black_box(req.clone()), black_box(Some(cfg.clone())))
            .unwrap();
        black_box(out.mirrors.len());
    }
    let dt_wasm = t0.elapsed();

    let fast = compiled
        .fast_request
        .as_deref()
        .expect("Agent pilot RGL must lower to FastRequestPlan");
    let health_fn = |_: &str| true;
    let t1 = Instant::now();
    for _ in 0..n {
        let out = fast
            .eval_request_with_config(black_box(&req), black_box(Some(&cfg)), Some(&health_fn))
            .unwrap();
        black_box(out.mirrors.len());
    }
    let dt_fast = t1.elapsed();

    // Also measure pure-routing/early-exit Agent RGL (non-matching query_type or header+config routing)
    let early_req = Arc::new(RequestData {
        method: "POST".into(),
        path: "/api/v1/query".into(),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"query_type":"write"}"#),
            complete: true,
        }),
        ..Default::default()
    });
    let t2 = Instant::now();
    for _ in 0..n {
        let out = compiled
            .eval_request_fast(black_box(early_req.clone()), black_box(Some(cfg.clone())))
            .unwrap();
        black_box(out.mirrors.len());
    }
    let dt_early_wasm = t2.elapsed();
    let t3 = Instant::now();
    for _ in 0..n {
        let out = fast
            .eval_request_with_config(
                black_box(&early_req),
                black_box(Some(&cfg)),
                Some(&health_fn),
            )
            .unwrap();
        black_box(out.mirrors.len());
    }
    let dt_early_fast = t3.elapsed();

    // Pure config + header + health routing (no SHA-256 / JSON): shows raw dispatch speedup.
    let cfg_rgl = r#"function on_request()
        if config.get_or("enabled", "true") == "false" then return route.pass() end
        if req.header_or("x-canary", "0") == "1" and backend.healthy("query-v2:8080") then
            route.add_mirror("query-v2:8080")
            exp.set_reason("canary_header")
        end
        return route.pass()
    end"#;
    let compiled_hdr = compiler.from_bytes(cfg_rgl.as_bytes(), false).unwrap();
    let fast_hdr = compiled_hdr.fast_request.as_deref().unwrap();
    let t4 = Instant::now();
    for _ in 0..n {
        let out = compiled_hdr
            .eval_request_fast(black_box(req.clone()), black_box(Some(cfg.clone())))
            .unwrap();
        black_box(out.decision);
    }
    let dt_hdr_wasm = t4.elapsed();
    let t5 = Instant::now();
    for _ in 0..n {
        let out = fast_hdr
            .eval_request_with_config(black_box(&req), black_box(Some(&cfg)), Some(&health_fn))
            .unwrap();
        black_box(out.decision);
    }
    let dt_hdr_fast = t5.elapsed();
    println!(
        "BENCH P31a agent_rgl_pilot (SHA256+JSON, {n} calls): wasm={:.3} ms ({:.3} us/op) vs fast={:.3} ms ({:.3} us/op) ({:.1}x speedup)",
        dt_wasm.as_secs_f64() * 1e3,
        dt_wasm.as_secs_f64() * 1e6 / n as f64,
        dt_fast.as_secs_f64() * 1e3,
        dt_fast.as_secs_f64() * 1e6 / n as f64,
        dt_wasm.as_secs_f64() / dt_fast.as_secs_f64().max(1e-12),
    );
    println!(
        "BENCH P31b agent_rgl_early_exit ({n} calls): wasm={:.3} ms ({:.3} us/op) vs fast={:.3} ms ({:.3} us/op) ({:.1}x speedup)",
        dt_early_wasm.as_secs_f64() * 1e3,
        dt_early_wasm.as_secs_f64() * 1e6 / n as f64,
        dt_early_fast.as_secs_f64() * 1e3,
        dt_early_fast.as_secs_f64() * 1e6 / n as f64,
        dt_early_wasm.as_secs_f64() / dt_early_fast.as_secs_f64().max(1e-12),
    );
    println!(
        "BENCH P31c agent_rgl_config_header_health ({n} calls): wasm={:.3} ms ({:.3} us/op) vs fast={:.3} ms ({:.3} us/op) ({:.1}x speedup)",
        dt_hdr_wasm.as_secs_f64() * 1e3,
        dt_hdr_wasm.as_secs_f64() * 1e6 / n as f64,
        dt_hdr_fast.as_secs_f64() * 1e3,
        dt_hdr_fast.as_secs_f64() * 1e6 / n as f64,
        dt_hdr_wasm.as_secs_f64() / dt_hdr_fast.as_secs_f64().max(1e-12),
    );
}

/// P32: Per-request `Backend::is_healthy_for_routing` across 3 backends x 500 endpoints.
#[ignore]
#[test]
fn bench_p32_backend_health_routing() {
    let make_backend = |tag: u8| {
        let endpoints: Vec<_> = (0..500u16)
            .map(|i| Endpoint {
                address: format!("10.{tag}.{}.{}:8080", i / 250, (i % 250) + 1)
                    .parse()
                    .unwrap(),
                weight: 1,
            })
            .collect();
        Arc::new(Backend::new(
            endpoints,
            false,
            format!("q-v{tag}"),
            format!("q-v{tag}:8080"),
        ))
    };
    let backends = [make_backend(1), make_backend(2), make_backend(3)];
    let n = 10_000usize;
    let t0 = Instant::now();
    let mut healthy = 0usize;
    for _ in 0..n {
        for b in &backends {
            healthy += usize::from(black_box(b.is_healthy_for_routing()));
        }
    }
    black_box(healthy);
    let dt = t0.elapsed();
    println!(
        "BENCH P32 backend_health_routing (3x500 endpoints, {n} reqs): {:.3} ms ({:.3} us/req)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P33: Mirror HTTP client acquisition (per-request ClientBuilder vs cached pooled client).
#[ignore]
#[test]
fn bench_p33_mirror_client_acquire() {
    let transport = crate::upstream::Transport::default();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let backend = Backend::new(
        vec![Endpoint {
            address: addr,
            weight: 1,
        }],
        false,
        "q-v2".into(),
        "q-v2:8080".into(),
    );
    let n = 500usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let client = transport
            .client_builder_for(false)
            .unwrap()
            .timeout(Duration::from_secs(5))
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        black_box(client);
    }
    let dt_before = t0.elapsed();
    // Warm OnceLock once, then measure steady-state pooled mirror client acquisition.
    let _ = backend.mirror_client(&transport, None, addr).unwrap();
    let m = 200_000usize;
    let t1 = Instant::now();
    for _ in 0..m {
        let client = backend.mirror_client(&transport, None, addr).unwrap();
        black_box(client);
    }
    let dt_after = t1.elapsed();
    let before_us = dt_before.as_secs_f64() * 1e6 / n as f64;
    let after_us = dt_after.as_secs_f64() * 1e6 / m as f64;
    println!(
        "BENCH P33a mirror_client_http: build={before_us:.3} us/req vs pooled={after_us:.5} us/req ({:.0}x speedup)",
        before_us / after_us.max(1e-9)
    );

    // TLS mirror client: building TLS stack per request vs cached TLS client.
    let tls_backend = Backend::new(
        vec![Endpoint {
            address: addr,
            weight: 1,
        }],
        true,
        "query-v2.observability.svc".into(),
        "query-v2.observability.svc:8443".into(),
    );
    let k = 20usize;
    let t2 = Instant::now();
    for _ in 0..k {
        let client = transport
            .client_builder_for(true)
            .unwrap()
            .resolve("query-v2.observability.svc", addr)
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        black_box(client);
    }
    let dt_tls_before = t2.elapsed();
    let _ = tls_backend
        .mirror_client(&transport, Some("query-v2.observability.svc"), addr)
        .unwrap();
    let t3 = Instant::now();
    for _ in 0..m {
        let client = tls_backend
            .mirror_client(&transport, Some("query-v2.observability.svc"), addr)
            .unwrap();
        black_box(client);
    }
    let dt_tls_after = t3.elapsed();
    let tls_before_us = dt_tls_before.as_secs_f64() * 1e6 / k as f64;
    let tls_after_us = dt_tls_after.as_secs_f64() * 1e6 / m as f64;
    println!(
        "BENCH P33b mirror_client_tls: build={tls_before_us:.2} us/req vs cached={tls_after_us:.5} us/req ({:.0}x speedup)",
        tls_before_us / tls_after_us.max(1e-9)
    );
}

/// P34: W3C `merge_baggage` anti-spoofing + staining hot path.
#[ignore]
#[test]
fn bench_p34_staining_and_baggage() {
    let existing = Some("user_tier=gold, rgnix.variant=spoofed, tenant=acme, rgnix.exp_id=bad");
    let entries = [
        ("rgnix.traffic_type", "primary"),
        ("rgnix.variant", "baseline"),
        ("rgnix.service_version", "v1.59.1"),
        ("rgnix.exp_id", "exp-20261224-001"),
        ("rgnix.pair_id", "01948a0f123456789abcdef012345678"),
    ];
    let n = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..n {
        let out = crate::otlp::propagation::merge_baggage(black_box(existing), black_box(&entries));
        black_box(out);
    }
    let dt = t0.elapsed();
    println!(
        "BENCH P34 merge_baggage ({n} calls): {:.3} ms ({:.3} us/op)",
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / n as f64
    );
}

/// P35: `verify_rgl` corpus diff on 500 requests.
#[ignore]
#[test]
fn bench_p35_verify_corpus_diff() {
    let corpus: Vec<script::tools::TestRequest> = (0..500usize)
        .map(|i| script::tools::TestRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: "mode=normal".into(),
            headers: BTreeMap::from([(
                "x-workspace-uuid".into(),
                script::tools::HeaderValueSpec::One(format!("ws-{i}")),
            )]),
            body: Some(r#"{"query_type":"dql_readonly","limit":50}"#.into()),
            body_complete: true,
            healthy_backends: vec!["query-v2:8080".into(), "query-v3:8080".into()],
            ..Default::default()
        })
        .collect();
    let t0 = Instant::now();
    let report = script::agent::verify_rgl(script::agent::VerifyInput {
        source: AGENT_PILOT_RGL.into(),
        params: Some(serde_json::json!({"salt": "exp001", "mirror_bps": 2000})),
        contract: None,
        strict: true,
        tests: None,
        fuzz_cases: 0,
        max_fuel_pct: 50.0,
        before_source: Some(AGENT_PILOT_RGL.into()),
        before_params: Some(serde_json::json!({"salt": "exp001", "mirror_bps": 500})),
        corpus: Some(corpus),
        validate_admin_url: None,
        validate_token_file: None,
        validate_ca_file: None,
        validate_manifest_yaml: None,
    })
    .unwrap();
    let dt = t0.elapsed();
    assert!(report.ok);
    let diff = report.diff.unwrap();
    println!(
        "BENCH P35 verify_corpus_diff (500 reqs x 2 versions, changed={}): {:.3} ms ({:.2} us/req)",
        diff.changed,
        dt.as_secs_f64() * 1e3,
        dt.as_secs_f64() * 1e6 / 500.0
    );
}
