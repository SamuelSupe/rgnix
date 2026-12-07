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
