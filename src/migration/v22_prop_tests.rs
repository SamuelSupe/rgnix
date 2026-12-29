use super::{ingress, modsec};
use crate::{
    backend::Backend,
    diagnostics::{
        auth::{Principal, Role},
        ui,
    },
    model::{Action, Endpoint, Listener, PathMatch, Route, RuntimeSnapshot, VirtualHost},
    runtime::Shared,
};
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Instant};

fn build_ingress_bench_objects(primary_count: usize) -> Vec<Value> {
    let mut items = Vec::with_capacity(primary_count * 3 + 200);
    for i in 0..primary_count {
        items.push(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": format!("svc-{i}"), "namespace": "prod" },
            "spec": {
                "ports": [
                    { "name": "http", "port": 8080 },
                    { "name": "grpc", "port": 9090 }
                ]
            }
        }));
    }
    for i in 0..200 {
        items.push(json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": format!("hdrs-{i}"), "namespace": "prod" },
            "data": {
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff"
            }
        }));
    }
    for i in 0..primary_count {
        items.push(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {
                "name": format!("app-{i}"),
                "namespace": "prod",
                "annotations": {
                    "nginx.ingress.kubernetes.io/limit-rps": "100",
                    "nginx.ingress.kubernetes.io/enable-cors": "true",
                    "nginx.ingress.kubernetes.io/cors-allow-origin": "https://app.example.com",
                    "nginx.ingress.kubernetes.io/custom-headers": format!("prod/hdrs-{}", i % 200),
                    "nginx.ingress.kubernetes.io/auth-url": format!("http://auth-{}.prod.svc.cluster.local:8080/verify", i % 10)
                }
            },
            "spec": {
                "rules": [{
                    "host": format!("app-{i}.example.com"),
                    "http": {
                        "paths": [{
                            "path": format!("/v1/app-{i}"),
                            "pathType": "Prefix",
                            "backend": {
                                "service": {
                                    "name": format!("svc-{i}"),
                                    "port": { "name": "http" }
                                }
                            }
                        }]
                    }
                }]
            }
        }));
        items.push(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {
                "name": format!("app-{i}-canary"),
                "namespace": "prod",
                "annotations": {
                    "nginx.ingress.kubernetes.io/canary": "true",
                    "nginx.ingress.kubernetes.io/canary-weight": "20",
                    "nginx.ingress.kubernetes.io/canary-by-header": "X-Canary",
                    "nginx.ingress.kubernetes.io/canary-by-header-value": "always"
                }
            },
            "spec": {
                "rules": [{
                    "host": format!("app-{i}.example.com"),
                    "http": {
                        "paths": [{
                            "path": format!("/v1/app-{i}"),
                            "pathType": "Prefix",
                            "backend": {
                                "service": {
                                    "name": format!("svc-{i}"),
                                    "port": { "name": "http" }
                                }
                            }
                        }]
                    }
                }]
            }
        }));
    }
    items
}

fn build_modsec_5000_rules() -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(5000 * 140);
    s.push_str("SecRuleEngine On\n");
    s.push_str("SecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.paranoia_level=2,setvar:tx.inbound_anomaly_score_threshold=15\"\n");
    s.push_str("SecRule REMOTE_ADDR \"@ipMatch 10.0.0.0/8,192.168.1.5\" \"id:900001,phase:1,pass,allow\"\n");
    for i in 0..5000usize {
        let id = 100_000 + i;
        match i % 10 {
            0..=4 => {
                let _ = writeln!(
                    s,
                    "SecRule REQUEST_URI|ARGS|REQUEST_HEADERS:User-Agent \"@rx (?i)(union[\\s]+select|script[\\s]*>|eval\\(|pattern_{i})\" \\\n    \"id:{id},phase:2,deny,status:403,t:none,t:lowercase,severity:'CRITICAL',tag:'attack-sqli',msg:'CRS rule {i}'\""
                );
            }
            5 => {
                let _ = writeln!(
                    s,
                    "SecRule REQUEST_HEADERS:User-Agent \"@pm sqlmap nikto acunetix nuclei masscan\" \"id:{id},phase:1,block,severity:'WARNING',tag:'automation-scanner'\""
                );
            }
            6 => {
                let _ = writeln!(
                    s,
                    "SecRule ARGS \"@contains ../etc/passwd_{i}\" \"id:{id},phase:2,deny,severity:'ERROR',tag:'attack-lfi'\""
                );
            }
            7 => {
                let _ = writeln!(
                    s,
                    "SecRule REQUEST_URI \"@beginsWith /admin/secret/{i}\" \"id:{id},phase:1,chain,deny,severity:'CRITICAL',tag:'attack-rce'\""
                );
                let _ = writeln!(s, "SecRule REQUEST_HEADERS:X-Debug \"@streq 1\" \"t:none\"");
            }
            8 => {
                let _ = writeln!(
                    s,
                    "SecRule RESPONSE_BODY \"@rx leak_{i}\" \"id:{id},phase:4,deny,severity:'WARNING'\""
                );
            }
            _ => {
                let _ = writeln!(
                    s,
                    "SecRule ARGS \"@detectSQLi\" \"id:{id},phase:2,block,tag:'attack-sqli'\""
                );
            }
        }
    }
    s
}

fn build_topology_2000_snapshot() -> (Arc<Shared>, RuntimeSnapshot, Principal) {
    let listeners: Vec<Listener> = (0..4)
        .map(|i| Listener::for_test(&format!("127.0.0.1:{}", 18080 + i), i % 2 == 1))
        .collect();
    let mut snap = RuntimeSnapshot::empty(listeners.clone());
    for b in 0..500usize {
        let eps: Vec<Endpoint> = (0..4)
            .map(|e| {
                let addr: SocketAddr = format!("10.{}.{}.{}:8080", (b / 250) + 1, b % 250, e + 1)
                    .parse()
                    .unwrap();
                Endpoint {
                    address: addr,
                    weight: 1,
                }
            })
            .collect();
        snap.backends.insert(
            format!("prod/svc-{b}:8080"),
            Arc::new(Backend::new(
                eps,
                b % 3 == 0,
                format!("svc-{b}.prod.svc"),
                format!("svc-{b}.prod.svc"),
            )),
        );
    }
    for h in 0..200usize {
        let mut routes = Vec::with_capacity(10);
        for r in 0..10usize {
            let idx = h * 10 + r;
            let mut route = Route::for_test(
                &format!("prod/route-{idx}:0"),
                PathMatch::GatewayPrefix(format!("/api/v1/svc-{idx}")),
            );
            route.namespace = Some("prod".into());
            route.action = Action::Proxy {
                backend: format!("prod/svc-{}:8080", idx % 500),
                uri: None,
            };
            routes.push(Arc::new(route));
        }
        snap.hosts.push(VirtualHost {
            listener: listeners[h % 4].address,
            names: vec![format!("app-{h}.example.com")],
            default: false,
            ingress: false,
            routes,
            rewrites: vec![],
        });
    }
    snap.reindex();
    let shared = Shared::for_test(snap.clone());
    let principal = Principal {
        name: "admin".into(),
        role: Role::Writer,
        namespaces: None,
    };
    (shared, snap, principal)
}

#[test]
#[ignore]
fn bench_v22_migrate_and_topology() {
    // 1. Ingress migration: 1000 Ingresses (500 primary + 500 canary) + 500 Services + 200 ConfigMaps
    let items = build_ingress_bench_objects(500);
    let dir = tempfile::tempdir().unwrap();
    let json_path = dir.path().join("ingresses.json");
    let yaml_path = dir.path().join("ingresses.yaml");
    let list_val = json!({ "apiVersion": "v1", "kind": "List", "items": items });
    std::fs::write(&json_path, serde_json::to_vec(&list_val).unwrap()).unwrap();
    let mut yaml_buf = String::new();
    for obj in items {
        yaml_buf.push_str("---\n");
        yaml_buf.push_str(&serde_yaml_ng::to_string(&obj).unwrap());
    }
    std::fs::write(&yaml_path, yaml_buf).unwrap();

    // Warmup
    let r_json = ingress::convert(&json_path, None, "rgnix", "edge", "default", true).unwrap();
    assert_eq!(r_json["compatible"], true, "json report: {r_json}");
    let r_yaml = ingress::convert(&yaml_path, None, "rgnix", "edge", "default", true).unwrap();
    assert_eq!(r_yaml["compatible"], true, "yaml report: {r_yaml}");

    let iters = 5;
    let t0 = Instant::now();
    for _ in 0..iters {
        let rep = ingress::convert(&json_path, None, "rgnix", "edge", "default", true).unwrap();
        std::hint::black_box(rep);
    }
    let json_ms = t0.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    let t1 = Instant::now();
    for _ in 0..iters {
        let rep = ingress::convert(&yaml_path, None, "rgnix", "edge", "default", true).unwrap();
        std::hint::black_box(rep);
    }
    let yaml_ms = t1.elapsed().as_secs_f64() * 1000.0 / iters as f64;

    // 2. ModSec parsing: 5000 OWASP CRS-like rules
    let modsec_conf = build_modsec_5000_rules();
    let warm = modsec::translate_modsec_text(&modsec_conf);
    assert_eq!(warm.custom_rules.len(), 64);

    let mod_iters = 5;
    let t2 = Instant::now();
    for _ in 0..mod_iters {
        let tr = modsec::translate_modsec_text(&modsec_conf);
        std::hint::black_box(tr);
    }
    let modsec_ms = t2.elapsed().as_secs_f64() * 1000.0 / mod_iters as f64;

    // 3. Topology payload: 2000 routes, 500 backends (2000 endpoints)
    let (shared, snap, principal) = build_topology_2000_snapshot();
    let warm_bytes = ui::topology_json(&shared, &snap, &principal).len();

    let topo_iters = 50;
    let t3 = Instant::now();
    for _ in 0..topo_iters {
        let bytes = ui::topology_json(&shared, &snap, &principal);
        std::hint::black_box(bytes);
    }
    let topo_ms = t3.elapsed().as_secs_f64() * 1000.0 / topo_iters as f64;

    println!(
        "BENCH_RESULT ingress_1000_json={json_ms:.3}ms ({:.1}us/ingress) ingress_1000_yaml={yaml_ms:.3}ms ({:.1}us/ingress) modsec_5000={modsec_ms:.3}ms ({:.2}us/rule) topology_2000={topo_ms:.3}ms ({:.2}us/route, payload_bytes={warm_bytes})",
        json_ms * 1000.0 / 1000.0,
        yaml_ms * 1000.0 / 1000.0,
        modsec_ms * 1000.0 / 5000.0,
        topo_ms * 1000.0 / 2000.0,
    );
}

// =============================================================================
// Deterministic PRNG + Shrinking Property Test Suite (Mandate #4)
// =============================================================================

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() as usize) % (hi - lo + 1)
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[(self.next_u64() as usize) % items.len()]
    }
}

/// Deterministic shrinking driver: if `prop` fails on `initial`, shrinks via `shrink_fn` to a
/// minimal failing witness before panicking.
fn check_with_shrink<T: Clone + std::fmt::Debug>(
    name: &str,
    initial: T,
    shrink_fn: impl Fn(&T) -> Vec<T>,
    prop: impl Fn(&T) -> Result<(), String>,
) {
    let Err(mut last_err) = prop(&initial) else {
        return;
    };
    let mut best = initial;
    for _ in 0..64 {
        let mut improved = false;
        for cand in shrink_fn(&best) {
            if let Err(err) = prop(&cand) {
                best = cand;
                last_err = err;
                improved = true;
                break;
            }
        }
        if !improved {
            break;
        }
    }
    panic!("property `{name}` failed after shrinking to minimal witness {best:?}: {last_err}");
}

fn shrink_pairs(xs: &[(u32, u32)]) -> Vec<Vec<(u32, u32)>> {
    let mut out = Vec::new();
    if xs.len() > 1 {
        for i in 0..xs.len() {
            let mut v = xs.to_vec();
            v.remove(i);
            out.push(v);
        }
    }
    for (i, &(w, t)) in xs.iter().enumerate() {
        if w > 0 {
            let mut v = xs.to_vec();
            v[i] = (w / 2, t);
            out.push(v);
        }
        if t > 1 {
            let mut v = xs.to_vec();
            v[i] = (w, t / 2);
            out.push(v);
        }
    }
    out
}

fn convert_yaml(yaml: &str, crd: bool) -> (Value, Option<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("in.yaml");
    let dst = dir.path().join("out.yaml");
    std::fs::write(&src, yaml).unwrap();
    let report = ingress::convert(&src, Some(&dst), "rgnix", "edge", "prod", crd).unwrap();
    let emitted = dst
        .exists()
        .then(|| serde_yaml_ng::from_str(&std::fs::read_to_string(&dst).unwrap()).unwrap());
    (report, emitted)
}

#[test]
fn prop_canary_weight_conservation_and_lcm_scales() {
    let mut rng = Rng::new(0x5EED_CA4A);
    let totals = [
        0u32, 1, 10, 25, 100, 200, 1000, 10_000, 1_000_000, 1_000_001,
    ];
    let gcd = |mut a: u128, mut b: u128| {
        while b != 0 {
            (a, b) = (b, a % b);
        }
        a
    };

    for _ in 0..500 {
        let len = rng.range(1, 5);
        let entries: Vec<(u32, u32)> = (0..len)
            .map(|_| {
                let t = *rng.pick(&totals);
                let w = match rng.range(0, 5) {
                    0 => 0,
                    1 => t,
                    2 => t.saturating_add(1),
                    _ => {
                        if t == 0 {
                            1
                        } else {
                            (rng.next_u64() as u32) % (t + 1)
                        }
                    }
                };
                (w, t)
            })
            .collect();

        check_with_shrink(
            "canary_weight_conservation",
            entries,
            |xs| shrink_pairs(xs),
            |xs| {
                // Exact arbitrary-precision oracle over u128
                let mut valid = !xs.is_empty();
                let mut lcm = 1u128;
                for &(w, t) in xs {
                    if t == 0 || t > 1_000_000 || w > t {
                        valid = false;
                        break;
                    }
                    let g = gcd(lcm, u128::from(t));
                    lcm = (lcm / g) * u128::from(t);
                    if lcm > 1_000_000 {
                        valid = false;
                        break;
                    }
                }
                let mut scaled_sum = 0u128;
                if valid {
                    for &(w, t) in xs {
                        scaled_sum += u128::from(w) * (lcm / u128::from(t));
                    }
                    if scaled_sum > lcm {
                        valid = false;
                    }
                }

                match (valid, ingress::compute_canary_weights(xs)) {
                    (true, Ok((pw, sws, com))) => {
                        if u128::from(com) != lcm {
                            return Err(format!("lcm mismatch: got {com}, expected {lcm}"));
                        }
                        if sws.len() != xs.len() {
                            return Err("scaled vec len mismatch".into());
                        }
                        let sum: u128 =
                            u128::from(pw) + sws.iter().map(|&x| u128::from(x)).sum::<u128>();
                        if sum != u128::from(com) {
                            return Err(format!("weight conservation broken: {sum} != {com}"));
                        }
                        Ok(())
                    }
                    (false, Err(_)) => Ok(()),
                    (true, Err(e)) => Err(format!("valid input rejected: {e:#}")),
                    (false, Ok(res)) => Err(format!("invalid input accepted: {res:?}")),
                }
            },
        );
    }

    // End-to-end mixed-scale YAML: 10/100 + 50/1000 => primary=850, c1=100, c2=50
    let yaml = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: { name: pri, namespace: prod }
spec:
  rules: [{ host: app.test, http: { paths: [{ path: /api, pathType: Prefix, backend: { service: { name: v1, port: { number: 80 } } } }] } }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: c1
  namespace: prod
  annotations: { nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-weight: "10", nginx.ingress.kubernetes.io/canary-weight-total: "100" }
spec:
  rules: [{ host: app.test, http: { paths: [{ path: /api, pathType: Prefix, backend: { service: { name: v2, port: { number: 80 } } } }] } }]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: c2
  namespace: prod
  annotations: { nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-weight: "50", nginx.ingress.kubernetes.io/canary-weight-total: "1000" }
spec:
  rules: [{ host: app.test, http: { paths: [{ path: /api, pathType: Prefix, backend: { service: { name: v3, port: { number: 80 } } } }] } }]
"#;
    let (rep, out) = convert_yaml(yaml, true);
    assert_eq!(rep["compatible"], true, "report: {rep}");
    let route = out.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "HTTPRoute")
        .unwrap()
        .clone();
    let refs = route["spec"]["rules"][0]["backendRefs"].as_array().unwrap();
    assert_eq!(refs[0]["weight"], 850);
    assert_eq!(refs[1]["weight"], 100);
    assert_eq!(refs[2]["weight"], 50);

    // Zero weight-total & sum > total MUST produce blockers
    for bad_ann in [
        r#"nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-weight: "10", nginx.ingress.kubernetes.io/canary-weight-total: "0""#,
        r#"nginx.ingress.kubernetes.io/canary: "true", nginx.ingress.kubernetes.io/canary-weight: "120", nginx.ingress.kubernetes.io/canary-weight-total: "100""#,
    ] {
        let bad = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {{ name: p, namespace: prod }}\nspec:\n  rules: [{{ host: a.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: v1, port: {{ number: 80 }} }} }} }}] }} }}]\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: c\n  namespace: prod\n  annotations: {{ {bad_ann} }}\nspec:\n  rules: [{{ host: a.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: v2, port: {{ number: 80 }} }} }} }}] }} }}]\n"
        );
        let (r, _) = convert_yaml(&bad, true);
        assert_eq!(r["compatible"], false, "should block: {bad_ann}");
    }
}

#[test]
fn prop_canary_header_and_cookie_both_preserved_and_validated() {
    let mut rng = Rng::new(0xC00C_1E55);
    let hdrs = ["X-Canary", "X-Beta-Group", "X-Release-Ring"];
    let cookies = ["canary", "beta_ring", "ab-test-1"];
    for i in 0..30 {
        let h = *rng.pick(&hdrs);
        let ck = *rng.pick(&cookies);
        let use_pat = i % 2 == 0;
        let extra = if use_pat {
            format!(r#"nginx.ingress.kubernetes.io/canary-by-header-pattern: "^(yes|beta-{i})$""#)
        } else {
            format!(r#"nginx.ingress.kubernetes.io/canary-by-header-value: "v{i}""#)
        };
        let yaml = format!(
            r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {{ name: pri, namespace: prod }}
spec:
  rules: [{{ host: app.test, http: {{ paths: [{{ path: /v1, pathType: Prefix, backend: {{ service: {{ name: v1, port: {{ number: 80 }} }} }} }}] }} }}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: can
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/canary: "true"
    nginx.ingress.kubernetes.io/canary-by-header: "{h}"
    {extra}
    nginx.ingress.kubernetes.io/canary-by-cookie: "{ck}"
    nginx.ingress.kubernetes.io/canary-weight: "15"
spec:
  rules: [{{ host: app.test, http: {{ paths: [{{ path: /v1, pathType: Prefix, backend: {{ service: {{ name: v2, port: {{ number: 80 }} }} }} }}] }} }}]
"#
        );
        let (rep, out) = convert_yaml(&yaml, true);
        assert_eq!(rep["compatible"], true, "report: {rep}");
        let route = out.unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["kind"] == "HTTPRoute")
            .unwrap()
            .clone();
        let rules = route["spec"]["rules"].as_array().unwrap();
        assert_eq!(
            rules.len(),
            3,
            "must emit header rule + cookie rule + weighted rule"
        );
        assert_eq!(rules[0]["matches"][0]["headers"][0]["name"], h);
        assert_eq!(rules[1]["matches"][0]["headers"][0]["name"], "cookie");
        assert_eq!(rules[2]["backendRefs"][0]["weight"], 85);
        assert_eq!(rules[2]["backendRefs"][1]["weight"], 15);
    }

    // Broken canary backend & invalid header/cookie/regex MUST all block
    let bad_cases = [
        (
            r#"nginx.ingress.kubernetes.io/canary-by-header: "Bad Header""#,
            r#"number: 80"#,
        ),
        (
            r#"nginx.ingress.kubernetes.io/canary-by-cookie: "bad;cookie""#,
            r#"number: 80"#,
        ),
        (
            r#"nginx.ingress.kubernetes.io/canary-by-header: "X-A", nginx.ingress.kubernetes.io/canary-by-header-pattern: "(?=pcre)""#,
            r#"number: 80"#,
        ),
        (
            r#"nginx.ingress.kubernetes.io/canary-weight: "10""#,
            r#"name: nonexistent-port"#,
        ),
    ];
    for (ann, port) in bad_cases {
        let yaml = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {{ name: p, namespace: prod }}\nspec:\n  rules: [{{ host: h.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: v1, port: {{ number: 80 }} }} }} }}] }} }}]\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: c\n  namespace: prod\n  annotations: {{ nginx.ingress.kubernetes.io/canary: \"true\", {ann} }}\nspec:\n  rules: [{{ host: h.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: v2, port: {{ {port} }} }} }} }}] }} }}]\n"
        );
        let (r, _) = convert_yaml(&yaml, true);
        assert_eq!(
            r["compatible"], false,
            "expected blocker for {ann} / {port}"
        );
    }
}

#[test]
fn prop_auth_url_rejects_ssrf_cross_ns_ip_userinfo_crlf() {
    let mut rng = Rng::new(0xA07B_55AF);
    let adversarial = [
        "http://127.0.0.1:8080/auth",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]:8080/auth",
        "https://auth.other-ns.svc.cluster.local/verify",
        "https://auth.other-ns.svc/verify",
        "https://auth.other-ns/verify",
        "https://attacker.prod.evil.com/verify",
        "https://auth.prod.svc.evil.local/verify",
        "ftp://auth.prod.svc.cluster.local/verify",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "http://user:pass@auth.prod.svc.cluster.local/verify",
        "http://auth.prod.svc.cluster.local/verify?next=evil",
        "http://auth.prod.svc.cluster.local/verify#frag",
        "http://auth.prod.svc.cluster.local/verify\r\nX-Injected: 1",
        "http://auth.prod.svc.cluster.local/ver ify",
        "http://BAD_SVC.prod.svc.cluster.local/verify",
        "http://auth.prod.svc.cluster.local:0/verify",
        "http://auth.prod../verify",
        "http://auth.prod.svc.cluster.local../verify",
        "",
    ];
    for url in adversarial {
        assert!(
            ingress::parse_auth_url(url, "prod").is_err(),
            "SSRF/malformed auth-url must be rejected: {url:?}"
        );
    }

    // Randomized adversarial mutation sweep
    let schemes = ["http", "https", "ftp", "ws", "gopher"];
    let hosts = [
        "127.0.0.1",
        "[::1]",
        "10.0.0.1",
        "auth.other.svc.cluster.local",
        "auth.prod.attacker.com",
        "evil.com",
        "svc.prod.svc.cluster.local",
        "svc.prod.svc",
        "svc.prod",
        "svc",
    ];
    let tails = [
        "/verify",
        "/v1/auth",
        "/",
        "/verify?a=1",
        "/verify#x",
        "/verify\r\nHost: evil",
    ];
    for _ in 0..300 {
        let sch = *rng.pick(&schemes);
        let ui = if rng.range(0, 4) == 0 { "u:p@" } else { "" };
        let h = *rng.pick(&hosts);
        let port = if rng.range(0, 1) == 0 { ":8443" } else { "" };
        let tail = *rng.pick(&tails);
        let raw = format!("{sch}://{ui}{h}{port}{tail}");
        let expected_ok = matches!(sch, "http" | "https")
            && ui.is_empty()
            && matches!(
                h,
                "svc" | "svc.prod" | "svc.prod.svc" | "svc.prod.svc.cluster.local"
            )
            && matches!(tail, "/verify" | "/v1/auth" | "/");
        match (expected_ok, ingress::parse_auth_url(&raw, "prod")) {
            (true, Ok(out)) => {
                crate::ingress::policy::auth_service(&out).unwrap_or_else(|e| {
                    panic!("accepted `{raw}` -> `{out}` failed auth_service: {e}")
                });
            }
            (false, Err(_)) => {}
            (exp, got) => panic!("parse_auth_url({raw:?}) expected_ok={exp}, got={got:?}"),
        }
    }
}

#[test]
fn prop_ingress_annotations_reject_injection_and_invalid_policies() {
    let bad_anns = [
        (
            "nginx.ingress.kubernetes.io/permanent-redirect",
            "javascript:alert(1)",
        ),
        (
            "nginx.ingress.kubernetes.io/temporal-redirect",
            "http://u:p@example.com/a",
        ),
        (
            "nginx.ingress.kubernetes.io/permanent-redirect",
            "https://ok.test/a\r\nX-Evil: 1",
        ),
        (
            "nginx.ingress.kubernetes.io/session-cookie-name",
            "BAD;COOKIE",
        ),
        ("nginx.ingress.kubernetes.io/session-cookie-name", "A=B"),
        ("nginx.ingress.kubernetes.io/upstream-hash-by", "$evil_var"),
        (
            "nginx.ingress.kubernetes.io/proxy-ssl-secret",
            "other-ns/tls-client",
        ),
        (
            "nginx.ingress.kubernetes.io/proxy-ssl-secret",
            "BAD_SECRET_NAME!",
        ),
        ("nginx.ingress.kubernetes.io/proxy-ssl-name", "bad host\r\n"),
        ("nginx.ingress.kubernetes.io/limit-rpm", "0"),
        ("nginx.ingress.kubernetes.io/limit-rps", "0"),
        ("nginx.ingress.kubernetes.io/limit-burst-multiplier", "0"),
        (
            "nginx.ingress.kubernetes.io/rewrite-target",
            "//evil.com/path",
        ),
        ("nginx.ingress.kubernetes.io/rewrite-target", "/ok?q=1"),
        ("nginx.ingress.kubernetes.io/rewrite-target", "/$1"),
        (
            "nginx.ingress.kubernetes.io/auth-response-headers",
            "X-Good,Bad Header",
        ),
        ("nginx.ingress.kubernetes.io/backend-protocol", "FTP"),
        ("nginx.ingress.kubernetes.io/proxy-body-size", "not-a-size"),
        ("nginx.ingress.kubernetes.io/proxy-body-size", "2048g"),
        ("nginx.ingress.kubernetes.io/ssl-redirect", "bogus"),
        ("nginx.ingress.kubernetes.io/ssl-redirect", "true\r\n"),
        ("nginx.ingress.kubernetes.io/force-ssl-redirect", "yes"),
        ("rgnix.io/allow-cidrs", "not-a-cidr"),
        ("rgnix.io/client-max-body-size", "bogus-size"),
    ];
    for (k, v) in bad_anns {
        let yaml = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\n  namespace: prod\n  annotations:\n    {k}: {}\nspec:\n  rules: [{{ host: app.test, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}] }} }}]\n",
            serde_json::to_string(v).unwrap()
        );
        let (rep, _) = convert_yaml(&yaml, true);
        assert_eq!(rep["compatible"], false, "must reject {k}={v:?}: {rep}");
    }

    // ssl-redirect "1"/"0"/"ON"/"OFF" normalize to strict "true"/"false" accepted by policy.rs
    for (raw, norm) in [
        ("1", "true"),
        ("ON", "true"),
        ("0", "false"),
        ("OFF", "false"),
    ] {
        let yaml = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-redirect: \"{raw}\"\nspec:\n  rules: [{{ host: app.test, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: web, port: {{ number: 80 }} }} }} }}] }} }}]\n"
        );
        let (rep, out) = convert_yaml(&yaml, true);
        assert_eq!(rep["compatible"], true, "must accept {raw}: {rep}");
        let rt = out.unwrap()["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["kind"] == "HTTPRoute")
            .unwrap()
            .clone();
        assert_eq!(rt["metadata"]["annotations"]["rgnix.io/ssl-redirect"], norm);
    }

    // ConfigMap header value CRLF injection must be blocked
    let cm_crlf = r#"
apiVersion: v1
kind: ConfigMap
metadata: { name: evil-cm, namespace: prod }
data:
  X-Test: "ok\r\nSet-Cookie: evil=1"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  namespace: prod
  annotations: { nginx.ingress.kubernetes.io/custom-headers: "prod/evil-cm" }
spec:
  rules: [{ host: app.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
"#;
    let (rep, _) = convert_yaml(cm_crlf, true);
    assert_eq!(rep["compatible"], false, "must block CRLF header injection");

    // CORS '*' + allow-credentials downgrades cleanly and validates; '*' in headers with creds fails
    let cors_wild = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  namespace: prod
  annotations:
    nginx.ingress.kubernetes.io/enable-cors: "true"
    nginx.ingress.kubernetes.io/cors-allow-origin: "*"
    nginx.ingress.kubernetes.io/cors-allow-credentials: "true"
spec:
  rules: [{ host: app.test, http: { paths: [{ path: /, pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
"#;
    let (rep, out) = convert_yaml(cors_wild, true);
    assert_eq!(rep["compatible"], true, "report: {rep}");
    let rp = out.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "RoutePolicy")
        .unwrap()
        .clone();
    assert_eq!(rp["spec"]["cors"]["allowCredentials"], false);

    // use-regex with { } \ quantifier converts to RegularExpression; PCRE lookahead blocks
    let rx_ok = r#"
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: rx
  namespace: prod
  annotations: { nginx.ingress.kubernetes.io/use-regex: "true" }
spec:
  rules: [{ host: app.test, http: { paths: [{ path: '/api/v\d{1,2}', pathType: Prefix, backend: { service: { name: web, port: { number: 80 } } } }] } }]
"#;
    let (rep, out) = convert_yaml(rx_ok, true);
    assert_eq!(rep["compatible"], true, "report: {rep}");
    let rt = out.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "HTTPRoute")
        .unwrap()
        .clone();
    assert_eq!(
        rt["spec"]["rules"][0]["matches"][0]["path"]["type"],
        "RegularExpression"
    );

    let rx_pcre = rx_ok.replace(r"/api/v\d{1,2}", "(?=lookahead)/api");
    let (rep_bad, _) = convert_yaml(&rx_pcre, true);
    assert_eq!(rep_bad["compatible"], false, "PCRE regex must block");
}

#[test]
fn prop_modsec_tokenizer_quoting_escapes_and_line_join() {
    // Escaped quotes, regex backslashes, single-quoted commas, empty quoted args, even vs odd '\'
    let conf = r#"
SecRuleEngine On
SecRule ARGS "@rx [\\/]+foo\\bar\"baz" "id:101,phase:2,deny,msg:'a,b,c',tag:'attack-sqli'"
SecRule ARGS "@rx trailing_bs\\" \
    "id:102,phase:2,deny,msg:\"x,y\""
SecRule ARGS "@contains " "id:103,phase:2,deny"
SecRule ARGS "@rx unclosed_quote
SecRule REQUEST_URI "@beginsWith /after" "id:104,phase:1,deny"
"#;
    let tr = modsec::translate_modsec_text(conf);
    let m = modsec::build_security_policy_manifest(&tr, "p", "prod", "HTTPRoute", "r", false);
    modsec::validate_security_policy_manifest(&m).unwrap();
    // Rule 101 must keep regex backslashes intact and unescape \" -> "
    let r101 = tr
        .custom_rules
        .iter()
        .find(|r| r.id == "modsec-101")
        .unwrap();
    assert_eq!(r101.pattern, r#"[\\/]+foo\\bar"baz"#);
    // Rule 102 had even trailing \\ inside quotes + odd \ line continuation
    let r102 = tr
        .custom_rules
        .iter()
        .find(|r| r.id == "modsec-102")
        .unwrap();
    assert_eq!(r102.pattern, r"trailing_bs\\");
    // Unclosed quote emits warning without breaking subsequent Rule 104
    assert!(tr.findings.iter().any(|f| f.severity == "warning"));
    assert!(tr.custom_rules.iter().any(|r| r.id == "modsec-104"));
}

#[test]
fn prop_modsec_allow_chain_ctl_never_emit_block_and_preserve_directives() {
    let mut rng = Rng::new(0xC8A1_4B10);
    let allow_ops = [
        r#"SecRule REQUEST_URI "@beginsWith /healthz" "id:1,phase:1,pass,allow,tag:'attack-sqli'""#,
        r#"SecRule ARGS:token "@streq ok" "id:2,phase:2,pass,allow,tag:'attack-xss'""#,
        r#"SecRule REQUEST_URI "@rx /internal" "id:3,phase:1,pass,ctl:ruleEngine=Off,tag:'attack-rce'""#,
        r#"SecRule REQUEST_URI "@beginsWith /upload" "id:4,phase:1,pass,ctl:ruleRemoveById=942100-942105""#,
        r#"SecRule REQUEST_URI "@rx /a" "id:5,phase:1,chain,deny,tag:'attack-sqli'"\nSecRule ARGS "@rx b" "t:none""#,
        r#"SecRule RESPONSE_BODY "@rx secret" "id:6,phase:4,deny,tag:'attack-xxe'""#,
        r#"SecRule ARGS "!@rx ^[a-z]+$" "id:7,phase:2,deny,tag:'attack-ssrf'""#,
    ];

    for _ in 0..80 {
        let mut conf = String::new();
        for _ in 0..rng.range(1, 5) {
            conf.push_str(&rng.pick(&allow_ops).replace("\\n", "\n"));
            conf.push('\n');
        }
        // Unterminated chain followed directly by SecRuleEngine On — engine directive MUST survive!
        conf.push_str("SecRule ARGS \"@rx x\" \"id:99,phase:2,chain,deny,tag:'attack-lfi'\"\n");
        conf.push_str("SecAction \"id:98,phase:1,chain,pass\"\n");
        conf.push_str("SecRuleEngine On\n");
        let tr = modsec::translate_modsec_text(&conf);
        assert_eq!(
            tr.mode, "enforce",
            "SecRuleEngine On must not be swallowed by chain"
        );
        assert!(
            tr.custom_rules.is_empty(),
            "allow/ctl/chain/phase>=3/negated MUST NEVER emit block rules: {:?}",
            tr.custom_rules
        );
        assert!(
            tr.rulesets.is_empty(),
            "skipped/allow/chained rules MUST NOT pollute rulesets: {:?}",
            tr.rulesets
        );
        let m = modsec::build_security_policy_manifest(&tr, "p", "prod", "HTTPRoute", "r", false);
        modsec::validate_security_policy_manifest(&m).unwrap();
    }

    // #33.1 + #33.2 + #33.5 regression tests: NO silent fail-open widening, additive UpdateTarget
    // inversion, unmapped-var fallback to "query", non-@ipMatch allow, or silent >64 bypass drop.
    let fail_open_cases = [
        // Conditional ctl:ruleRemoveById on REMOTE_ADDR or header MUST NOT emit global exclusion
        r#"SecRule REMOTE_ADDR "@ipMatch 10.0.0.1" "id:500,phase:1,pass,ctl:ruleRemoveById=942100""#,
        r#"SecRule REQUEST_HEADERS:X-Trusted "@streq secret" "id:501,phase:1,pass,ctl:ruleRemoveById=942100""#,
        // @streq and ?query in path_pfx MUST NOT widen into pathPrefix allow or ctl exclusion
        r#"SecRule REQUEST_URI "@streq /health?token=secret" "id:502,phase:1,pass,allow""#,
        r#"SecRule REQUEST_URI "@beginsWith /health?token=secret" "id:503,phase:1,pass,allow""#,
        r#"SecRule REQUEST_URI "@streq /exact" "id:504,phase:1,pass,ctl:ruleRemoveById=942100""#,
        // Additive SecRuleUpdateTargetById (no '!') & unmapped !TX:foo MUST NOT emit exclusions
        r#"SecRuleUpdateTargetById 942190 ARGS:extra"#,
        r#"SecRuleUpdateTargetById 942190 !TX:foo"#,
        // Non-@ipMatch REMOTE_ADDR allow MUST NOT increment converted_rules or emit bypass_cidrs
        r#"SecRule REMOTE_ADDR "@rx ^10\." "id:505,phase:1,pass,allow""#,
    ];
    for rule in fail_open_cases {
        let tr = modsec::translate_modsec_text(rule);
        assert!(
            tr.exclusions.is_empty() && tr.bypass_cidrs.is_empty() && tr.custom_rules.is_empty(),
            "fail-open regression for `{rule}`: excl={:?} cidrs={:?} custom={:?}",
            tr.exclusions,
            tr.bypass_cidrs,
            tr.custom_rules
        );
        assert_eq!(
            tr.converted_rules, 0,
            "must not mark skipped rule converted: {rule}"
        );
        assert!(
            tr.findings.iter().any(|f| f.severity == "review"),
            "must emit review finding for `{rule}`"
        );
    }

    // Multi-target !ARGS UpdateTarget must emit BOTH body and query exclusions
    let multi_ut = modsec::translate_modsec_text("SecRuleUpdateTargetById 942190 !ARGS\n");
    let ut_targets: Vec<&str> = multi_ut
        .exclusions
        .iter()
        .filter_map(|e| e.target.as_deref())
        .collect();
    assert_eq!(ut_targets, vec!["body", "query"]);

    // >64 REMOTE_ADDR @ipMatch CIDRs must emit a truncation review finding
    let many_ips = (0..70)
        .map(|i| format!("10.0.0.{i}/32"))
        .collect::<Vec<_>>()
        .join(",");
    let ip_tr = modsec::translate_modsec_text(&format!(
        "SecRule REMOTE_ADDR \"@ipMatch {many_ips}\" \"id:510,phase:1,pass,allow\"\n"
    ));
    assert_eq!(ip_tr.bypass_cidrs.len(), 64);
    assert!(
        ip_tr
            .findings
            .iter()
            .any(|f| f.severity == "review" && f.message.contains("64")),
        "expected bypassCidrs truncation finding: {:?}",
        ip_tr.findings
    );
}

#[test]
fn prop_modsec_ranges_ipmatch_and_adversarial_configs_always_validate() {
    // 1. Ranges, reversed ranges, huge ranges, @ipMatch, t:none, ARGS_GET:foo, dup IDs, >16 targets
    let mut many_vars = Vec::new();
    for i in 0..25 {
        many_vars.push(format!("ARGS:p{i}"));
    }
    let conf = format!(
        r#"
SecRuleEngine On
SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/8,0.0.0.0/0,::/0,bad-ip,2001:db8::1" "id:10,phase:1,pass,allow"
SecRuleRemoveById 920100-920200 920300-920250
SecRule ARGS_GET:token "@contains SecretVal" "id:20,phase:2,deny,t:lowercase,t:none"
SecRule ARGS_GET:token "@contains OtherVal" "id:20,phase:2,deny"
SecRule {} "@contains hit" "id:30,phase:2,deny"
"#,
        many_vars.join("|")
    );
    let tr = modsec::translate_modsec_text(&conf);
    assert_eq!(tr.bypass_cidrs, vec!["10.0.0.0/8", "2001:db8::1/128"]);
    // 920100..=920200 = 101 IDs -> chunks of 32, 32, 32, 5
    let excl_counts: Vec<usize> = tr.exclusions.iter().map(|e| e.rule_ids.len()).collect();
    assert_eq!(excl_counts, vec![32, 32, 32, 5]);
    let r20 = tr
        .custom_rules
        .iter()
        .find(|r| r.id == "modsec-20")
        .unwrap();
    assert!(!r20.case_insensitive, "t:none must clear t:lowercase");
    assert_eq!(r20.targets, vec!["arg:token"]);
    assert!(
        tr.custom_rules.iter().any(|r| r.id == "modsec-20-2"),
        "duplicate ID must be disambiguated"
    );
    let r30 = tr
        .custom_rules
        .iter()
        .find(|r| r.id == "modsec-30")
        .unwrap();
    assert_eq!(r30.targets.len(), 16);
    let m = modsec::build_security_policy_manifest(&tr, "p", "prod", "HTTPRoute", "r", false);
    modsec::validate_security_policy_manifest(&m).unwrap();

    // Huge range (including full u32::MAX span 0-4294967295!) stays bounded with zero overflow
    let huge = modsec::translate_modsec_text("SecRuleRemoveById 0-4294967295\n");
    assert!(huge.exclusions.len() <= 64);
    assert!(huge.exclusions.iter().all(|e| e.rule_ids.len() <= 32));
    assert!(huge.findings.iter().any(|f| f.severity == "review"));
    let mh = modsec::build_security_policy_manifest(&huge, "p", "prod", "HTTPRoute", "r", false);
    modsec::validate_security_policy_manifest(&mh).unwrap();

    // Mixed REMOTE_ADDR|ARGS allow must NOT blindly widen into unconditional IP bypass
    let mixed_allow = modsec::translate_modsec_text(
        "SecRule REMOTE_ADDR|ARGS \"@ipMatch 10.0.0.1\" \"id:77,phase:1,pass,allow\"\n",
    );
    assert!(mixed_allow.bypass_cidrs.is_empty());
    assert!(mixed_allow.custom_rules.is_empty());

    // 2. Randomized adversarial ModSec corpus (250 configs) — EVERY output MUST pass DefensePolicy::validate()
    let mut rng = Rng::new(0xAD7E_25A2);
    let dirs = [
        "SecRule",
        "SecAction",
        "SecRuleEngine",
        "SecRuleRemoveById",
        "SecRuleUpdateTargetById",
        "Include",
        "UnknownDir",
    ];
    let vars = [
        "ARGS",
        "ARGS_GET:id",
        "ARGS_POST:bad\x00name",
        "REQUEST_URI|!ARGS:ok",
        "REMOTE_ADDR",
        "REQUEST_HEADERS:User-Agent",
        "&ARGS",
        "RESPONSE_BODY",
    ];
    let ops = [
        "@rx (?i)abc[0-9]+",
        "@rx (?=pcre_lookahead)x",
        "@rx [unclosed",
        "@contains foo",
        "@pm a b c",
        "@pm ",
        "@ipMatch 0.0.0.0/0,10.1.2.3",
        "@beginsWith /ok",
        "!@streq nope",
        "@detectSQLi",
        "@unknownOp foo",
    ];
    let acts = [
        "id:1,phase:2,deny",
        "id:1,phase:1,pass,allow",
        "id:2,phase:2,chain,deny,tag:'attack-sqli'",
        "id:3,phase:2,pass,ctl:ruleRemoveById=100-500",
        "id:4,phase:1,pass,t:lowercase,t:none,severity:'CRITICAL'",
        "id:5,phase:1,setvar:tx.paranoia_level=9,setvar:tx.inbound_anomaly_score_threshold=0",
        "id:bad!@#$,phase:4,deny",
        "\"unclosed",
    ];
    for case in 0..250 {
        let mut lines = Vec::new();
        for _ in 0..rng.range(1, 10) {
            let d = *rng.pick(&dirs);
            let line = match d {
                "SecRule" => format!(
                    "SecRule {} \"{}\" \"{}\"",
                    rng.pick(&vars),
                    rng.pick(&ops),
                    rng.pick(&acts)
                ),
                "SecAction" => format!("SecAction \"{}\"", rng.pick(&acts)),
                "SecRuleEngine" => format!(
                    "SecRuleEngine {}",
                    rng.pick(&["On", "Off", "DetectionOnly", "Bogus"])
                ),
                "SecRuleRemoveById" => format!(
                    "SecRuleRemoveById {}",
                    rng.pick(&["100", "100-150", "500-100", "1-99999", "bad"])
                ),
                "SecRuleUpdateTargetById" => {
                    format!("SecRuleUpdateTargetById 942100 !{}", rng.pick(&vars))
                }
                _ => format!("{d} foo.conf"),
            };
            lines.push(line);
        }
        check_with_shrink(
            &format!("modsec_adversarial_{case}"),
            lines,
            |ls| {
                if ls.len() <= 1 {
                    return vec![];
                }
                (0..ls.len())
                    .map(|i| {
                        let mut c = ls.clone();
                        c.remove(i);
                        c
                    })
                    .collect()
            },
            |ls| {
                let text = ls.join("\n");
                let tr = modsec::translate_modsec_text(&text);
                let manifest = modsec::build_security_policy_manifest(
                    &tr,
                    "sec",
                    "prod",
                    "HTTPRoute",
                    "rt",
                    case % 2 == 0,
                );
                modsec::validate_security_policy_manifest(&manifest)
                    .map_err(|e| format!("{e:#}\nmanifest={manifest}"))
            },
        );
    }
}

#[test]
fn prop_topology_rbac_isolation_bounds_dedup_and_secret_minimization() {
    let mut rng = Rng::new(0x7090_1061);
    let ls_http = Listener::for_test("127.0.0.1:18080", false);
    let ls_l4: SocketAddr = "127.0.0.1:18443".parse().unwrap();

    for trial in 0..25 {
        let mut snap = RuntimeSnapshot::empty(vec![ls_http.clone()]);
        snap.acme = Some(crate::acme::AcmeConfig {
            directory: "https://user:s3cr3t@acme.example.test/dir?key=leak#frag".into(),
            email: Some("ops@example.test".into()),
            domains: (0..300).map(|i| format!("d{i}.example.test")).collect(),
            challenge: crate::acme::ChallengeType::Http01,
            key_type: crate::acme::CertKeyType::EcdsaP256,
            storage_dir: "/var/lib/rgnix/secret-acme-dir".into(),
            dns_webhook: Some("https://hook:super-secret-token@dns.internal/update".into()),
            dns_command: Some("/usr/local/bin/secret-dns-cmd".into()),
            ca_pem: Some(
                "-----BEGIN CERTIFICATE-----\nSECRET_CA_PEM\n-----END CERTIFICATE-----".into(),
            ),
            check_interval_secs: 3600,
            ..Default::default()
        });
        for i in 0..4usize {
            let addr: SocketAddr = format!("10.0.0.{}:8080", i + 1).parse().unwrap();
            snap.backends.insert(
                format!("ns-{i}/svc:8080"),
                Arc::new(Backend::new(
                    vec![Endpoint {
                        address: addr,
                        weight: 1,
                    }],
                    false,
                    "svc".into(),
                    "svc".into(),
                )),
            );
        }
        // Multi-host route duplication + multiple mirrors + multi-namespace isolation
        for ns_i in 0..4usize {
            let ns = format!("ns-{ns_i}");
            let mut r = Route::for_test(
                &format!("{ns}/shared:0"),
                PathMatch::GatewayPrefix("/app".into()),
            );
            r.namespace = Some(ns.clone());
            r.action = Action::Proxy {
                backend: format!("{ns}/svc:8080"),
                uri: None,
            };
            r.settings.gateway = Some(crate::gateway::Policy {
                mirrors: vec![
                    crate::gateway::routes::MirrorPolicy {
                        backend: Some(format!("{ns}/svc:8080")),
                        numerator: 100,
                        denominator: 100,
                    },
                    crate::gateway::routes::MirrorPolicy {
                        backend: Some(format!("ns-{}/svc:8080", (ns_i + 1) % 4)),
                        numerator: 50,
                        denominator: 100,
                    },
                ],
                ..Default::default()
            });
            let arc_r = Arc::new(r);
            for h_idx in 0..2 {
                snap.hosts.push(VirtualHost {
                    listener: ls_http.address,
                    names: vec![format!("h{h_idx}-{ns}.example.test")],
                    default: false,
                    ingress: false,
                    routes: vec![arc_r.clone()],
                    rewrites: vec![],
                });
            }
            snap.l4
                .listeners
                .entry(ls_l4)
                .or_insert_with(|| crate::proxy::l4::L4ListenerRoutes {
                    mode: crate::proxy::l4::L4Mode::TlsPassthrough,
                    routes: vec![],
                })
                .routes
                .push(crate::proxy::l4::L4Route {
                    id: format!("{ns}/tls-route"),
                    hostnames: vec![format!("tls.{ns}.test")],
                    backends: vec![(Some(format!("{ns}/svc:8080")), 100)],
                    connect_timeout: std::time::Duration::from_secs(5),
                });
        }
        snap.reindex();
        let shared = Shared::for_test(snap.clone());

        // 1. Non-global principal scoped to one namespace — verify BOTH filtered view AND direct
        // defense-in-depth enforcement on the unfiltered snapshot (#33.3).
        let allow_ns = format!("ns-{}", rng.range(0, 3));
        let scoped_p = Principal {
            name: "tenant".into(),
            role: Role::Reader,
            namespaces: Some(std::collections::BTreeSet::from([allow_ns.clone()])),
        };
        let scoped_view = scoped_p.view(&snap);
        for (label, p_scoped) in [
            (
                "filtered",
                ui::topology_payload_paged(&shared, &scoped_view, &scoped_p, 0, 100),
            ),
            (
                "unfiltered_defense_in_depth",
                ui::topology_payload_paged(&shared, &snap, &scoped_p, 0, 100),
            ),
        ] {
            assert!(
                p_scoped["acme"].is_null(),
                "trial {trial} ({label}): non-global principal must not see acme"
            );
            assert!(
                p_scoped["defense"].is_null(),
                "trial {trial} ({label}): non-global principal must not see defense"
            );
            for node in p_scoped["nodes"].as_array().unwrap() {
                if node["kind"] == "route" {
                    assert_eq!(
                        node["namespace"].as_str(),
                        Some(allow_ns.as_str()),
                        "leaked cross-ns route ({label}): {node}"
                    );
                }
            }
            let s_str = serde_json::to_string(&p_scoped).unwrap();
            for secret in [
                "s3cr3t",
                "super-secret-token",
                "SECRET_CA_PEM",
                "secret-acme-dir",
                "secret-dns-cmd",
            ] {
                assert!(
                    !s_str.contains(secret),
                    "secret leaked in scoped topology ({label}): {secret}"
                );
            }
        }

        // 2. Global principal: deduplicated multi-host routes, real healthy>0, sanitized ACME, capped domains
        let global_p = Principal {
            name: "admin".into(),
            role: Role::Writer,
            namespaces: None,
        };
        let p_global = ui::topology_payload_paged(&shared, &snap, &global_p, 0, 9999);
        assert_eq!(
            p_global["acme"]["directory"],
            "https://acme.example.test/dir"
        );
        assert!(p_global["acme"]["domains"].as_array().unwrap().len() <= 256);
        let g_str = serde_json::to_string(&p_global).unwrap();
        for secret in [
            "s3cr3t",
            "super-secret-token",
            "SECRET_CA_PEM",
            "secret-acme-dir",
            "secret-dns-cmd",
            "key=leak",
        ] {
            assert!(
                !g_str.contains(secret),
                "secret leaked in global topology: {secret}"
            );
        }
        // Each ns-i/shared:0 route appears ONCE with BOTH hosts merged
        let shared_routes: Vec<_> = p_global["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["route_id"] == "ns-0/shared:0")
            .collect();
        assert_eq!(
            shared_routes.len(),
            1,
            "multi-host route must be deduplicated"
        );
        assert_eq!(shared_routes[0]["hosts"].as_array().unwrap().len(), 2);
        // Backends report real observation().eligible == 1 (not 0!)
        let be = p_global["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == "backend:ns-0/svc:8080")
            .unwrap();
        assert_eq!(be["healthy"], 1);
        assert_eq!(be["total"], 1);
        // Shadow edges include both mirrors
        let shadows: Vec<_> = p_global["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["from"] == "route:ns-0/shared:0" && e["kind"] == "shadow")
            .collect();
        assert_eq!(shadows.len(), 2, "must include all gw.mirrors");
    }

    // 3. Pagination & cap bound on 2000 routes
    let (shared, snap, global_p) = build_topology_2000_snapshot();
    let page = ui::topology_payload_paged(&shared, &snap, &global_p, 10, 9999);
    assert_eq!(page["truncated"], true);
    assert_eq!(page["pagination"]["limit"], ui::MAX_TOPOLOGY_LIMIT);
    assert_eq!(page["pagination"]["emitted_routes"], ui::MAX_TOPOLOGY_LIMIT);
    assert_eq!(page["pagination"]["total_routes"], 2000);
}

#[test]
fn prop_ui_html_xss_csp_and_api_field_conformance() {
    use sha2::{Digest, Sha256};

    let resp = ui::ui_response();
    assert_eq!(resp.status(), 200);
    let csp = resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    let js = ui::UI_HTML
        .split_once("<script>")
        .and_then(|(_, r)| r.split_once("</script>"))
        .unwrap()
        .0;
    let expected_hash = format!(
        "script-src 'sha256-{}'",
        openssl::base64::encode_block(&Sha256::digest(js.as_bytes()))
    );
    assert!(
        csp.contains(&expected_hash),
        "CSP script hash mismatch: {csp}"
    );
    for req in [
        "default-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "connect-src 'self'",
    ] {
        assert!(csp.contains(req), "CSP missing {req}: {csp}");
    }
    assert!(
        !csp.contains("script-src 'unsafe-inline'"),
        "CSP must not allow unsafe-inline scripts"
    );
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");

    // Zero dangerous HTML/JS injection sinks anywhere in UI_HTML
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ] {
        assert!(
            !ui::UI_HTML.contains(forbidden),
            "forbidden XSS sink `{forbidden}` in ui.html"
        );
    }
    // Live backend/cert/taint/forensic field bindings match real JSON schemas
    for expected in [
        "c.health",
        "c.available",
        "ttl_remaining_secs",
        "ev.rules",
        "!e.ejected",
        "encodeURIComponent",
    ] {
        assert!(
            ui::UI_HTML.contains(expected),
            "missing expected field binding `{expected}` in ui.html"
        );
    }
}

#[test]
fn prop_r2_topology_query_bounds_dedup_and_rate_limit_scope() {
    use crate::diagnostics;
    use std::collections::{BTreeSet, HashSet};

    // 1. Strict /v1/topology query validation (400 on negative/malformed/overflow/limit=0)
    for bad in [
        Some("offset=-1"),
        Some("offset=abc"),
        Some("offset=99999999999999999999999999999"),
        Some("limit=0"),
        Some("limit=-5"),
        Some("limit=abc"),
        Some("limit=99999999999999999999999999999"),
        Some("offset=0&limit=0"),
    ] {
        assert!(
            diagnostics::parse_topology_query(bad).is_err(),
            "must reject bad query {bad:?}"
        );
    }
    assert_eq!(
        diagnostics::parse_topology_query(None),
        Ok((0, ui::DEFAULT_TOPOLOGY_LIMIT))
    );
    assert_eq!(
        diagnostics::parse_topology_query(Some(&format!("offset={}&limit=99999", usize::MAX))),
        Ok((usize::MAX, 99999))
    );

    // 2. Multi-listener + L4/L7 same-r.id non-collision + pagination partition soundness (INV-24)
    let ls_a = Listener::for_test("127.0.0.1:18101", false);
    let ls_b = Listener::for_test("127.0.0.1:18102", true);
    let ls_l4: SocketAddr = "127.0.0.1:18103".parse().unwrap();
    let mut snap = RuntimeSnapshot::empty(vec![ls_a.clone(), ls_b.clone()]);
    for i in 0..6usize {
        let addr: SocketAddr = format!("10.9.0.{}:8080", i + 1).parse().unwrap();
        snap.backends.insert(
            format!("be-{i}"),
            Arc::new(Backend::new(
                vec![Endpoint {
                    address: addr,
                    weight: 1,
                }],
                false,
                "be".into(),
                "be".into(),
            )),
        );
    }
    let mk_route = |id: &str, ns: &str, be: &str, path: &str, gossip: bool| {
        let mut r = Route::for_test(id, PathMatch::GatewayPrefix(path.into()));
        r.namespace = Some(ns.into());
        r.action = Action::Proxy {
            backend: be.into(),
            uri: None,
        };
        if gossip {
            r.settings.traffic.rate = Some(crate::traffic::Rate {
                per_second: 100,
                burst: 100,
                key: crate::traffic::Key::Ip,
                scope: crate::traffic::RateScope::Gossip,
            });
        }
        Arc::new(r)
    };
    // Same route ID on 2 different L7 listeners + 1 L4 listener + adversarial escaping chars
    let shared_a = mk_route("prod/shared:0", "prod", "be-0", "/a\"b\\c\n", false);
    let shared_b = mk_route("prod/shared:0", "prod", "be-1", "/b", false);
    snap.hosts.push(VirtualHost {
        listener: ls_a.address,
        names: vec!["h1.test".into()],
        default: false,
        ingress: false,
        routes: vec![shared_a.clone()],
        rewrites: vec![],
    });
    // Same listener + same route ID across 2 VirtualHosts must STILL merge hosts into 1 node
    snap.hosts.push(VirtualHost {
        listener: ls_a.address,
        names: vec!["h2.test".into()],
        default: false,
        ingress: false,
        routes: vec![shared_a],
        rewrites: vec![],
    });
    snap.hosts.push(VirtualHost {
        listener: ls_b.address,
        names: vec!["h3.test".into()],
        default: false,
        ingress: false,
        routes: vec![shared_b],
        rewrites: vec![],
    });
    // Additional 30 prod routes + 15 other-ns routes for pagination partition checks
    let mut prod_extra = Vec::new();
    let mut other_extra = Vec::new();
    for i in 0..30usize {
        prod_extra.push(mk_route(
            &format!("prod/r-{i}:0"),
            "prod",
            &format!("be-{}", i % 2),
            &format!("/p/{i}"),
            false,
        ));
    }
    for i in 0..15usize {
        other_extra.push(mk_route(
            &format!("other/r-{i}:0"),
            "other",
            &format!("be-{}", 2 + (i % 4)),
            &format!("/o/{i}"),
            false,
        ));
    }
    snap.hosts.push(VirtualHost {
        listener: ls_a.address,
        names: vec!["extra.test".into()],
        default: false,
        ingress: false,
        routes: prod_extra,
        rewrites: vec![],
    });
    snap.hosts.push(VirtualHost {
        listener: ls_b.address,
        names: vec!["other.test".into()],
        default: false,
        ingress: false,
        routes: other_extra,
        rewrites: vec![],
    });
    snap.l4.listeners.insert(
        ls_l4,
        crate::proxy::l4::L4ListenerRoutes {
            mode: crate::proxy::l4::L4Mode::TlsPassthrough,
            routes: vec![
                crate::proxy::l4::L4Route {
                    id: "prod/shared:0".into(),
                    hostnames: vec!["tls.test".into()],
                    backends: vec![(Some("be-0".into()), 100)],
                    connect_timeout: std::time::Duration::from_secs(5),
                },
                crate::proxy::l4::L4Route {
                    id: "other/l4-only".into(),
                    hostnames: vec!["other-tls.test".into()],
                    backends: vec![(Some("be-5".into()), 100)],
                    connect_timeout: std::time::Duration::from_secs(5),
                },
            ],
        },
    );
    snap.reindex();
    let shared = Shared::for_test(snap.clone());
    let global_p = Principal {
        name: "admin".into(),
        role: Role::Writer,
        namespaces: None,
    };
    let prod_p = Principal {
        name: "prod-reader".into(),
        role: Role::Reader,
        namespaces: Some(BTreeSet::from(["prod".into()])),
    };

    // HTTP 400 / 200 through topology_query_bytes + byte/Value equivalence
    let (st_bad, _) = diagnostics::topology_query_bytes(&shared, &snap, &global_p, Some("limit=0"));
    assert_eq!(st_bad, 400);
    let (st_huge, body_huge) = diagnostics::topology_query_bytes(
        &shared,
        &snap,
        &global_p,
        Some(&format!("offset={}&limit=99999", usize::MAX)),
    );
    assert_eq!(st_huge, 200);
    let huge_v: Value = serde_json::from_slice(&body_huge).unwrap();
    assert_eq!(huge_v["pagination"]["emitted_routes"], 0);
    assert_eq!(huge_v["truncated"], false);
    assert_eq!(huge_v["pagination"]["limit"], ui::MAX_TOPOLOGY_LIMIT);

    // Same r.id across ls_a, ls_b, ls_l4 -> 3 distinct route nodes + 3 listener->route edges
    let full_bytes = ui::topology_json_paged(&shared, &snap, &global_p, 0, 500);
    let full: Value = serde_json::from_slice(&full_bytes).unwrap();
    assert_eq!(
        full,
        ui::topology_payload_paged(&shared, &snap, &global_p, 0, 500)
    );
    let shared_nodes: Vec<_> = full["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "route" && n["route_id"] == "prod/shared:0")
        .collect();
    assert_eq!(
        shared_nodes.len(),
        3,
        "must preserve L7-a, L7-b, and L4 routes with same id"
    );
    let shared_node_ids: HashSet<&str> = shared_nodes
        .iter()
        .map(|n| n["id"].as_str().unwrap())
        .collect();
    assert_eq!(shared_node_ids.len(), 3, "route node IDs must be distinct");
    let merged_hosts = shared_nodes
        .iter()
        .find(|n| n["label"] == "/a\"b\\c\n")
        .unwrap()["hosts"]
        .as_array()
        .unwrap();
    assert_eq!(merged_hosts.len(), 2, "same-listener multi-host must merge");

    // Non-global total_backends isolation on UNFILTERED &snap (prod only uses be-0 & be-1, not all 6!)
    let prod_full = ui::topology_payload_paged(&shared, &snap, &prod_p, 0, 500);
    assert_eq!(prod_full["pagination"]["total_backends"], 2);
    assert_eq!(prod_full["pagination"]["total_routes"], 33); // 3 shared + 30 extra

    // Pagination partition soundness across page sizes for both global and scoped principals
    for (p, exp_total) in [(&global_p, 49usize), (&prod_p, 33usize)] {
        for page_sz in [1usize, 7, 13, 25, 100] {
            let mut seen_ids = HashSet::new();
            let mut off = 0usize;
            loop {
                let page = ui::topology_payload_paged(&shared, &snap, p, off, page_sz);
                let em = page["pagination"]["emitted_routes"].as_u64().unwrap() as usize;
                let tot = page["pagination"]["total_routes"].as_u64().unwrap() as usize;
                assert_eq!(tot, exp_total);
                for n in page["nodes"].as_array().unwrap() {
                    if n["kind"] == "route" {
                        assert!(
                            seen_ids.insert(n["id"].as_str().unwrap().to_owned()),
                            "duplicate route across pages (page_sz={page_sz}, off={off})"
                        );
                    }
                }
                off += em;
                let trunc = page["truncated"].as_bool().unwrap();
                assert_eq!(trunc, off < tot);
                if !trunc {
                    break;
                }
            }
            assert_eq!(seen_ids.len(), exp_total);
        }
    }

    // 3. diagnostics::config_payload rate_limit_scope 4-case truth table
    for (gossip_enabled, route_has_gossip) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let mut s2 = RuntimeSnapshot::empty(vec![ls_a.clone()]);
        s2.backends
            .insert("be-0".into(), snap.backends["be-0"].clone());
        s2.hosts.push(VirtualHost {
            listener: ls_a.address,
            names: vec!["rl.test".into()],
            default: false,
            ingress: false,
            routes: vec![mk_route("prod/rl:0", "prod", "be-0", "/", route_has_gossip)],
            rewrites: vec![],
        });
        s2.reindex();
        let mut sh = Shared::for_test(s2.clone());
        Arc::get_mut(&mut Arc::get_mut(&mut sh).unwrap().taint_gossip)
            .unwrap()
            .enabled = gossip_enabled;
        let cfg = diagnostics::config_payload(&sh, &s2, &global_p);
        let expected = if gossip_enabled && route_has_gossip {
            "gossip"
        } else {
            "process"
        };
        assert_eq!(
            cfg["rate_limit_scope"], expected,
            "gossip_enabled={gossip_enabled}, route_has_gossip={route_has_gossip}"
        );
    }
}

#[test]
fn prop_r2_ingress_conflicts_snippets_dup_keys_dos_and_canary_redos() {
    let mk_ing = |name: &str, host: &str, path: &str, pt: &str, svc: &str, anns: &str| {
        format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {name}\n  namespace: prod\n  annotations:\n{anns}\nspec:\n  rules:\n    - host: {host}\n      http:\n        paths:\n          - path: {path}\n            pathType: {pt}\n            backend:\n              service:\n                name: {svc}\n                port:\n                  number: 80\n"
        )
    };

    // 1. Multi-Ingress conflict normalization: Prefix /api/ vs ImplementationSpecific /api & case/dot host
    let c1 = format!(
        "{}---\n{}",
        mk_ing("a", "API.Example.Com.", "/api/", "Prefix", "s1", "    x: y"),
        mk_ing(
            "b",
            "api.example.com",
            "/api",
            "ImplementationSpecific",
            "s2",
            "    x: y"
        )
    )
    .replace("    x: y", "    kubernetes.io/ingress.class: nginx");
    let (r_conf, _) = convert_yaml(&c1, true);
    assert_eq!(
        r_conf["compatible"], false,
        "normalized conflict must block: {r_conf}"
    );

    // Exact /api/ vs Exact /api and Exact /api vs Prefix /api MUST be allowed
    let ok_exact = format!(
        "{}---\n{}---\n{}",
        mk_ing(
            "e1",
            "api.example.com",
            "/api/",
            "Exact",
            "s1",
            "    kubernetes.io/ingress.class: nginx"
        ),
        mk_ing(
            "e2",
            "api.example.com",
            "/api",
            "Exact",
            "s2",
            "    kubernetes.io/ingress.class: nginx"
        ),
        mk_ing(
            "p1",
            "api.example.com",
            "/api",
            "Prefix",
            "s3",
            "    kubernetes.io/ingress.class: nginx"
        )
    );
    let (r_ok, _) = convert_yaml(&ok_exact, true);
    assert_eq!(
        r_ok["compatible"], true,
        "Exact vs Prefix must not falsely conflict: {r_ok}"
    );

    // Canary host normalization merges API.Example.Com. -> api.example.com, but Exact /api/ does NOT merge onto Prefix /api
    let can_norm = format!(
        "{}---\n{}---\n{}",
        mk_ing(
            "pri",
            "api.example.com",
            "/api",
            "Prefix",
            "v1",
            "    kubernetes.io/ingress.class: nginx"
        ),
        mk_ing(
            "can-hit",
            "API.Example.Com.",
            "/api/",
            "ImplementationSpecific",
            "v2",
            "    nginx.ingress.kubernetes.io/canary: \"true\"\n    nginx.ingress.kubernetes.io/canary-weight: \"25\""
        ),
        mk_ing(
            "can-miss",
            "api.example.com",
            "/api/",
            "Exact",
            "v3",
            "    nginx.ingress.kubernetes.io/canary: \"true\"\n    nginx.ingress.kubernetes.io/canary-weight: \"10\""
        )
    );
    let (r_cn, out_cn) = convert_yaml(&can_norm, true);
    assert_eq!(r_cn["compatible"], true, "canary norm: {r_cn}");
    let items = out_cn.unwrap()["items"].as_array().unwrap().clone();
    let pri_rt = items
        .iter()
        .find(|i| {
            i["kind"] == "HTTPRoute" && i["metadata"]["name"].as_str().unwrap().starts_with("pri-")
        })
        .unwrap();
    let refs = pri_rt["spec"]["rules"][0]["backendRefs"]
        .as_array()
        .unwrap();
    assert_eq!(refs.len(), 2);
    assert_eq!(refs[0]["weight"], 75);
    assert_eq!(refs[1]["weight"], 25);
    assert!(
        r_cn["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["message"] == "Standalone canary")
    );

    // 2. configuration-snippet / server-snippet / stream-snippet (including multiline \n) emit blocker WITHOUT masking other findings
    for snip in ["configuration-snippet", "server-snippet", "stream-snippet"] {
        let yaml = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: sn\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/{snip}: |\n      add_header X-A 1;\n      add_header X-B 2;\n    meta.helm.sh/release-name: rel\nspec:\n  rules:\n    - host: s.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: web\n                port:\n                  number: 80\n"
        );
        let (rep, _) = convert_yaml(&yaml, true);
        assert_eq!(rep["compatible"], false, "{snip} must emit blocker");
        let fs = rep["findings"].as_array().unwrap();
        assert!(
            fs.iter().any(
                |f| f["severity"] == "blocker" && f["message"].as_str().unwrap().contains(snip)
            )
        );
        assert!(fs.iter().any(|f| f["severity"] == "warning"
            && f["message"].as_str().unwrap().contains("meta.helm.sh")));
    }

    // 3. Duplicate YAML & JSON keys + YAML alias-bomb DoS caps MUST be rejected cleanly
    let dir = tempfile::tempdir().unwrap();
    let check_err = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        assert!(
            ingress::convert(&p, None, "rgnix", "edge", "prod", true).is_err(),
            "must reject {name}"
        );
    };
    check_err(
        "dup_ann.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: d\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/limit-rps: \"10\"\n    nginx.ingress.kubernetes.io/limit-rps: \"20\"\nspec:\n  rules:\n    - host: a.t\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: s\n                port:\n                  number: 80\n",
    );
    check_err(
        "dup_ann.json",
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"d","namespace":"prod","annotations":{"a":"1","a":"2"}},"spec":{"rules":[{"host":"a.t","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"s","port":{"number":80}}}}]}}]}}"#,
    );
    check_err(
        "dup_spec.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: d\n  namespace: prod\nspec:\n  rules: []\nspec:\n  rules: []\n",
    );
    // >256 annotations cap
    let mut many_anns = String::from(
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: cap\n  namespace: prod\n  annotations:\n",
    );
    for i in 0..260 {
        many_anns.push_str(&format!("    meta.helm.sh/k{i}: v\n"));
    }
    many_anns.push_str("spec:\n  rules: []\n");
    check_err("many_anns.yaml", &many_anns);
    // YAML alias bomb expanding >512 paths
    let mut bomb = String::from(
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: bomb\n  namespace: prod\nspec:\n  rules:\n    - host: b.t\n      http:\n        paths:\n          - &p\n            path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: s\n                port:\n                  number: 80\n",
    );
    for _ in 0..520 {
        bomb.push_str("          - *p\n");
    }
    check_err("alias_bomb.yaml", &bomb);

    // 4. canary-by-header-pattern ReDoS / overlong / control chars & orphan pattern/value MUST block
    let long_pat = "a".repeat(600);
    for bad_can in [
        r#"nginx.ingress.kubernetes.io/canary-by-header: "X-C", nginx.ingress.kubernetes.io/canary-by-header-pattern: "a{1000000}""#.to_owned(),
        format!(r#"nginx.ingress.kubernetes.io/canary-by-header: "X-C", nginx.ingress.kubernetes.io/canary-by-header-pattern: "{long_pat}""#),
        r#"nginx.ingress.kubernetes.io/canary-by-header: "X-C", nginx.ingress.kubernetes.io/canary-by-header-pattern: "ok\r\n""#.to_owned(),
        r#"nginx.ingress.kubernetes.io/canary-by-header-pattern: "^ok$""#.to_owned(),
        r#"nginx.ingress.kubernetes.io/canary-by-header-value: "always""#.to_owned(),
    ] {
        let y = format!(
            "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {{ name: p, namespace: prod }}\nspec:\n  rules: [{{ host: h.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: s, port: {{ number: 80 }} }} }} }}] }} }}]\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: c\n  namespace: prod\n  annotations: {{ nginx.ingress.kubernetes.io/canary: \"true\", {bad_can} }}\nspec:\n  rules: [{{ host: h.t, http: {{ paths: [{{ path: /, pathType: Prefix, backend: {{ service: {{ name: s2, port: {{ number: 80 }} }} }} }}] }} }}]\n"
        );
        let (r, _) = convert_yaml(&y, true);
        assert_eq!(r["compatible"], false, "must block bad canary: {bad_can}");
    }

    // 5. fast_yaml vs serde_yaml_ng exact equivalence across randomized multi-doc manifests
    let mut rng = Rng::new(0xFA57_7A41);
    for i in 0..20usize {
        let has_tls = i % 2 == 0;
        let has_db = i % 3 == 0;
        let tls_block = if has_tls {
            format!("  tls:\n    - secretName: cert-{i}\n      hosts:\n        - app-{i}.test\n")
        } else {
            String::new()
        };
        let db_block = if has_db {
            format!(
                "  defaultBackend:\n    service:\n      name: svc-{i}\n      port:\n        name: http\n"
            )
        } else {
            String::new()
        };
        let port_block = if rng.range(0, 1) == 0 {
            "name: http".to_owned()
        } else {
            format!("number: {}", 8000 + i)
        };
        let block_yaml = format!(
            "---\napiVersion: v1\nkind: Service\nmetadata:\n  name: svc-{i}\n  namespace: prod\nspec:\n  ports:\n    - name: http\n      port: 8080\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-{i}\n  namespace: prod\ndata:\n  X-Test: val-{i}\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: app-{i}\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/limit-rps: \"{}\"\n    nginx.ingress.kubernetes.io/custom-headers: prod/cm-{i}\nspec:\n{tls_block}{db_block}  rules:\n    - host: app-{i}.test\n      http:\n        paths:\n          - path: /v1\n            pathType: Prefix\n            backend:\n              service:\n                name: svc-{i}\n                port:\n                  {port_block}\n",
            10 + i
        );
        // Append a flow-style comment doc with `{}` so load_yaml bypasses fast_yaml -> serde_yaml_ng
        let fallback_yaml = format!("{block_yaml}---\n{{}}\n");
        let (rep_fast, out_fast) = convert_yaml(&block_yaml, true);
        let (rep_slow, out_slow) = convert_yaml(&fallback_yaml, true);
        assert_eq!(rep_fast["compatible"], rep_slow["compatible"]);
        assert_eq!(rep_fast["resources"], rep_slow["resources"]);
        assert_eq!(rep_fast["findings"], rep_slow["findings"]);
        assert_eq!(
            out_fast, out_slow,
            "fast_yaml diverged from serde_yaml_ng on case {i}"
        );
    }

    // 6. Audit regression (#71): fast_yaml comment/block-scalar/null/unquoted-colon, TLS case/dot conflict, same-name canary
    // 6a. YAML comment after ':' and path: null must match serde_yaml_ng; '|2' must NOT smuggle headers; 'a: b' rejected
    let y_cmt_null = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-c\n  namespace: prod\ndata:\n  X-Empty: # comment\n  X-Ok: val\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: cmt\n  namespace: # default\n  annotations:\n    nginx.ingress.kubernetes.io/custom-headers: prod/cm-c\nspec:\n  rules:\n    - host: c.test\n      http:\n        paths:\n          - path: null\n            pathType: Prefix\n            backend:\n              service:\n                name: svc\n                port:\n                  number: 80\n";
    let (r_cn1, o_cn1) = convert_yaml(y_cmt_null, true);
    let (r_cn2, o_cn2) = convert_yaml(&format!("{y_cmt_null}---\n{{}}\n"), true);
    assert_eq!(r_cn1["compatible"], true, "comment/null: {r_cn1}");
    assert_eq!(r_cn2["compatible"], true, "comment/null fallback: {r_cn2}");
    assert_eq!(o_cn1, o_cn2, "comment/null diverged from serde_yaml_ng");
    let hdr_set = o_cn1.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "HTTPRoute")
        .unwrap()["spec"]["rules"][0]["filters"][0]["responseHeaderModifier"]["set"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        hdr_set
            .iter()
            .any(|h| h["name"] == "X-Empty" && h["value"] == ""),
        "comment must not become header value: {hdr_set:?}"
    );

    let y_smuggle = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-sm\n  namespace: prod\ndata:\n  X-Note: |2\n    X-Injected: evil\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: sm\n  namespace: prod\n  annotations:\n    nginx.ingress.kubernetes.io/custom-headers: prod/cm-sm\nspec:\n  rules:\n    - host: sm.test\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: svc\n                port:\n                  number: 80\n";
    // Multi-line block scalar contains '\n' -> blocked by HeaderValue/clean validation (never smuggled as 2nd header!)
    let (r_sm, _) = convert_yaml(y_smuggle, true);
    assert_eq!(
        r_sm["compatible"], false,
        "block scalar with newline must block, never smuggle header: {r_sm}"
    );
    check_err(
        "unquoted_colon.yaml",
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bad\n  namespace: prod\ndata:\n  X-A: a: b\n",
    );

    // 6b. TLS conflict across case & trailing dot (App.Example.com cert-a vs app.example.com. cert-b)
    let y_tls_conflict = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: t1\n  namespace: prod\nspec:\n  tls:\n    - secretName: cert-a\n      hosts:\n        - App.Example.com\n  rules:\n    - host: App.Example.com\n      http:\n        paths:\n          - path: /a\n            pathType: Prefix\n            backend:\n              service:\n                name: s1\n                port:\n                  number: 80\n---\napiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: t2\n  namespace: prod\nspec:\n  tls:\n    - secretName: cert-b\n      hosts:\n        - app.example.com.\n  rules:\n    - host: app.example.com.\n      http:\n        paths:\n          - path: /b\n            pathType: Prefix\n            backend:\n              service:\n                name: s2\n                port:\n                  number: 80\n";
    let (r_tc, _) = convert_yaml(y_tls_conflict, true);
    assert_eq!(
        r_tc["compatible"], false,
        "case/trailing-dot TLS conflict must block: {r_tc}"
    );
    // Same cert across case/trailing-dot deduplicates into 1 canonical lowercase HTTPS listener
    let (r_td, o_td) = convert_yaml(&y_tls_conflict.replace("cert-b", "cert-a"), true);
    assert_eq!(r_td["compatible"], true, "same cert dedup: {r_td}");
    let gw_ls = o_td.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["kind"] == "Gateway")
        .unwrap()["spec"]["listeners"]
        .as_array()
        .unwrap()
        .clone();
    let https_ls: Vec<_> = gw_ls.iter().filter(|l| l["protocol"] == "HTTPS").collect();
    assert_eq!(https_ls.len(), 1);
    assert_eq!(https_ls[0]["hostname"], "app.example.com");

    // 6c. Same-name primary + canary in one multi-doc manifest must NOT drop the primary!
    let y_same_name = format!(
        "{}---\n{}",
        mk_ing(
            "api",
            "api.test",
            "/v1",
            "Prefix",
            "svc-v1",
            "    kubernetes.io/ingress.class: nginx"
        ),
        mk_ing(
            "api",
            "api.test",
            "/v1",
            "Prefix",
            "svc-v2",
            "    nginx.ingress.kubernetes.io/canary: \"true\"\n    nginx.ingress.kubernetes.io/canary-weight: \"20\""
        )
    );
    let (r_sn, o_sn) = convert_yaml(&y_same_name, true);
    assert_eq!(r_sn["compatible"], true, "same-name canary: {r_sn}");
    let sn_routes: Vec<_> = o_sn.unwrap()["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["kind"] == "HTTPRoute")
        .cloned()
        .collect();
    assert_eq!(sn_routes.len(), 1, "primary HTTPRoute must be preserved");
    let sn_refs = sn_routes[0]["spec"]["rules"][0]["backendRefs"]
        .as_array()
        .unwrap();
    assert_eq!(sn_refs.len(), 2);
    assert_eq!(sn_refs[0]["weight"], 80);
    assert_eq!(sn_refs[1]["weight"], 20);
}

#[test]
fn prop_r2_modsec_crlf_default_action_lowercase_and_multi_excl() {
    // 1. CRLF (\r\n) continuations without space injection into split regex + even \\ + comments
    let crlf = concat!(
        "# CRLF comment\r\n",
        "SecRuleEngine On\r\n",
        "SecRule ARGS \"@rx foo\\\r\nbar\" \"id:301,phase:2,deny\"\r\n",
        "SecRule ARGS \"@rx keep_bs\\\\\" \\\r\n  \"id:302,phase:2,deny\"\r\n",
    );
    let tr_crlf = modsec::translate_modsec_text(crlf);
    assert_eq!(tr_crlf.custom_rules.len(), 2);
    assert_eq!(tr_crlf.custom_rules[0].pattern, "foobar");
    assert_eq!(tr_crlf.custom_rules[1].pattern, r"keep_bs\\");

    // 2. SecDefaultAction per-phase inheritance (pass + t:lowercase), t:none clearing, response-phase isolation
    let def_conf = r#"
SecRuleEngine On
SecDefaultAction "phase:1,pass,log"
SecDefaultAction "phase:2,pass,t:lowercase"
SecDefaultAction "phase:4,deny"
SecRule ARGS "@contains p1_obs" "id:401,phase:1"
SecRule ARGS "@contains p1_deny" "id:402,phase:1,deny"
SecRule ARGS "@contains p2_ci" "id:403,phase:2"
SecRule ARGS "@contains p2_none" "id:404,phase:2,t:none,deny"
SecRule ARGS "@contains UPPER" "id:405,phase:2"
SecRule REQUEST_URI "@beginsWith /secret" "id:406,phase:2,allow"
SecRule REQUEST_URI "@beginsWith /secret" "id:407,phase:2,ctl:ruleRemoveById=942100"
SecRule REQUEST_URI "@beginsWith /safe" "id:408,phase:2,t:none,allow"
SecRule ARGS "@contains skipme" "id:409,phase:2,deny,skip:1"
SecRule ARGS "@contains skipafter" "id:410,phase:2,deny,skipAfter:END"
SecRule ARGS "@contains redirme" "id:411,phase:2,redirect:https://example.com"
SecAction "id:412,phase:1,deny"
SecMarker END
"#;
    let tr = modsec::translate_modsec_text(def_conf);
    let m = modsec::build_security_policy_manifest(&tr, "p", "prod", "HTTPRoute", "r", false);
    modsec::validate_security_policy_manifest(&m).unwrap();
    let find_r = |id: &str| tr.custom_rules.iter().find(|r| r.id == id);
    assert_eq!(
        find_r("modsec-401").unwrap().mode,
        Some(crate::defense::DefenseMode::Observe)
    );
    assert!(!find_r("modsec-401").unwrap().case_insensitive);
    assert_eq!(find_r("modsec-402").unwrap().mode, None);
    assert_eq!(
        find_r("modsec-403").unwrap().mode,
        Some(crate::defense::DefenseMode::Observe)
    );
    assert!(find_r("modsec-403").unwrap().case_insensitive);
    assert_eq!(find_r("modsec-404").unwrap().mode, None);
    assert!(!find_r("modsec-404").unwrap().case_insensitive);
    // Rule 405 inherited t:lowercase with uppercase literal -> must emit review warning
    assert!(
        tr.findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("405") && f.severity == "review")
    );
    // Rules 406 & 407 inherited t:lowercase -> path_pfx MUST be rejected (INV-26); only rule 408 (t:none) allowed!
    assert_eq!(tr.exclusions.len(), 1);
    assert_eq!(tr.exclusions[0].path_prefix.as_deref(), Some("/safe"));
    // skip / skipAfter / redirect rules must NEVER emit customRule
    for id in ["modsec-409", "modsec-410", "modsec-411"] {
        assert!(find_r(id).is_none(), "{id} must not emit customRule");
    }
    // Disruptive SecAction 412 emits review finding; SecMarker noted as warning
    assert!(
        tr.findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("412") && f.severity == "review")
    );
    assert!(
        tr.findings
            .iter()
            .any(|f| f.severity == "warning" && f.message.contains("SecMarker"))
    );

    // 3. Batch ReDoS rejection reopens customRules slots so 64 valid rules still convert!
    let mut batch = String::from("SecRuleEngine On\n");
    for i in 0..5 {
        batch.push_str(&format!(
            "SecRule ARGS \"@rx a{{1000000}}\" \"id:{},phase:2,deny\"\n",
            500 + i
        ));
    }
    batch.push_str(&format!(
        "SecRule ARGS \"@rx {}\" \"id:510,phase:2,deny\"\n",
        "x".repeat(600)
    ));
    batch.push_str("SecRule ARGS \"@rx (?=lookahead)x\" \"id:511,phase:2,deny\"\n");
    for i in 0..64 {
        batch.push_str(&format!(
            "SecRule ARGS \"@rx valid_pat_{i}_[0-9]+\" \"id:{},phase:2,deny\"\n",
            600 + i
        ));
    }
    let tr_b = modsec::translate_modsec_text(&batch);
    assert_eq!(
        tr_b.custom_rules.len(),
        64,
        "valid rules must fill all 64 slots after bad regexes evicted"
    );
    let mb = modsec::build_security_policy_manifest(&tr_b, "p", "prod", "HTTPRoute", "r", false);
    modsec::validate_security_policy_manifest(&mb).unwrap();

    // 4. Multi-var exclusions in SecRule and SecRuleUpdateTargetById (pipe, comma, mixed additive)
    let multi = r#"
SecRule ARGS|!ARGS:a|!ARGS:b "@contains evil" "id:701,phase:2,deny"
SecRule !ARGS:a|!ARGS:b "@contains evil" "id:702,phase:2,deny"
SecRuleUpdateTargetById 942190 "!ARGS:a|!ARGS:b"
SecRuleUpdateTargetById 942191 "!ARGS:c,!REQUEST_HEADERS:X-Ok"
SecRuleUpdateTargetById 942192 "!ARGS:d|ARGS:additive_bad"
"#;
    let tr_m = modsec::translate_modsec_text(multi);
    assert_eq!(tr_m.custom_rules.len(), 1);
    assert_eq!(tr_m.custom_rules[0].id, "modsec-701");
    assert!(
        tr_m.findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("701") && f.message.contains("Negated"))
    );
    let excl_pairs: Vec<(&str, &str)> = tr_m
        .exclusions
        .iter()
        .map(|e| (e.rule_ids[0].as_str(), e.target.as_deref().unwrap()))
        .collect();
    assert!(excl_pairs.contains(&("modsec-942190", "arg:a")));
    assert!(excl_pairs.contains(&("modsec-942190", "arg:b")));
    assert!(excl_pairs.contains(&("modsec-942191", "arg:c")));
    assert!(excl_pairs.contains(&("modsec-942191", "header:x-ok")));
    assert!(excl_pairs.contains(&("modsec-942192", "arg:d")));
    assert!(!excl_pairs.iter().any(|(_, t)| *t == "arg:additive_bad"));
    assert!(
        tr_m.findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("942192") && f.message.contains("additive"))
    );
}
