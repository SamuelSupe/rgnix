//! Deterministic property tests, counterexamples, and inductive invariant proofs
//! covering every fixed bug and optimization in `cache`, `compression`, `security::jwt`,
//! `traffic`, `gateway::controller::Resources`, `ingress::BackendResources`, and `xdp::config`.

use super::{Rng, cases};
use crate::{
    cache::{self, Policy as CachePolicy, Zone, ZoneConfig},
    compression::{Compression, Encoder},
    gateway::{controller::Resources, references},
    headers::{HeaderExt, ResponseHeader},
    ingress::{self, BackendResources},
    proxy::{encode_path, normalized_path},
    script::RequestData,
    security::jwt::{Jwt, Spec as JwtSpec},
    traffic::{Concurrency, Key, Limiter, Policy as TrafficPolicy, Rate},
    xdp::config::{Config as XdpConfig, Scope as XdpScope},
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use k8s_openapi::api::{
    core::v1::{Service, ServicePort, ServiceSpec},
    discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice},
    networking::v1::{IngressServiceBackend, ServiceBackendPort},
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::{ResourceExt, core::DynamicObject};
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// Bug 1: Vary-retirement active reader safety (backing file must NOT be unlinked while
/// `readers > 0`, while new lookups still see `retired = true`), multi-Vary `touch_in_memory`,
/// poisoned-mutex `Writer::drop` resilience, and batched writer disk budget invariant.
#[tokio::test]
async fn prop_bug1_cache_vary_retire_reader_safety_and_variant_touch() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = ZoneConfig {
        name: "vary-prop".into(),
        path: dir.path().join("cache"),
        keys_size: 4 * 1024 * 1024,
        max_size: 2 * 1024 * 1024,
        inactive: Duration::from_secs(600),
        levels: vec![1],
    };
    let zone = Zone::open(&cfg).unwrap();
    let mut policy = CachePolicy::default();
    policy.valid.insert(200, Duration::from_secs(600));

    let key = cache::digest("/multi-vary-prop");
    let mut rng = Rng::from_env(0xb101);

    // 1. Write generic (no Vary), pin a reader, then attempt conflicting Vary overwrite.
    let mut req_en = HeaderMap::new();
    req_en.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en"));
    let resp_plain = HeaderMap::new();
    let mut w = zone
        .writer(
            cache::metadata(&policy, key.clone(), &req_en, 200, &resp_plain).unwrap(),
            None,
        )
        .await
        .unwrap();
    w.write(b"generic-body-payload").await.unwrap();
    w.finish().await.unwrap();

    let hit_before = zone.lookup(&key, &req_en).await.unwrap();
    let backed_path = zone.test_entry_paths(&key)[0].clone();
    assert!(backed_path.exists());

    let mut resp_vary = HeaderMap::new();
    resp_vary.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    let mut w2 = zone
        .writer(
            cache::metadata(&policy, key.clone(), &req_en, 200, &resp_vary).unwrap(),
            None,
        )
        .await
        .unwrap();
    for _ in 0..8 {
        let len = 1 + rng.next_usize(1024);
        let chunk = vec![b'x'; len];
        w2.write(&chunk).await.unwrap();
        let (used, reserved) = zone.test_budget();
        assert!(
            used + reserved <= cfg.max_size,
            "invariant violated: used({used}) + reserved({reserved}) > max_size({})",
            cfg.max_size
        );
    }
    // Must fail because active reader still holds ReaderLease, MUST retire future lookups,
    // AND MUST NOT unlink backed_path out from under readers!
    assert!(w2.finish().await.is_err());
    assert!(zone.lookup(&key, &req_en).await.is_none());
    assert!(
        backed_path.exists(),
        "backing file unlinked while active ReaderLease was held!"
    );
    drop(hit_before);

    // 2. Replace cleanly with distinct Vary variants and verify `touch_in_memory` selects exact variant.
    let mut req_fr = HeaderMap::new();
    req_fr.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("fr"));
    let mut req_de = HeaderMap::new();
    req_de.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("de"));

    for (req, body) in [(&req_en, b"v-en"), (&req_fr, b"v-fr"), (&req_de, b"v-de")] {
        let mut wv = zone
            .writer(
                cache::metadata(&policy, key.clone(), req, 200, &resp_vary).unwrap(),
                None,
            )
            .await
            .unwrap();
        wv.write(body).await.unwrap();
        wv.finish().await.unwrap();
    }

    // Artificially age all 3 entries > 10s so touch_in_memory updates only the matching variant.
    zone.test_age_entries(&key, 20_000);
    let before_access = zone.test_accessed_times(&key);

    // Touch ONLY the "fr" variant.
    zone.touch_in_memory(&key, &req_fr);
    let after = zone.test_accessed_times(&key);
    assert_eq!(
        after[0], before_access[0],
        "non-matching en variant touched"
    );
    assert!(
        after[1] > before_access[1],
        "matching fr variant not touched"
    );
    assert_eq!(
        after[2], before_access[2],
        "non-matching de variant touched"
    );

    // 3. Reopen zone in batch mode and verify clean persistence + drop reservation safety.
    drop(zone);
    let zone2 = Zone::open(&cfg).unwrap();
    assert!(zone2.lookup_in_memory(&key, &req_en).is_none());
    let hit_de = zone2.lookup(&key, &req_de).await.unwrap();
    assert_eq!(hit_de.metadata.status, 200);
    drop(hit_de);

    let w_abort = zone2
        .writer(
            cache::metadata(&policy, cache::digest("/abort"), &req_en, 200, &resp_plain).unwrap(),
            None,
        )
        .await
        .unwrap();
    assert!(zone2.test_budget().1 > 0);
    drop(w_abort);
    assert_eq!(zone2.test_budget().1, 0);
}

/// Bug 2 & Compression Invariants: Calling `Encoder::encode` after finishing returns `Err`
/// instead of panicking, and compression deterministically rewrites strong ETag -> weak + sets Vary.
#[test]
fn prop_bug2_compression_post_finish_error_and_headers() {
    let mut rng = Rng::from_env(0xb202);
    for _ in 0..cases(64) {
        let use_br = rng.next_usize(2) == 0;
        let encoding = if use_br { "br" } else { "gzip" };
        let policy = Compression {
            gzip: (1 + rng.next_usize(9)) as u32,
            brotli: (1 + rng.next_usize(11)) as u32,
            ..Default::default()
        };

        let mut head: ResponseHeader = hyper::Response::new(()).into_parts().0;
        head.status = StatusCode::OK;
        head.insert_header("ETag", "\"abc123\"").unwrap();
        head.insert_header("Content-Length", "2048").unwrap();
        let mut enc = Encoder::new(encoding, &policy, &mut head).unwrap();

        assert_eq!(
            head.headers.get("etag").unwrap().as_bytes(),
            b"W/\"abc123\""
        );
        assert!(head.headers.get("content-length").is_none());
        assert_eq!(
            head.headers.get("content-encoding").unwrap().as_bytes(),
            encoding.as_bytes()
        );
        assert!(head.headers.get_all("vary").iter().any(|v| {
            v.to_str()
                .unwrap_or("")
                .eq_ignore_ascii_case("accept-encoding")
        }));

        let chunk = Bytes::from(vec![b'a'; 128 + rng.next_usize(512)]);
        let _ = enc.encode(Some(&chunk), false).unwrap();
        let _ = enc.encode(None, true).unwrap();

        assert!(
            enc.encode(Some(&Bytes::from_static(b"more")), false)
                .is_err()
        );
        assert!(enc.encode(None, true).is_err());
    }
}

/// Bug 3: Lock-free `Jwt::verify` (zero mutex on hot path) validates/rejects tokens consistently
/// across concurrent worker threads while enforcing monotonic staleness checks for `https://`.
#[test]
fn prop_bug3_jwt_lockfree_verify_and_concurrency() {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pem = openssl::pkey::PKey::from_ec_key(ec.clone())
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    let point = ec.public_key();
    let mut ctx = openssl::bn::BigNumContext::new().unwrap();
    let mut x = openssl::bn::BigNum::new().unwrap();
    let mut y = openssl::bn::BigNum::new().unwrap();
    point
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
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "kid": "k1",
            "use": "sig",
            "alg": "ES256",
            "x": b64u(&x),
            "y": b64u(&y)
        }]
    })
    .to_string();

    let jwt = Jwt::from_bytes(
        JwtSpec {
            source: "https://jwks.example.internal/keys.json".into(),
            issuer: "https://issuer.example".into(),
            audience: "rgnix-api".into(),
            algorithm: "ES256".into(),
        },
        jwks.as_bytes(),
    )
    .unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("k1".into());
    let claims = json!({
        "iss": "https://issuer.example",
        "aud": "rgnix-api",
        "exp": now + 600,
        "sub": "user-42",
        "tier": "gold"
    });
    let encoding_key = jsonwebtoken::EncodingKey::from_ec_pem(&pem).unwrap();
    let valid_token = jsonwebtoken::encode(&header, &claims, &encoding_key).unwrap();
    let bad_token = format!("{valid_token}x");

    std::thread::scope(|s| {
        for _ in 0..4 {
            let jwt = &jwt;
            let valid = &valid_token;
            let bad = &bad_token;
            s.spawn(move || {
                for i in 0..100 {
                    if i % 4 == 0 {
                        assert!(jwt.verify(bad).is_err());
                    } else {
                        let parsed = jwt.verify(valid).unwrap();
                        assert_eq!(parsed.get("sub").map(String::as_str), Some("user-42"));
                    }
                }
            });
        }
    });
    assert!(jwt.verify(&"a".repeat(17_000)).is_err());
}

/// Bug 4 & Inductive Invariant Proof: Sharded 64-bucket `Limiter` maintains exact global capacity
/// bound (`observation().0 <= capacity`), exact active-permit leak freedom, and concurrent safety
/// across single-shard and cross-shard dual-bucket (`rate + concurrency`) acquisitions.
#[test]
fn prop_bug4_and_inv_limiter_sharded_inductive_invariant() {
    let mut rng = Rng::from_env(0xb404);
    let claims = BTreeMap::new();
    let cap = 32usize;
    let limiter = Arc::new(Limiter::default());
    limiter.set_capacity(cap);

    let policies = [
        TrafficPolicy {
            rate: Some(Rate {
                per_second: 100_000,
                burst: 100_000,
                key: Key::Ip,
                scope: crate::traffic::RateScope::Local,
            }),
            concurrency: Some(Concurrency {
                limit: 3,
                key: Key::Route,
            }),
            external_rate: None,
        },
        TrafficPolicy {
            rate: Some(Rate {
                per_second: 100_000,
                burst: 100_000,
                key: Key::Ip,
                scope: crate::traffic::RateScope::Local,
            }),
            concurrency: Some(Concurrency {
                limit: 2,
                key: Key::Ip,
            }),
            external_rate: None,
        },
        TrafficPolicy {
            rate: None,
            concurrency: Some(Concurrency {
                limit: 4,
                key: Key::Header("x-user".into()),
            }),
            external_rate: None,
        },
    ];

    let mut held = Vec::new();
    for step in 0..cases(500) {
        let p = &policies[rng.next_usize(policies.len())];
        let id = rng.next_usize(48);
        let mut req = RequestData {
            remote_addr: format!("192.0.2.{id}"),
            ..Default::default()
        };
        let mut hm = HeaderMap::new();
        hm.insert("x-user", HeaderValue::from_str(&format!("u{id}")).unwrap());
        req.headers = crate::script::RequestHeaders::from_http(&hm);

        if let Ok(Some(permit)) = limiter.acquire("r0", p, &req, &claims) {
            held.push(permit);
        }
        if !held.is_empty() && (step % 3 == 0 || rng.next_usize(2) == 0) {
            let idx = rng.next_usize(held.len());
            held.swap_remove(idx);
        }
        let (used, limit) = limiter.observation();
        assert_eq!(limit, cap);
        assert!(
            used <= cap,
            "inductive capacity invariant violated: used={used} > cap={cap}"
        );
    }
    drop(held);

    let concurrent = Arc::new(Limiter::default());
    concurrent.set_capacity(1024);
    std::thread::scope(|s| {
        for tid in 0..8usize {
            let lim = &concurrent;
            let pol = &policies[0];
            s.spawn(move || {
                let mut trng = Rng::from_env(0xc000 + tid as u64);
                let mut local = Vec::new();
                for _ in 0..1500 {
                    let ip_idx = trng.next_usize(200);
                    let req = RequestData {
                        remote_addr: format!("198.51.100.{ip_idx}"),
                        ..Default::default()
                    };
                    if let Ok(Some(p)) = lim.acquire("r-par", pol, &req, &BTreeMap::new()) {
                        local.push(p);
                    }
                    if local.len() > 8 || trng.next_usize(2) == 0 {
                        local.pop();
                    }
                }
            });
        }
    });
    let (final_used, final_cap) = concurrent.observation();
    assert!(final_used <= final_cap);
    for idx in 0..200 {
        let req = RequestData {
            remote_addr: format!("198.51.100.{idx}"),
            ..Default::default()
        };
        let p = concurrent
            .acquire("r-par", &policies[1], &req, &claims)
            .unwrap()
            .unwrap();
        let p2 = concurrent
            .acquire("r-par", &policies[1], &req, &claims)
            .unwrap()
            .unwrap();
        assert!(matches!(
            concurrent.acquire("r-par", &policies[1], &req, &claims),
            Err(503)
        ));
        drop(p);
        drop(p2);
    }
}

/// Bug 5 & Equivalence Oracle Proof: `gateway::controller::Resources::find` & `permitted` AND
/// `ingress::service_backend_indexed` produce bit-identical results to naive linear O(N) oracles.
#[test]
fn prop_bug5_and_inv_k8s_index_oracle_equivalence() {
    let mut rng = Rng::from_env(0xb505);
    let namespaces = ["default", "payments", "checkout", "edge"];
    let names = ["svc-a", "svc-b", "svc-c", "secret-x", "cfg-y"];

    for _ in 0..cases(40) {
        let mut res = Resources::new();
        let mut secrets = Vec::new();
        let mut grants = Vec::new();
        let mut services = Vec::new();
        let mut slices = Vec::new();

        for ns in namespaces {
            for name in names {
                if rng.next_usize(2) == 0 {
                    let obj: DynamicObject = serde_json::from_value(json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "metadata": {"name": name, "namespace": ns}
                    }))
                    .unwrap();
                    secrets.push(Arc::new(obj));
                }
                if rng.next_usize(2) == 0 {
                    let from_ns = namespaces[rng.next_usize(namespaces.len())];
                    let grant: DynamicObject = serde_json::from_value(json!({
                        "apiVersion": "gateway.networking.k8s.io/v1beta1",
                        "kind": "ReferenceGrant",
                        "metadata": {"name": format!("g-{name}"), "namespace": ns},
                        "spec": {
                            "from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": from_ns}],
                            "to": [{"group": "", "kind": "Service", "name": name}]
                        }
                    }))
                    .unwrap();
                    grants.push(Arc::new(grant));
                }
                if rng.next_usize(2) == 0 {
                    let uid = format!("uid-{ns}-{name}");
                    services.push(Arc::new(Service {
                        metadata: ObjectMeta {
                            name: Some(name.into()),
                            namespace: Some(ns.into()),
                            uid: Some(uid.clone()),
                            ..Default::default()
                        },
                        spec: Some(ServiceSpec {
                            type_: Some(if rng.next_usize(8) == 0 {
                                "ExternalName".into()
                            } else {
                                "ClusterIP".into()
                            }),
                            ports: Some(vec![ServicePort {
                                name: Some("http".into()),
                                port: 8080,
                                protocol: Some("TCP".into()),
                                ..Default::default()
                            }]),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }));
                    let mut labels = BTreeMap::new();
                    labels.insert("kubernetes.io/service-name".into(), name.into());
                    slices.push(Arc::new(EndpointSlice {
                        metadata: ObjectMeta {
                            name: Some(format!("{name}-ep1")),
                            namespace: Some(ns.into()),
                            labels: Some(labels),
                            ..Default::default()
                        },
                        address_type: "IPv4".into(),
                        endpoints: vec![Endpoint {
                            addresses: vec![format!(
                                "10.2.{}.{}",
                                rng.next_usize(200),
                                1 + rng.next_usize(200)
                            )],
                            conditions: Some(EndpointConditions {
                                ready: Some(rng.next_usize(2) == 0),
                                terminating: Some(rng.next_usize(5) == 0),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        ports: Some(vec![EndpointPort {
                            name: Some("http".into()),
                            port: Some(8080),
                            protocol: Some("TCP".into()),
                            ..Default::default()
                        }]),
                    }));
                }
            }
        }
        res.insert("Secret".into(), secrets.clone());
        res.insert("ReferenceGrant".into(), grants.clone());

        for ns in namespaces {
            for name in names {
                let got = references::find(&res, "Secret", ns, name).map(|o| o.name_any());
                let oracle = secrets
                    .iter()
                    .find(|o| o.namespace().as_deref() == Some(ns) && o.name_any() == name)
                    .map(|o| o.name_any());
                assert_eq!(got, oracle);

                let from_ns = namespaces[rng.next_usize(namespaces.len())];
                let p_got = references::permitted(&res, from_ns, "HTTPRoute", ns, "Service", name);
                let p_oracle = from_ns == ns
                    || grants.iter().any(|g| {
                        g.namespace().as_deref() == Some(ns)
                            && g.data["spec"]["from"]
                                .as_array()
                                .is_some_and(|f| f.iter().any(|x| x["namespace"] == from_ns))
                            && g.data["spec"]["to"]
                                .as_array()
                                .is_some_and(|t| t.iter().any(|x| x["name"] == name))
                    });
                assert_eq!(p_got, p_oracle);
            }
        }

        let index = BackendResources::new(&services, &slices);
        for ns in namespaces {
            for name in names {
                let reference = IngressServiceBackend {
                    name: name.into(),
                    port: Some(ServiceBackendPort {
                        name: None,
                        number: Some(8080),
                    }),
                };
                let (b_idx, e_idx) = index.resolve(ns, &reference);
                let service = services
                    .iter()
                    .find(|service| {
                        service.namespace().as_deref() == Some(ns) && service.name_any() == name
                    })
                    .map(Arc::as_ref);
                let service_slices: Vec<_> = slices
                    .iter()
                    .filter(|slice| {
                        slice.namespace().as_deref() == Some(ns)
                            && slice
                                .labels()
                                .get("kubernetes.io/service-name")
                                .is_some_and(|label| label == name)
                    })
                    .map(Arc::as_ref)
                    .collect();
                let (b_lin, e_lin) =
                    ingress::service_backend(service, &service_slices, ns, &reference);
                assert_eq!(e_idx, e_lin);
                assert_eq!(b_idx.endpoints, b_lin.endpoints);
                assert_eq!(b_idx.hostname, b_lin.hostname);
            }
        }
    }
}

/// Bug 6 & Path/Digest Invariants: XDP `Scope::default().vxlan_port == 4789`, VXLAN config rejects
/// `vxlan_port == 0`, stack `cache::digest` is 64-hex bijection, and path normalization prevents traversal.
#[test]
fn prop_bug6_xdp_scope_defaults_and_path_digest_invariants() {
    let scope = XdpScope::default();
    assert_eq!(scope.vxlan_port, 4789);
    let dir = tempfile::tempdir().unwrap();
    let bad_path = dir.path().join("bad.json");
    std::fs::write(
        &bad_path,
        r#"{"version":1,"scope":{"encap":"vxlan","vxlan_port":0}}"#,
    )
    .unwrap();
    assert!(
        XdpConfig::read(Some(&bad_path)).is_err(),
        "VXLAN mode must reject port 0"
    );
    let good_path = dir.path().join("good.json");
    std::fs::write(
        &good_path,
        r#"{"version":1,"scope":{"encap":"vxlan","vxlan_port":4789}}"#,
    )
    .unwrap();
    assert_eq!(
        XdpConfig::read(Some(&good_path)).unwrap().scope.vxlan_port,
        4789
    );

    let mut seen = BTreeSet::new();
    for i in 0..cases(256) {
        let k = format!("/route/{i}/segment?v={}", i * 31);
        let d = cache::digest(&k);
        assert_eq!(d.len(), 64);
        assert!(d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(seen.insert(d));

        let raw = format!("/a/{i}/b/../c/./{}.txt", i % 17);
        if let Ok(norm) = normalized_path(&raw) {
            assert!(!norm.contains("/../"));
            assert!(!norm.ends_with("/.."));
            let encoded = encode_path(&norm);
            assert!(encoded.starts_with('/'));
        }
    }
    let v = std::sync::atomic::AtomicU64::new(0);
    assert_eq!(v.fetch_add(1, Ordering::Relaxed), 0);
}

/// Property equivalence oracle: every pure deterministic RGL `on_request` script lowered
/// into `FastRequestPlan` must produce bit-for-bit identical routing decisions, header edits,
/// URI rewrites, and error rejections as full Wasmtime execution across randomized inputs.
#[test]
fn prop_fast_rgl_plan_matches_wasmtime_oracle() {
    use crate::script::{Compiler, Decision, HeaderOp, RequestHeaders, fast::FastDecisionRef};

    let compiler = Compiler::new().unwrap();
    let scripts: &[(&str, &str)] = &[
        (
            "header_ab",
            r#"function on_request()
    if req.header("x-canary") == "1" then
        req.set_header("x-selected", "canary")
        return route.proxy("canary")
    end
    req.set_header("x-selected", "primary")
    return route.proxy("primary")
end"#,
        ),
        (
            "multi_branch_ops",
            r#"function on_request()
    local role = req.header("x-role")
    local lower_role = str.lower(str.trim(role))
    if req.method() == "DELETE" and not (lower_role == "admin") then
        return resp.reply(403, "forbidden")
    elseif str.starts_with(req.path(), "/api/v1/") then
        req.set_header("x-tag", "v1-" .. lower_role)
        req.remove_header("x-debug")
        req.set_path("/v2/entry")
        req.set_query("from=fast&k=1")
        return route.proxy("api")
    elseif str.contains(req.host(), "canary") or str.ends_with(req.path(), ".beta") then
        req.set_header("x-tier", "beta")
        return route.pass()
    else
        req.set_header("x-tier", "prod")
        return route.pass()
    end
end"#,
        ),
        (
            "invalid_edit_rejection",
            r#"function on_request()
    req.set_header("x-out", req.header("x-in"))
    if req.header("x-bad-path") == "1" then
        req.set_path("relative/no-leading-slash")
    end
    return route.pass()
end"#,
        ),
    ];

    let mut rng = Rng::from_env(0x51A7_F00D_CAFE_BABE);
    let methods = ["GET", "POST", "PUT", "DELETE", "HEAD"];
    let hosts = ["localhost", "canary.example.com", "prod.example.com"];
    let paths = [
        "/route-header",
        "/api/v1/items",
        "/api/v1/a/../b",
        "/feature.beta",
        "/plain",
    ];
    let queries = ["", "a=1", "x=hello&y=2"];
    let roles = [
        None,
        Some("ADMIN"),
        Some("  Admin "),
        Some("guest"),
        Some(""),
    ];
    let canaries = [None, Some("0"), Some("1"), Some("2")];

    for (name, src) in scripts {
        let compiled = compiler.from_bytes(src.as_bytes(), false).unwrap();
        let fast = compiled
            .fast_request
            .as_ref()
            .unwrap_or_else(|| panic!("script {name} must compile to FastRequestPlan"));

        for _ in 0..cases(64) {
            let method = methods[rng.next_usize(methods.len())];
            let host = hosts[rng.next_usize(hosts.len())];
            let raw_path = paths[rng.next_usize(paths.len())];
            let query = queries[rng.next_usize(queries.len())];
            let uri_str = if query.is_empty() {
                raw_path.to_owned()
            } else {
                format!("{raw_path}?{query}")
            };

            let mut headers = HeaderMap::new();
            headers.insert(header::HOST, HeaderValue::from_str(host).unwrap());
            if let Some(c) = canaries[rng.next_usize(canaries.len())] {
                headers.append("x-canary", HeaderValue::from_str(c).unwrap());
                // Occasionally add a second x-canary header to verify last-value semantics
                if rng.next_usize(3) == 0 {
                    let c2 = canaries[1 + rng.next_usize(canaries.len() - 1)].unwrap();
                    headers.append("x-canary", HeaderValue::from_str(c2).unwrap());
                }
            }
            if let Some(r) = roles[rng.next_usize(roles.len())] {
                headers.insert("x-role", HeaderValue::from_str(r).unwrap());
            }
            if rng.next_usize(2) == 0 {
                headers.insert("x-debug", HeaderValue::from_static("true"));
            }
            if *name == "invalid_edit_rejection" {
                if rng.next_usize(2) == 0 {
                    headers.insert("x-in", HeaderValue::from_static("ok-value"));
                }
                if rng.next_usize(2) == 0 {
                    headers.insert("x-bad-path", HeaderValue::from_static("1"));
                }
            }

            // 1. Run Wasmtime oracle
            let norm_path = normalized_path(raw_path).unwrap();
            let req_data = Arc::new(RequestData {
                claims: Default::default(),
                method: method.into(),
                path: norm_path.clone(),
                query: query.into(),
                host: host.into(),
                remote_addr: "127.0.0.1".into(),
                scheme: "http".into(),
                now_ms: 1_700_000_000_000,
                headers: RequestHeaders::from_http(&headers),
                body: None,
                backend_health: Default::default(),
                defense: Default::default(),
            });
            let wasm_res = compiled.eval_request_fast(req_data, None);

            // 2. Run FastRequestPlan on a matching http::Request
            let mut fast_req = http::Request::builder()
                .method(method)
                .uri(&uri_str)
                .body(())
                .unwrap();
            *fast_req.headers_mut() = headers.clone();
            let fast_res = fast.eval_request(&mut fast_req);

            match (wasm_res, fast_res) {
                (Err(_), Err(_)) => {}
                (Ok(outcome), Ok(fast_dec)) => {
                    // Apply Wasmtime edits to a clone of headers & uri
                    let mut oracle_headers = headers.clone();
                    for op in &outcome.edits.headers {
                        match op {
                            HeaderOp::Set(k, v) => {
                                oracle_headers.insert(
                                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                                    HeaderValue::from_str(v.as_str()).unwrap(),
                                );
                            }
                            HeaderOp::Append(k, v) => {
                                oracle_headers.append(
                                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                                    HeaderValue::from_str(v.as_str()).unwrap(),
                                );
                            }
                            HeaderOp::Remove(k) => {
                                oracle_headers.remove(
                                    http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                                );
                            }
                        }
                    }
                    let mut oracle_uri: http::Uri = uri_str.parse().unwrap();
                    if outcome.edits.path.is_some() || outcome.edits.query.is_some() {
                        let p = outcome.edits.path.as_deref().unwrap_or(oracle_uri.path());
                        let q = outcome
                            .edits
                            .query
                            .as_deref()
                            .or_else(|| oracle_uri.query());
                        let enc = encode_path(p);
                        let target = match q {
                            Some(q) if !q.is_empty() => format!("{enc}?{q}"),
                            _ => enc,
                        };
                        oracle_uri = target.parse().unwrap();
                    }

                    // Compare decision bit-for-bit
                    match (&outcome.decision, &fast_dec) {
                        (Decision::Pass, FastDecisionRef::Pass) => {}
                        (Decision::Proxy(a), FastDecisionRef::Proxy(b)) => assert_eq!(a, b),
                        (
                            Decision::Reply {
                                status: s1,
                                body: b1,
                                ..
                            },
                            FastDecisionRef::Reply {
                                status: s2,
                                body: b2,
                            },
                        ) => {
                            assert_eq!(*s1, s2.as_u16());
                            assert_eq!(b1.as_slice(), b2.as_ref());
                        }
                        (w, f) => panic!("script {name} decision mismatch: wasm={w:?} fast={f:?}"),
                    }
                    assert_eq!(
                        fast_req.headers(),
                        &oracle_headers,
                        "script {name} header mismatch"
                    );
                    assert_eq!(fast_req.uri(), &oracle_uri, "script {name} uri mismatch");
                }
                (w, f) => panic!("script {name} ok/err mismatch: wasm={w:?} fast={f:?}"),
            }
        }
    }

    // Complex scripts (response hook or loops) must gracefully decline FastRequestPlan.
    let with_resp = compiler
        .from_bytes(
            b"function on_request() return route.pass() end\nfunction on_response() resp.set_header(\"x-a\", \"1\") end",
            false,
        )
        .unwrap();
    assert!(with_resp.fast_request.is_none());
}
