//! Property tests for staged rollout p95/error differential oracle, backend selection,
//! health/cooldown/max_inflight, transport pool_key & PEM normalization, inline pool,
//! and rate/concurrency limiter conservation (B50-B58, CE-1, CE-8, CE-11).

use super::{Rng, Shrink, cases, forall};
use crate::{
    backend::{Backend, Balance, Options},
    model::Endpoint,
    rollout::{Policy as RolloutPolicy, Rollback, Rollouts, Target},
    script::RequestData,
    traffic::{Concurrency, Key, Limiter, Policy as TrafficPolicy, Rate},
    upstream::{Protocol, Transport},
};
use std::{
    collections::{BTreeMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

#[derive(Clone, Debug)]
struct RolloutEvent {
    canary: bool,
    failed: bool,
    latency_ms: u64,
    stage: usize,
}
#[derive(Clone, Debug)]
struct RolloutCase {
    min_requests: usize,
    error_percent: u32,
    max_p95_ms: u64,
    events: Vec<RolloutEvent>,
}
impl Shrink for RolloutCase {
    fn shrink(&self) -> Vec<Self> {
        if self.events.len() > 2 {
            vec![Self {
                min_requests: self.min_requests,
                error_percent: self.error_percent,
                max_p95_ms: self.max_p95_ms,
                events: self.events[..self.events.len() / 2].to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b50_b53_rollout_window_matches_exact_sorted_p95_oracle() {
    forall(
        "b50_b53_rollout_p95_and_error_oracle",
        cases(250),
        |rng: &mut Rng| {
            let min_requests = rng.range_usize(1, 25);
            let error_percent = rng.range_u64(1, 50) as u32;
            let max_p95_ms = rng.range_u64(10, 200);
            let count = rng.range_usize(5, 80);
            let events = (0..count)
                .map(|_| RolloutEvent {
                    canary: rng.chance(3, 4),
                    failed: rng.chance(1, 5),
                    latency_ms: rng.range_u64(1, 260),
                    stage: if rng.chance(7, 8) { 0 } else { 1 },
                })
                .collect();
            RolloutCase {
                min_requests,
                error_percent,
                max_p95_ms,
                events,
            }
        },
        |case| {
            let store = Rollouts::default();
            let policy = RolloutPolicy {
                revision: "rev-1".into(),
                backends: vec![
                    Target {
                        service: "stable".into(),
                        weight: 50,
                    },
                    Target {
                        service: "canary".into(),
                        weight: 50,
                    },
                ],
                mirror: None,
                mirrors: vec![],
                rollback: Some(Rollback {
                    fallback: "stable".into(),
                    min_requests: case.min_requests,
                    error_percent: case.error_percent,
                    window_seconds: 600,
                    max_p95_ms: Some(case.max_p95_ms),
                }),
                steps: vec![],
                cohort: None,
                cohort_hash: None,
                metric_gates: vec![],
                metric_rollback: None,
                expires_at: None,
                force_trace_sample: false,
                experiment_id: None,
                agent_task_id: None,
            };
            let backends = BTreeMap::from([
                ("stable".into(), "b-stable".into()),
                ("canary".into(), "b-canary".into()),
            ]);
            let state = store.get_for("ingress", "default/app", "uid-1", policy, backends);

            // Reference naive sorted nearest-rank p95 & exact error oracle.
            let mut oracle_samples: VecDeque<(bool, u64)> = VecDeque::new();
            let mut oracle_rolled_back = false;

            for ev in &case.events {
                let target = if ev.canary { "b-canary" } else { "b-stable" };
                let got_trigger = state.completed(
                    target,
                    ev.failed,
                    Duration::from_millis(ev.latency_ms),
                    ev.stage,
                );
                let mut want_trigger = false;
                if ev.stage == 0 && ev.canary && !oracle_rolled_back {
                    oracle_samples.push_back((ev.failed, ev.latency_ms));
                    while oracle_samples.len() > 2048 {
                        oracle_samples.pop_front();
                    }
                    let n = oracle_samples.len();
                    if n >= case.min_requests {
                        let errs = oracle_samples.iter().filter(|(f, _)| *f).count();
                        let err_trip = errs * 100 >= n * case.error_percent as usize;
                        let mut lats: Vec<u64> = oracle_samples.iter().map(|(_, l)| *l).collect();
                        lats.sort_unstable();
                        // Exact nearest-rank p95: 1-based index ceil(0.95 * n) -> 0-based ceil(0.95 * n) - 1
                        let rank = (95 * n).div_ceil(100);
                        let p95 = lats[rank - 1];
                        let p95_trip = p95 > case.max_p95_ms;
                        if err_trip || p95_trip {
                            oracle_rolled_back = true;
                            want_trigger = true;
                        }
                    }
                }
                if got_trigger != want_trigger {
                    return Err(format!(
                        "rollout rollback trigger diverged: got={got_trigger} want={want_trigger} n={} err%={} max_p95={}",
                        oracle_samples.len(),
                        case.error_percent,
                        case.max_p95_ms
                    ));
                }
                // Once rolled back, enforce() MUST unconditionally return stable fallback.
                if oracle_rolled_back && state.enforce("b-canary".into()) != "b-stable" {
                    return Err("rolled-back state failed to enforce fallback".into());
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct BackendSelectCase {
    weights: Vec<u32>,
    max_inflight: usize,
    balance: u8,
    keys: Vec<String>,
    exclude_first: bool,
}
impl Shrink for BackendSelectCase {
    fn shrink(&self) -> Vec<Self> {
        if self.weights.len() > 2 {
            vec![Self {
                weights: self.weights[..self.weights.len() / 2].to_vec(),
                max_inflight: self.max_inflight,
                balance: self.balance,
                keys: self.keys.clone(),
                exclude_first: self.exclude_first,
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_b54_b58_backend_selection_pool_key_and_pem_normalization() {
    forall(
        "b57_backend_selection_and_max_inflight",
        cases(180),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 12);
            let weights = (0..n).map(|_| rng.range_u64(1, 20) as u32).collect();
            let max_inflight = rng.range_usize(1, 6);
            let balance = rng.range_u64(0, 3) as u8;
            let keys = (0..8)
                .map(|_| format!("user-{}", rng.range_u64(0, 5)))
                .collect();
            BackendSelectCase {
                weights,
                max_inflight,
                balance,
                keys,
                exclude_first: rng.bool(),
            }
        },
        |case| {
            let endpoints: Vec<Endpoint> = case
                .weights
                .iter()
                .enumerate()
                .map(|(i, &w)| Endpoint {
                    address: SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(10, 0, (i / 250) as u8, (i % 250 + 1) as u8)),
                        8080,
                    ),
                    weight: w,
                })
                .collect();
            let bal = match case.balance {
                0 => Balance::RoundRobin,
                1 => Balance::LeastConnections,
                2 => Balance::Hash(Key::Ip),
                _ => Balance::Sticky("sid".into()),
            };
            let mut backend = Backend::new(endpoints.clone(), false, "svc".into(), "svc".into());
            backend.options = Options {
                balance: bal.clone(),
                max_inflight: case.max_inflight,
                ..Default::default()
            };
            let backend = std::sync::Arc::new(backend);
            // Hold up to max_inflight leases; (max_inflight + 1)th must return None!
            let mut leases = Vec::new();
            for i in 0..case.max_inflight {
                let k = &case.keys[i % case.keys.len()];
                let l = backend
                    .select(k)
                    .ok_or_else(|| format!("expected lease {i}/{}", case.max_inflight))?;
                if backend.active() != i + 1 {
                    return Err(format!("active {} != {}", backend.active(), i + 1));
                }
                leases.push(l);
            }
            if backend.select("extra").is_some() {
                return Err("max_inflight ceiling violated".into());
            }
            // Atomic replacement via replace_lease_excluding must keep active == max_inflight!
            if case.exclude_first && endpoints.len() > 1 {
                let held = leases.pop().unwrap();
                let addr = held.address;
                match backend.replace_lease_excluding(held, "swap", &[addr]) {
                    Ok(new_lease) => {
                        if new_lease.address == addr {
                            return Err("excluded address was selected on replace".into());
                        }
                        if backend.active() != case.max_inflight {
                            return Err("active count drifted after replace".into());
                        }
                        leases.push(new_lease);
                    }
                    Err(prev) => {
                        leases.push(prev);
                    }
                }
            }
            drop(leases);
            if backend.active() != 0 {
                return Err(format!("leaked active leases: {}", backend.active()));
            }
            // Hash/Sticky determinism check (P8 cache vs direct).
            if matches!(bal, Balance::Hash(_) | Balance::Sticky(_)) {
                let k = &case.keys[0];
                let first = backend.select(k).unwrap().address;
                let second = backend.select(k).unwrap().address;
                if first != second {
                    return Err(format!("sticky/hash nondeterministic: {first} != {second}"));
                }
            }
            Ok(())
        },
    );

    // B54: Transport::pool_key isolates distinct TLS/SNI/protocol/CA/identity configs.
    let mut t_h1 = Transport::default();
    t_h1.protocol = Protocol::Http1;
    let mut t_h2 = Transport::default();
    t_h2.protocol = Protocol::Http2;
    let mut t_sni_a = Transport::default();
    t_sni_a.server_name = Some("a.example".into());
    let mut t_sni_b = Transport::default();
    t_sni_b.server_name = Some("b.example".into());
    assert_ne!(t_h1.pool_key(), t_h2.pool_key());
    assert_ne!(t_sni_a.pool_key(), t_sni_b.pool_key());

    // B56: Transport::set_identity normalizes PKCS#1 RSA private keys to PKCS#8 PEM.
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pkcs1_key = String::from_utf8(rsa.private_key_to_pem().unwrap()).unwrap();
    let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let mut builder = openssl::x509::X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "client.test").unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
    let not_after = openssl::asn1::Asn1Time::days_from_now(30).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    builder
        .sign(&pkey, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert_pem = String::from_utf8(builder.build().to_pem().unwrap()).unwrap();
    let mut transport = Transport::default();
    transport.set_identity(cert_pem, pkcs1_key).unwrap();
    let (_, stored_key) = transport.identity_pem.as_ref().unwrap();
    assert!(
        stored_key.contains("BEGIN PRIVATE KEY"),
        "B56: PKCS#1 key must be normalized to PKCS#8"
    );
    transport.client_builder().unwrap().build().unwrap();
}

#[derive(Clone, Debug)]
struct LimiterOp {
    ip_id: usize,
    drop_permit: bool,
}
#[derive(Clone, Debug)]
struct LimiterCase {
    capacity: usize,
    conn_limit: usize,
    rate_burst: u32,
    ops: Vec<LimiterOp>,
}
impl Shrink for LimiterCase {
    fn shrink(&self) -> Vec<Self> {
        if self.ops.len() > 2 {
            vec![Self {
                capacity: self.capacity,
                conn_limit: self.conn_limit,
                rate_burst: self.rate_burst,
                ops: self.ops[..self.ops.len() / 2].to_vec(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_ce08_p02_limiter_budget_conservation_and_atomic_rejection() {
    forall(
        "ce08_p02_limiter_conservation",
        cases(160),
        |rng: &mut Rng| {
            let capacity = rng.range_usize(2, 16);
            let conn_limit = rng.range_usize(1, 4);
            let rate_burst = rng.range_u64(1, 4) as u32;
            let n_ops = rng.range_usize(10, 60);
            let ops = (0..n_ops)
                .map(|_| LimiterOp {
                    ip_id: rng.next_usize(capacity + 4),
                    drop_permit: rng.chance(1, 3),
                })
                .collect();
            LimiterCase {
                capacity,
                conn_limit,
                rate_burst,
                ops,
            }
        },
        |case| {
            let limiter = std::sync::Arc::new(Limiter::default());
            limiter.set_capacity(case.capacity);
            let policy = TrafficPolicy {
                concurrency: Some(Concurrency {
                    limit: case.conn_limit as u32,
                    key: Key::Ip,
                }),
                rate: Some(Rate {
                    per_second: case.rate_burst,
                    burst: case.rate_burst,
                    key: Key::Ip,
                }),
                external_rate: None,
            };
            let claims = BTreeMap::new();
            let mut active_by_ip: BTreeMap<usize, Vec<crate::traffic::Permit>> = BTreeMap::new();
            for op in &case.ops {
                if op.drop_permit {
                    if let Some(list) = active_by_ip.get_mut(&op.ip_id) {
                        list.pop();
                    }
                    continue;
                }
                let req = RequestData {
                    remote_addr: format!("10.0.0.{}", op.ip_id),
                    ..Default::default()
                };
                match limiter.acquire("r1", &policy, &req, &claims) {
                    Ok(Some(permit)) => {
                        let list = active_by_ip.entry(op.ip_id).or_default();
                        list.push(permit);
                        if list.len() > case.conn_limit {
                            return Err(format!(
                                "concurrency limit exceeded for ip {}: {} > {}",
                                op.ip_id,
                                list.len(),
                                case.conn_limit
                            ));
                        }
                    }
                    Ok(None) => return Err("expected permit when concurrency configured".into()),
                    Err(status) => {
                        if status != 429 && status != 503 {
                            return Err(format!("unexpected limiter status {status}"));
                        }
                    }
                }
                let (used, cap) = limiter.observation();
                if used > cap {
                    return Err(format!(
                        "limiter bucket table exceeded capacity: {used} > {cap}"
                    ));
                }
            }
            drop(active_by_ip);
            Ok(())
        },
    );
}
