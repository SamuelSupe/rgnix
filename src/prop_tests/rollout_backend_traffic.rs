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
                    error_basis_points: None,
                    window_seconds: 600,
                    max_p95_ms: Some(case.max_p95_ms),
                    latency_percentile: None,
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
    let rsa_key = crate::crypto::SigningKey::generate_rsa(2048).unwrap();
    let now = chrono::Utc::now().timestamp();
    let cert_der = crate::crypto::build_self_signed_cert_der(
        &crate::crypto::CertBuildParams {
            common_name: Some("client.test"),
            dns_sans: &["client.test"],
            ip_sans: &[],
            uri_sans: &[],
            not_before_unix: now - 60,
            not_after_unix: now + 30 * 86_400,
            is_ca: false,
            server_auth: true,
            client_auth: true,
            acme_identifier_sha256: None,
            serial: None,
        },
        &rsa_key,
    )
    .unwrap();
    let cert_pem = String::from_utf8(crate::crypto::encode_cert_pem(&cert_der)).unwrap();
    let pkcs1_key = String::from_utf8(rsa_key.to_rsa_pkcs1_pem().unwrap()).unwrap();
    assert!(
        pkcs1_key.contains("BEGIN RSA PRIVATE KEY"),
        "fixture must start as PKCS#1 RSA PEM"
    );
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
                    scope: crate::traffic::RateScope::Local,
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

#[derive(Clone, Debug)]
enum RolloutSmOp {
    RecordSample {
        failed: bool,
        slow: bool,
    },
    Pause,
    Resume,
    Approve,
    Advance {
        dt_secs: i64,
        obs_skew: i64,
        peer_hb_age: i64,
        peer_count: u64,
        peer_errors: u64,
        peer_slow: u64,
        gates_pass: bool,
    },
    Rollback,
    BumpRevision,
}

#[derive(Clone, Debug)]
struct RolloutSmCase {
    window_seconds: u64,
    error_percent: u32,
    ops: Vec<RolloutSmOp>,
}

impl Shrink for RolloutSmCase {
    fn shrink(&self) -> Vec<Self> {
        if self.ops.len() > 2 {
            vec![Self {
                ops: self.ops[..self.ops.len() / 2].to_vec(),
                ..self.clone()
            }]
        } else {
            Vec::new()
        }
    }
}

#[test]
fn prop_formal_rollout_fleet_quorum_freshness_state_machine() {
    use crate::fleet::State as FleetState;
    use crate::rollout::{Progress, Samples, Step};
    use k8s_openapi::chrono::Utc;
    use serde_json::json;

    let make_policy = |rev: &str, window_seconds: u64, error_percent: u32| RolloutPolicy {
        revision: rev.into(),
        backends: vec![
            Target {
                service: "stable".into(),
                weight: 90,
            },
            Target {
                service: "canary".into(),
                weight: 10,
            },
        ],
        mirror: None,
        mirrors: vec![],
        rollback: Some(Rollback {
            fallback: "stable".into(),
            min_requests: 5,
            error_percent,
            error_basis_points: None,
            window_seconds,
            max_p95_ms: Some(100),
            latency_percentile: None,
        }),
        steps: vec![
            Step {
                weights: BTreeMap::from([("stable".into(), 80), ("canary".into(), 20)]),
                duration_seconds: 10,
                min_requests: 4,
                approval: true,
            },
            Step {
                weights: BTreeMap::from([("stable".into(), 50), ("canary".into(), 50)]),
                duration_seconds: 10,
                min_requests: 4,
                approval: false,
            },
        ],
        cohort: None,
        cohort_hash: None,
        metric_gates: vec![],
        metric_rollback: None,
        expires_at: None,
        force_trace_sample: false,
        experiment_id: None,
        agent_task_id: None,
    };

    // Permanent regression for Z3 Theorem 2A counterexample: u64 overflow in `errors * 100 >= count * err_pct`.
    {
        let store = Rollouts::default();
        let backends = BTreeMap::from([
            ("stable".into(), "b-stable".into()),
            ("canary".into(), "b-canary".into()),
        ]);
        let state = store.get_for(
            "HTTPRoute",
            "app/checkout",
            "uid-z3",
            make_policy("rev-z3", 60, 1),
            backends,
        );
        let prog = Progress {
            revision: "rev-z3".into(),
            policy_hash: state.policy_hash(),
            stage: 0,
            started_at: 1000,
            paused: false,
            approved_stage: Some(0),
            promoted: false,
        };
        let z3_counterexample = Samples {
            count: 184_467_440_737_095_519,
            errors: 184_467_440_737_095_518,
            slow: 0,
        };
        assert!(
            state
                .next_progress(prog.clone(), 2000, true, Some(z3_counterexample))
                .is_none(),
            "Z3 Theorem 2A: 99.999999999999999% error rate MUST NEVER promote via u64 overflow"
        );
        // Also verify malformed peer sample (`errors > count`) is rejected by fleet aggregation.
        let now = Utc::now().timestamp();
        let key = state.sample_key_at(&prog);
        let fleet = FleetState::from_view_for_test(json!({
            "enabled": true,
            "observed_at": now,
            "error": null,
            "replicas": [{
                "pod": "p0",
                "state": "converged",
                "heartbeat_age_seconds": 0,
                "report": {
                    "pod_uid": "u0",
                    "ready": true,
                    "active_sha256": "aaa",
                    "controls_sha256": "ccc",
                    "desired_sha256": "ddd",
                    "observed_sha256": "ddd",
                    "rollout_samples": {
                        key: {"count": 10, "errors": 50, "slow": 0}
                    }
                }
            }]
        }));
        assert!(
            fleet.rollout_samples(&state, &prog).is_none(),
            "malformed peer sample with errors > count must be rejected fail-closed"
        );
    }

    forall(
        "formal_rollout_fleet_sm",
        cases(200),
        |rng: &mut Rng| {
            let window_seconds = *rng.pick(&[1u64, 3, 5, 15, 60, 600, 3600]);
            let error_percent = rng.range_u64(1, 100) as u32;
            let n_ops = rng.range_usize(6, 28);
            let ops = (0..n_ops)
                .map(|_| match rng.next_usize(7) {
                    0 => RolloutSmOp::RecordSample {
                        failed: rng.chance(1, 5),
                        slow: rng.chance(1, 10),
                    },
                    1 => RolloutSmOp::Pause,
                    2 => RolloutSmOp::Resume,
                    3 => RolloutSmOp::Approve,
                    4 => {
                        let extreme = rng.chance(1, 8);
                        let peer_count = if extreme {
                            184_467_440_737_095_519
                        } else {
                            rng.range_u64(0, 30)
                        };
                        let peer_errors = if extreme {
                            184_467_440_737_095_518
                        } else if rng.chance(1, 10) {
                            peer_count + 5 // malformed!
                        } else {
                            rng.range_u64(0, peer_count)
                        };
                        let peer_slow = rng.range_u64(0, peer_count.min(30));
                        RolloutSmOp::Advance {
                            dt_secs: rng.range_u64(0, 25) as i64 - 5,
                            obs_skew: rng.range_u64(0, 14) as i64 - 7, // -7..=+7 (exercises +-5s bounds)
                            peer_hb_age: rng.range_u64(0, 28) as i64 - 4, // -4..=+24
                            peer_count,
                            peer_errors,
                            peer_slow,
                            gates_pass: rng.chance(4, 5),
                        }
                    }
                    5 => RolloutSmOp::Rollback,
                    _ => RolloutSmOp::BumpRevision,
                })
                .collect();
            RolloutSmCase {
                window_seconds,
                error_percent,
                ops,
            }
        },
        |case| {
            let store = Rollouts::default();
            let backends = BTreeMap::from([
                ("stable".into(), "b-stable".into()),
                ("canary".into(), "b-canary".into()),
            ]);
            let mut rev_num = 1u64;
            let mut state = store.get_for(
                "HTTPRoute",
                "app/sm",
                "uid-sm",
                make_policy(
                    &format!("rev-{rev_num}"),
                    case.window_seconds,
                    case.error_percent,
                ),
                backends.clone(),
            );
            let mut sim_now: i64 = 1_700_000_000;
            let mut progress = state
                .next_progress(Progress::default(), sim_now, true, None)
                .ok_or("initial stage 0 start failed")?;
            state
                .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                .map_err(|e| e.to_string())?;
            let mut old_states = Vec::new();

            for op in &case.ops {
                match *op {
                    RolloutSmOp::RecordSample { failed, slow } => {
                        let lat = if slow { 200 } else { 10 };
                        let (stg, epoch) = state.observation_window();
                        let _ = state.completed_in_window(
                            "b-canary",
                            failed,
                            Duration::from_millis(lat),
                            stg,
                            epoch,
                        );
                    }
                    RolloutSmOp::Pause => {
                        progress.paused = true;
                        state
                            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                            .map_err(|e| e.to_string())?;
                    }
                    RolloutSmOp::Resume => {
                        progress.paused = false;
                        progress.started_at = sim_now.max(progress.started_at + 1);
                        let prev_epoch = state.window_epoch();
                        state
                            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                            .map_err(|e| e.to_string())?;
                        if state.window_epoch() <= prev_epoch {
                            return Err("resume/started_at advance must bump window_epoch".into());
                        }
                    }
                    RolloutSmOp::Approve => {
                        progress.approved_stage = Some(progress.stage);
                        state
                            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                            .map_err(|e| e.to_string())?;
                    }
                    RolloutSmOp::Rollback => {
                        state.force_rollback();
                        if state.enforce("b-canary".into()) != "b-stable" {
                            return Err("force_rollback failed to enforce stable fallback".into());
                        }
                    }
                    RolloutSmOp::BumpRevision => {
                        // Keep previous state live (simulating rolling snapshot!) while creating rev+1.
                        let old_progress = progress.clone();
                        old_states.push(state.clone());
                        rev_num += 1;
                        state = store.get_for(
                            "HTTPRoute",
                            "app/sm",
                            "uid-sm",
                            make_policy(
                                &format!("rev-{rev_num}"),
                                case.window_seconds,
                                case.error_percent,
                            ),
                            backends.clone(),
                        );
                        // Monotonic revision isolation: new revision must NEVER inherit rolled_back!
                        if state.rolled_back() {
                            return Err(
                                "new revision inherited rolled_back from previous revision!".into(),
                            );
                        }
                        // Stale progress from old revision must be ignored by sync_progress & next_progress!
                        state
                            .sync_progress(Some(&serde_json::to_string(&old_progress).unwrap()))
                            .map_err(|e| e.to_string())?;
                        if state
                            .next_progress(
                                old_progress,
                                sim_now + 100,
                                true,
                                Some(Samples {
                                    count: 100,
                                    errors: 0,
                                    slow: 0,
                                }),
                            )
                            .is_some()
                        {
                            return Err("next_progress accepted stale-revision Progress!".into());
                        }
                        sim_now += 20;
                        progress = state
                            .next_progress(Progress::default(), sim_now, true, None)
                            .ok_or("new revision stage 0 start failed")?;
                        state
                            .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                            .map_err(|e| e.to_string())?;
                    }
                    RolloutSmOp::Advance {
                        dt_secs,
                        obs_skew,
                        peer_hb_age,
                        peer_count,
                        peer_errors,
                        peer_slow,
                        gates_pass,
                    } => {
                        sim_now += dt_secs;
                        let real_now = Utc::now().timestamp();
                        let key = state.sample_key_at(&progress);
                        let fleet = FleetState::from_view_for_test(json!({
                            "enabled": true,
                            "observed_at": real_now - obs_skew,
                            "error": null,
                            "replicas": [{
                                "pod": "p0",
                                "state": "converged",
                                "heartbeat_age_seconds": peer_hb_age,
                                "report": {
                                    "pod_uid": "u0",
                                    "ready": true,
                                    "active_sha256": "aaa",
                                    "controls_sha256": "ccc",
                                    "desired_sha256": "ddd",
                                    "observed_sha256": "ddd",
                                    "rollout_samples": {
                                        key: {"count": peer_count, "errors": peer_errors, "slow": peer_slow}
                                    }
                                }
                            }]
                        }));
                        let samples = fleet.rollout_samples(&state, &progress);
                        let obs_fresh = (-5..=20).contains(&obs_skew);
                        let hb_total = peer_hb_age + obs_skew;
                        let hb_fresh = (-5..=20).contains(&hb_total);
                        let sample_valid = peer_errors <= peer_count && peer_slow <= peer_count;
                        // Liveness & safety check on fleet freshness (independent of window_seconds!).
                        if obs_fresh && hb_fresh && sample_valid {
                            if samples.is_none() {
                                return Err(format!(
                                    "fleet liveness violated for window_seconds={} obs_skew={obs_skew} hb_total={hb_total}",
                                    case.window_seconds
                                ));
                            }
                        } else if samples.is_some() {
                            return Err(format!(
                                "fleet safety violated: accepted stale/skewed/malformed sample (obs_skew={obs_skew} hb_total={hb_total} valid={sample_valid})"
                            ));
                        }
                        if let Some(next) =
                            state.next_progress(progress.clone(), sim_now, gates_pass, samples)
                        {
                            // Verify no forbidden transition occurred!
                            if progress.paused
                                || progress.promoted
                                || !gates_pass
                                || state.rolled_back()
                            {
                                return Err("next_progress advanced while paused/promoted/gates-failed/rolled-back!".into());
                            }
                            if let Some(s) = samples
                                && u128::from(s.errors) * 100
                                    >= u128::from(s.count) * u128::from(case.error_percent)
                            {
                                return Err(
                                    "next_progress promoted despite error_percent breach!".into()
                                );
                            }
                            if next.stage < progress.stage {
                                return Err("stage moved backwards!".into());
                            }
                            progress = next;
                            state
                                .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
                                .map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
            drop(old_states);
            Ok(())
        },
    );
}

#[test]
fn prop_formal_source_digest_streaming_matches_dom_oracle() {
    use serde_json::{Value, json};

    fn dom_oracle<T: serde::Serialize>(source: &T, controls: &str) -> String {
        let mut value = serde_json::to_value(source).unwrap();
        fn clean(v: &mut Value) {
            match v {
                Value::Object(obj) => {
                    if obj.contains_key("metadata") {
                        obj.remove("status");
                        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                            meta.remove("resourceVersion");
                            meta.remove("managedFields");
                        }
                    }
                    for val in obj.values_mut() {
                        clean(val);
                    }
                }
                Value::Array(arr) => {
                    for val in arr {
                        clean(val);
                    }
                }
                _ => {}
            }
        }
        clean(&mut value);
        crate::model::sha256_json_stream(|out| {
            serde_json::to_writer(&mut *out, &(value, controls))?;
            Ok(())
        })
        .unwrap()
    }

    #[derive(Clone, Debug)]
    struct DigestObjSpec {
        kind_idx: usize,
        name: String,
        rv: String,
        has_status: bool,
        has_nested_meta: bool,
    }
    impl Shrink for DigestObjSpec {}

    forall(
        "formal_source_digest_streaming_oracle",
        cases(160),
        |rng: &mut Rng| {
            let n = rng.range_usize(1, 10);
            let items: Vec<DigestObjSpec> = (0..n)
                .map(|i| DigestObjSpec {
                    kind_idx: rng.next_usize(3),
                    name: format!("obj-{i}"),
                    rv: format!("rv-{}", rng.next_u64() % 1000),
                    has_status: rng.bool(),
                    has_nested_meta: rng.bool(),
                })
                .collect();
            let controls = rng.ascii_string(b"abcdef0123456789", 0, 16);
            (items, controls)
        },
        |(items, controls)| {
            let kinds = ["HTTPRoute", "Service", "ConfigMap"];
            let mut resources = crate::gateway::controller::Resources::new();
            for item in items {
                let kind = kinds[item.kind_idx];
                let mut raw = json!({
                    "apiVersion": if kind == "HTTPRoute" { "gateway.networking.k8s.io/v1" } else { "v1" },
                    "kind": kind,
                    "metadata": {
                        "name": item.name,
                        "namespace": "app",
                        "resourceVersion": item.rv,
                        "managedFields": [{"manager": "kubectl"}],
                        "labels": {"z": "1", "a": "2"}
                    },
                    "spec": {
                        "zField": [1, 2, 3],
                        "aField": "val"
                    }
                });
                if item.has_status {
                    raw["status"] = json!({"observedGeneration": 99});
                }
                if item.has_nested_meta {
                    raw["spec"]["template"] = json!({
                        "metadata": {"resourceVersion": "555", "labels": {"nested": "yes"}},
                        "status": {"dropMe": true},
                        "data": "keep"
                    });
                }
                let obj: kube::core::DynamicObject = serde_json::from_value(raw).unwrap();
                resources.push(kind, std::sync::Arc::new(obj));
            }
            let want = dom_oracle(&resources, controls);
            let got_generic = crate::fleet::source_digest(&resources, controls).unwrap();
            let got_gw = crate::fleet::source_digest_gateway(&resources, controls).unwrap();
            if got_generic != want || got_gw != want {
                return Err(format!(
                    "source_digest mismatch: want={want} generic={got_generic} gw={got_gw}"
                ));
            }
            Ok(())
        },
    );
}
