use super::*;
use crate::{
    model::RuntimeSnapshot,
    rollout::{Policy, Progress},
};

#[test]
fn auto_activated_staged_rollout_records_local_digests_without_report_replicas_flag() {
    let shared = ready_shared(Some("a".repeat(64)));
    let fleet = State::new(false);
    fleet.begin("desired-sha".into());
    fleet.complete(None);
    let report = fleet.report(&shared, "pod-uid-1".into());
    assert_eq!(report.local.desired_sha256, "desired-sha");
    assert_eq!(report.local.observed_sha256, "desired-sha");
    assert_eq!(fleet.confirmed_replicas("active", "controls"), 1);
}

#[test]
fn policy_replica_counts_require_distinct_fresh_matching_publications() {
    let peer = |uid: &str| {
        json!({
            "uid":uid, "state":"converged", "heartbeat_age_seconds":1,
            "report":{"pod_uid":uid, "ready":true, "active_sha256":"active",
                "controls_sha256":"controls", "desired_sha256":"desired", "observed_sha256":"desired"}
        })
    };
    let mut expired = peer("expired");
    expired["heartbeat_age_seconds"] = json!(FRESH_SECONDS);
    let mut rejected = peer("rejected");
    rejected["state"] = json!("rejected");
    let mut drifted = peer("drifted");
    drifted["report"]["observed_sha256"] = json!("old");
    let mut recreated = peer("replacement");
    recreated["report"]["pod_uid"] = json!("former");
    let state = State::from_view_for_test(json!({
        "observed_at": Utc::now().timestamp() - 2,
        "replicas": [peer("a"), peer("a"), peer("b"), expired, rejected, drifted, recreated]
    }));
    state.begin("desired".into());
    state.complete(None);
    assert_eq!(state.confirmed_replicas("active", "controls"), 2);
    assert_eq!(state.confirmed_replicas("changed", "controls"), 0);
    assert_eq!(state.confirmed_replicas("active", "changed"), 0);
    state.begin("new".into());
    state.complete(None);
    assert_eq!(state.confirmed_replicas("active", "controls"), 0);
}

fn staged_policy(revision: &str, min_requests: usize) -> Policy {
    Policy::parse(
        &serde_json::json!({
            "revision": revision,
            "backends": [
                {"service": "stable", "weight": 90},
                {"service": "canary", "weight": 10}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": 10,
                "error_percent": 50,
                "window_seconds": 60
            },
            "steps": [
                {
                    "weights": {"stable": 50, "canary": 50},
                    "duration_seconds": 0,
                    "min_requests": min_requests
                }
            ]
        })
        .to_string(),
    )
    .unwrap()
}

fn backend_map() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("stable".into(), "svc-stable".into()),
        ("canary".into(), "svc-canary".into()),
    ])
}

fn ready_shared(hash: Option<String>) -> Arc<Shared> {
    let mut snap = RuntimeSnapshot::empty(vec![]);
    snap.ready = true;
    if let Some(h) = hash {
        snap.content_hash = h;
    }
    let s = Shared::for_test(snap);
    s.finish_publication(true);
    s
}

fn set_view(
    shared: &Shared,
    target: Option<&Report>,
    converged: Option<bool>,
    peers: &[(&str, &str, &Report)],
) {
    let now = Utc::now().timestamp();
    let replicas: Vec<_> = peers
        .iter()
        .map(|(pod, state, report)| {
            json!({"pod": pod, "state": state, "heartbeat_age_seconds": 0, "report": report})
        })
        .collect();
    let mut view =
        json!({"enabled": true, "observed_at": now, "error": null, "replicas": replicas});
    if let Some(t) = target {
        view["target"] = json!(t);
    }
    if let Some(c) = converged {
        view["converged"] = json!(c);
    }
    *shared.fleet.view.lock().unwrap() = view;
}

fn stamp_report(report: &mut Report, active: &str, controls: &str, desired: &str) {
    report.active_sha256 = active.into();
    report.controls_sha256 = controls.into();
    report.local.desired_sha256 = desired.into();
    report.local.observed_sha256 = desired.into();
}

fn synced_rollout(
    shared: &Shared,
    owner: &str,
    uid: &str,
    policy: Policy,
) -> (Arc<crate::rollout::State>, Progress) {
    let state = shared
        .rollouts
        .get_for("HTTPRoute", owner, uid, policy.clone(), backend_map());
    let progress = Progress {
        revision: policy.revision,
        policy_hash: state.policy_hash(),
        stage: 0,
        started_at: 100,
        ..Default::default()
    };
    state
        .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
        .unwrap();
    (state, progress)
}

#[test]
fn failed_publication_replica_reports_unready_and_rejected_peers_cannot_promote() {
    let leader = ready_shared(None);
    let failed = ready_shared(None);
    let policy = staged_policy("rev-1", 1);
    let (rollout, progress) = synced_rollout(&leader, "default/app", "uid-1", policy.clone());
    let (failed_rollout, _) = synced_rollout(&failed, "default/app", "uid-1", policy);

    assert!(!failed_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
    failed.reject_controller_publication("Gateway", &anyhow::anyhow!("invalid config"));

    let leader_report = leader.fleet.report(&leader, "pod-leader".into());
    let failed_report = failed.fleet.report(&failed, "pod-failed".into());
    assert!(leader_report.ready);
    assert!(
        !failed_report.ready,
        "replica with failed publication must report ready=false"
    );

    let mut forged_rejected = failed_report.clone();
    forged_rejected.ready = true;
    set_view(
        &leader,
        None,
        None,
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-failed", "rejected", &forged_rejected),
        ],
    );
    assert!(leader.fleet.rollout_samples(&rollout, &progress).is_none());

    set_view(
        &leader,
        None,
        None,
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-failed", "unready", &failed_report),
        ],
    );
    assert!(leader.fleet.rollout_samples(&rollout, &progress).is_none());

    failed.finish_publication(true);
    let recovered_report = failed.fleet.report(&failed, "pod-failed".into());
    assert!(recovered_report.ready);
    set_view(
        &leader,
        None,
        None,
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-failed", "converged", &recovered_report),
        ],
    );
    let combined = leader
        .fleet
        .rollout_samples(&rollout, &progress)
        .expect("converged replicas should aggregate rollout samples");
    assert_eq!(combined.count, 1);
    assert!(
        rollout
            .next_progress(progress, 101, true, Some(combined))
            .unwrap()
            .promoted
    );
}

#[test]
fn rollout_sample_report_prioritizes_pending_over_promoted_and_reports_truncation() {
    let shared = ready_shared(None);
    let sync = |name: &str, uid: &str, rev: &str, started_at: i64, promoted: bool, paused: bool| {
        let state =
            shared
                .rollouts
                .get_for("HTTPRoute", name, uid, staged_policy(rev, 1), backend_map());
        let p = Progress {
            revision: rev.into(),
            policy_hash: state.policy_hash(),
            stage: 0,
            started_at,
            promoted,
            paused,
            ..Default::default()
        };
        state
            .sync_progress(Some(&serde_json::to_string(&p).unwrap()))
            .unwrap();
        (state, p)
    };
    let mut retained = Vec::with_capacity(MAX_REPORTED_ROLLOUT_SAMPLES + 1);
    for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
        retained.push(
            sync(
                &format!("default/a-promoted-{i:04}"),
                &format!("uid-{i:04}"),
                &format!("done-{i:04}"),
                10,
                true,
                false,
            )
            .0,
        );
    }
    let (pending, pending_progress) = sync(
        "default/z-pending",
        "uid-z",
        "pending-new",
        50,
        false,
        false,
    );
    assert!(!pending.completed("svc-canary", false, Duration::from_millis(5), 0));
    retained.push(pending.clone());

    let report = shared.fleet.report(&shared, "pod-1".into());
    assert_eq!(report.rollout_samples_truncated, 0);
    assert_eq!(report.rollout_samples.len(), 1);
    assert!(report.rollout_samples.contains_key(&pending.sample_key()));

    set_view(&shared, None, None, &[("pod-1", "converged", &report)]);
    let samples = shared
        .fleet
        .rollout_samples(&pending, &pending_progress)
        .expect("leader must receive pending rollout samples");
    assert_eq!(samples.count, 1);
    assert!(
        pending
            .next_progress(pending_progress, 51, true, Some(samples))
            .unwrap()
            .promoted
    );

    let (paused, _) = sync(
        "default/0-paused",
        "uid-paused",
        "paused-0",
        60,
        false,
        true,
    );
    retained.push(paused.clone());
    for i in 0..MAX_REPORTED_ROLLOUT_SAMPLES {
        retained.push(
            sync(
                &format!("default/m-active-{i:04}"),
                &format!("uid-act-{i:04}"),
                &format!("active-{i:04}"),
                70,
                false,
                false,
            )
            .0,
        );
    }
    let overflow_report = shared.fleet.report(&shared, "pod-1".into());
    assert_eq!(
        overflow_report.rollout_samples.len(),
        MAX_REPORTED_ROLLOUT_SAMPLES
    );
    assert_eq!(overflow_report.rollout_samples_truncated, 2);
    assert!(
        !overflow_report
            .rollout_samples
            .contains_key(&paused.sample_key())
    );
    drop(retained);
}

#[tokio::test]
async fn fleet_summary_and_wait_succeed_when_full_fleet_exceeds_1_mib() {
    use crate::runtime::http::{Handler, Session as ServerSession};

    let expected_sha = "a".repeat(64);
    let shared = ready_shared(None);
    let now = Utc::now().timestamp();
    let big_samples: BTreeMap<String, crate::rollout::Samples> = (0..700)
        .map(|i| {
            (
                format!("{i:064x}"),
                crate::rollout::Samples {
                    count: 10,
                    errors: 0,
                    slow: 0,
                },
            )
        })
        .collect();
    let make_report = |uid: String, with_samples: bool| Report {
        rollout_samples: if with_samples {
            big_samples.clone()
        } else {
            BTreeMap::new()
        },
        rollout_samples_truncated: 0,
        pod_uid: uid,
        local: Local {
            desired_sha256: expected_sha.clone(),
            observed_sha256: expected_sha.clone(),
            attempt_at: now,
            completed_at: now,
            rejection: None,
        },
        active_sha256: expected_sha.clone(),
        controls_sha256: "b".repeat(64),
        version: 1,
        ready: true,
        publication_failed: false,
        rejected: 0,
        published_at: now,
    };
    let replicas: Vec<_> = (0..20)
        .map(|i| json!({"pod": format!("rgnix-{i}"), "uid": format!("uid-{i}"), "node": format!("node-{}", i % 4), "state": "converged", "heartbeat_age_seconds": 0, "report": make_report(format!("uid-{i}"), i > 0)}))
        .collect();
    *shared.fleet.view.lock().unwrap() = json!({"enabled": true, "observed_at": now, "target": make_report("pod-0".into(), false), "converged": true, "rollout_samples_truncated": 0, "replicas": replicas});

    assert!(
        serde_json::to_vec(&shared.fleet.diagnostic())
            .unwrap()
            .len()
            > 1024 * 1024
    );
    let summary = shared.fleet.summary();
    assert!(serde_json::to_vec(&summary).unwrap().len() < 64 * 1024);
    assert_eq!(summary["converged"], true);
    assert_eq!(summary["target"]["active_sha256"], expected_sha);
    assert_eq!(summary["replicas"].as_array().unwrap().len(), 20);
    assert_eq!(
        summary["replicas"][1]["report"]["rollout_samples_count"],
        700
    );
    assert!(
        summary["replicas"][1]["report"]
            .get("rollout_samples")
            .is_none()
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    std::fs::write(&token_path, "t".repeat(48)).unwrap();
    let diag_opts = crate::diagnostics::Options {
        admin_token_file: Some(token_path.clone()),
        ..Default::default()
    };
    let creds = crate::diagnostics::auth::Credentials::load(&diag_opts).unwrap();
    shared
        .controls
        .active
        .store(Arc::new(crate::controls::State {
            credentials: creds,
            tenant_policy: None,
            digest: shared.controls.active.load().digest.clone(),
            metrics: Default::default(),
        }));

    let admin = Arc::new(crate::diagnostics::Admin {
        shared: shared.clone(),
        audit: shared.audit.clone(),
        extension: None,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let admin = admin.clone();
            tokio::spawn(async move {
                let svc =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let admin = admin.clone();
                        async move {
                            let mut session = ServerSession::from_request(req);
                            let (parts, body) = admin.response(&mut session).await.into_parts();
                            Ok::<_, std::convert::Infallible>(http::Response::from_parts(
                                parts,
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let wait = WaitOptions {
        admin_url: format!("http://{addr}"),
        token_file: token_path,
        expected_sha256: expected_sha,
        replicas: 20,
        timeout_seconds: 5,
        ca_file: None,
    };
    tokio::task::spawn_blocking(move || wait.run())
        .await
        .unwrap()
        .expect("rgnix wait must succeed against >1 MiB full fleet via compact summary");
    srv.abort();
}

#[test]
fn drifted_and_reconciling_replicas_cannot_promote_staged_rollout() {
    let (h1, h2, hc, hd) = (
        "1".repeat(64),
        "2".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
    );
    let leader = ready_shared(Some(h1.clone()));
    let drifted = ready_shared(Some(h2.clone()));
    let policy = staged_policy("rev-drift", 4);
    let (leader_rollout, progress) =
        synced_rollout(&leader, "default/app", "uid-drift", policy.clone());
    let (drifted_rollout, _) = synced_rollout(&drifted, "default/app", "uid-drift", policy);
    for _ in 0..4 {
        assert!(!drifted_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
    }

    let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
    stamp_report(&mut leader_report, &h1, &hc, &hd);
    let mut drifted_report = drifted.fleet.report(&drifted, "pod-drifted".into());
    stamp_report(&mut drifted_report, &h2, &hc, &hd);

    set_view(
        &leader,
        Some(&leader_report),
        Some(false),
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-drifted", "drifted", &drifted_report),
        ],
    );
    assert!(
        leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
            .is_none()
    );

    set_view(
        &leader,
        Some(&leader_report),
        Some(true),
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-drifted", "converged", &drifted_report),
        ],
    );
    assert!(
        leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
            .is_none()
    );

    let mut reconciling_report = drifted_report.clone();
    reconciling_report.active_sha256 = h1.clone();
    set_view(
        &leader,
        Some(&leader_report),
        Some(false),
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-reconciling", "reconciling", &reconciling_report),
        ],
    );
    assert!(
        leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
            .is_none()
    );

    let mut matched_report = drifted_report;
    matched_report.active_sha256 = h1.clone();
    set_view(
        &leader,
        Some(&leader_report),
        Some(true),
        &[
            ("pod-leader", "converged", &leader_report),
            ("pod-drifted", "converged", &matched_report),
        ],
    );
    let combined = leader
        .fleet
        .rollout_samples_for(&leader_rollout, &progress, &h1, &hc)
        .unwrap();
    assert_eq!(combined.count, 4);
    assert!(
        leader_rollout
            .next_progress(progress, 101, true, Some(combined))
            .unwrap()
            .promoted
    );
}

#[test]
fn unrelated_degraded_route_does_not_block_healthy_staged_rollout_while_publication_failure_still_blocks()
 {
    let (ha, hb, hc, hd) = (
        "a".repeat(64),
        "b".repeat(64),
        "c".repeat(64),
        "d".repeat(64),
    );
    let leader = ready_shared(Some(ha.clone()));
    let follower = ready_shared(Some(ha.clone()));
    for s in [&leader, &follower] {
        s.telemetry.config_degraded.set(1);
        s.fleet.begin(hd.clone());
        s.fleet
            .complete(Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into()));
    }
    let policy = staged_policy("rev-multi-tenant", 4);
    let (leader_rollout, progress) =
        synced_rollout(&leader, "qa/release", "uid-rel", policy.clone());
    let (follower_rollout, _) = synced_rollout(&follower, "qa/release", "uid-rel", policy);
    for _ in 0..4 {
        assert!(!follower_rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
    }

    let mut leader_report = leader.fleet.report(&leader, "pod-leader".into());
    stamp_report(&mut leader_report, &ha, &hc, &hd);
    leader_report.local.rejection = Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
    let mut follower_report = follower.fleet.report(&follower, "pod-follower".into());
    stamp_report(&mut follower_report, &ha, &hc, &hd);
    follower_report.local.rejection = Some("HTTPRoute qa/jwt generation 1: InvalidSecret".into());
    assert!(leader_report.ready && !leader_report.publication_failed);
    assert!(follower_report.ready && !follower_report.publication_failed);

    set_view(
        &leader,
        Some(&leader_report),
        Some(false),
        &[
            ("pod-leader", "rejected", &leader_report),
            ("pod-follower", "rejected", &follower_report),
        ],
    );
    let combined = leader
        .fleet
        .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
        .expect("unrelated degraded route must not starve healthy rollout");
    assert_eq!(combined.count, 4);
    assert!(
        leader_rollout
            .next_progress(progress.clone(), 101, true, Some(combined))
            .unwrap()
            .promoted
    );

    let mut drifted_follower = follower_report.clone();
    drifted_follower.active_sha256 = hb;
    set_view(
        &leader,
        Some(&leader_report),
        Some(false),
        &[
            ("pod-leader", "rejected", &leader_report),
            ("pod-follower", "rejected", &drifted_follower),
        ],
    );
    assert!(
        leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
            .is_none()
    );

    let mut pub_failed_follower = follower_report;
    pub_failed_follower.publication_failed = true;
    set_view(
        &leader,
        Some(&leader_report),
        Some(false),
        &[
            ("pod-leader", "rejected", &leader_report),
            ("pod-follower", "rejected", &pub_failed_follower),
        ],
    );
    assert!(
        leader
            .fleet
            .rollout_samples_for(&leader_rollout, &progress, &ha, &hc)
            .is_none()
    );
}

#[test]
fn short_rollback_window_and_backward_ntp_skew_do_not_stall_rollout_or_confirmations() {
    let ha = "a".repeat(64);
    let hc = "c".repeat(64);
    let hd = "d".repeat(64);
    let shared = ready_shared(Some(ha.clone()));
    let policy = Policy::parse(
        &json!({
            "revision": "rev-short-window",
            "backends": [
                {"service": "stable", "weight": 90},
                {"service": "canary", "weight": 10}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": 2,
                "error_percent": 50,
                "window_seconds": 3
            },
            "steps": [{
                "weights": {"stable": 50, "canary": 50},
                "duration_seconds": 0,
                "min_requests": 2
            }]
        })
        .to_string(),
    )
    .unwrap();
    let rollout = shared.rollouts.get_for(
        "HTTPRoute",
        "default/app",
        "uid-short",
        policy,
        backend_map(),
    );
    let progress = Progress {
        revision: "rev-short-window".into(),
        policy_hash: rollout.policy_hash(),
        stage: 0,
        started_at: 100,
        ..Default::default()
    };
    rollout
        .sync_progress(Some(&serde_json::to_string(&progress).unwrap()))
        .unwrap();
    assert!(!rollout.completed("svc-canary", false, Duration::from_millis(5), 0));
    assert!(!rollout.completed("svc-canary", false, Duration::from_millis(5), 0));

    shared.fleet.begin(hd.clone());
    shared.fleet.complete(None);
    let mut report = shared.fleet.report(&shared, "uid-pod-1".into());
    stamp_report(&mut report, &ha, &hc, &hd);

    // Heartbeat age of 8s exceeds short window_seconds (3s) but is within FRESH_SECONDS (20s),
    // and observed_at is 3s ahead due to backward NTP step (within MAX_FUTURE_SKEW_SECONDS = 5s).
    let now = Utc::now().timestamp();
    *shared.fleet.view.lock().unwrap() = json!({
        "enabled": true,
        "observed_at": now + 3,
        "converged": true,
        "error": null,
        "target": report,
        "replicas": [{
            "pod": "pod-1",
            "uid": "uid-pod-1",
            "state": "converged",
            "heartbeat_age_seconds": 8,
            "report": report,
        }]
    });

    let samples = shared
        .fleet
        .rollout_samples_for(&rollout, &progress, &ha, &hc)
        .expect("short rollback.window_seconds and 3s backward NTP skew must not deadlock rollout");
    assert_eq!(samples.count, 2);
    let state = State::from_view_for_test(shared.fleet.view.lock().unwrap().clone());
    state.begin(hd.clone());
    state.complete(None);
    assert_eq!(state.confirmed_replicas(&ha, &hc), 1);
    assert_eq!(state.diagnostic()["converged"], true);

    // Excessive future skew (> 5s) must still fail closed.
    state.view.lock().unwrap()["observed_at"] = json!(now + 10);
    assert_eq!(state.confirmed_replicas(&ha, &hc), 0);
    assert_eq!(state.diagnostic()["converged"], false);
    assert!(
        state
            .rollout_samples_for(&rollout, &progress, &ha, &hc)
            .is_none()
    );
}

#[tokio::test]
async fn observe_filters_terminated_pods_paginates_active_pods_and_prunes_expired_leases() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let shared = ready_shared(Some("a".repeat(64)));
    shared.fleet.begin("d".repeat(64));
    shared.fleet.complete(None);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_pod_queries = Arc::new(Mutex::new(Vec::<String>::new()));
    let deleted_leases = Arc::new(Mutex::new(Vec::<String>::new()));
    let queries_srv = seen_pod_queries.clone();
    let deletes_srv = deleted_leases.clone();
    let scope = crate::ingress::k8s::short_digest("edge/rgnix/gateway:edge/edge");
    let own_uid = "uid-pod-0";
    let own_lease_name = replica_lease_name(&scope, own_uid);
    let expired_lease_name = "rgnix-replica-deadbeefdeadbeefdeadbeefdeadbeef".to_owned();
    let own_lease_srv = own_lease_name.clone();
    let expired_lease_srv = expired_lease_name.clone();
    let scope_srv = scope.clone();

    let srv = tokio::spawn(async move {
        let now = Utc::now();
        let expired_time = (now - k8s_openapi::chrono::TimeDelta::seconds(300))
            .to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Micros, true);
        let fresh_time = now.to_rfc3339_opts(k8s_openapi::chrono::SecondsFormat::Micros, true);
        let mut created_report: Option<String> = None;

        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut expected_len: Option<usize> = None;
            let mut header_end: Option<usize> = None;
            loop {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&buf[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            expected_len = v.trim().parse::<usize>().ok();
                        }
                    }
                }
                if let Some(end) = header_end
                    && buf.len() >= end + expected_len.unwrap_or(0)
                {
                    break;
                }
            }
            let raw_req = String::from_utf8_lossy(&buf);
            let first_line = raw_req.lines().next().unwrap_or_default().to_owned();
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let body_bytes = header_end.map(|e| &buf[e..]).unwrap_or(&[]);

            let (status, resp_body) = if method == "GET"
                && target.starts_with("/api/v1/namespaces/edge/services/rgnix")
            {
                (
                    "200 OK",
                    json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {"name": "rgnix", "namespace": "edge"},
                        "spec": {"selector": {"app": "rgnix"}}
                    })
                    .to_string(),
                )
            } else if method == "GET" && target.starts_with("/api/v1/namespaces/edge/pods") {
                queries_srv.lock().unwrap().push(target.to_owned());
                let make_pod = |i: usize| {
                    json!({
                        "metadata": {"name": format!("pod-{i}"), "namespace": "edge", "uid": format!("uid-pod-{i}")},
                        "spec": {"nodeName": "node-1"},
                        "status": {
                            "phase": "Running",
                            "conditions": [{"type": "Ready", "status": "True"}]
                        }
                    })
                };
                if target.contains("continue=page2") {
                    let items: Vec<_> = (256..260).map(make_pod).collect();
                    (
                        "200 OK",
                        json!({"apiVersion": "v1", "kind": "PodList", "metadata": {}, "items": items})
                            .to_string(),
                    )
                } else {
                    let items: Vec<_> = (0..256).map(make_pod).collect();
                    (
                        "200 OK",
                        json!({"apiVersion": "v1", "kind": "PodList", "metadata": {"continue": "page2"}, "items": items})
                            .to_string(),
                    )
                }
            } else if method == "GET" && target.contains(&format!("/leases/{own_lease_srv}")) {
                (
                    "404 Not Found",
                    json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404}).to_string(),
                )
            } else if method == "POST"
                && target.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases")
            {
                let lease_val: Value = serde_json::from_slice(body_bytes).unwrap();
                created_report = lease_val["metadata"]["annotations"][REPORT]
                    .as_str()
                    .map(str::to_owned);
                ("201 Created", lease_val.to_string())
            } else if method == "GET"
                && target.starts_with("/apis/coordination.k8s.io/v1/namespaces/edge/leases")
            {
                (
                    "200 OK",
                    json!({
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "LeaseList",
                        "metadata": {},
                        "items": [
                            {
                                "metadata": {
                                    "name": own_lease_srv,
                                    "namespace": "edge",
                                    "uid": "lease-own",
                                    "resourceVersion": "10",
                                    "labels": {LABEL: scope_srv},
                                    "annotations": {REPORT: created_report.clone().unwrap_or_default()}
                                },
                                "spec": {
                                    "holderIdentity": own_uid,
                                    "renewTime": fresh_time,
                                    "leaseDurationSeconds": 20
                                }
                            },
                            {
                                "metadata": {
                                    "name": expired_lease_srv,
                                    "namespace": "edge",
                                    "uid": "lease-expired",
                                    "resourceVersion": "11",
                                    "labels": {LABEL: scope_srv}
                                },
                                "spec": {
                                    "holderIdentity": "uid-gone-pod",
                                    "renewTime": expired_time,
                                    "leaseDurationSeconds": 20
                                }
                            }
                        ]
                    })
                    .to_string(),
                )
            } else if method == "DELETE" && target.contains("/leases/") {
                let name = target
                    .split("/leases/")
                    .nth(1)
                    .unwrap_or("")
                    .split('?')
                    .next()
                    .unwrap_or("")
                    .to_owned();
                deletes_srv.lock().unwrap().push(name);
                (
                    "200 OK",
                    json!({"kind": "Status", "apiVersion": "v1", "status": "Success"}).to_string(),
                )
            } else {
                (
                    "404 Not Found",
                    json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 404})
                        .to_string(),
                )
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = kube::Client::try_from(config).unwrap();
    let observed = observe(&shared, &client, "edge", "rgnix", "pod-0", &scope)
        .await
        .expect("observe should paginate >256 active pods and succeed");
    assert_eq!(observed["replicas"].as_array().unwrap().len(), 260);
    let queries = seen_pod_queries.lock().unwrap();
    assert_eq!(
        queries.len(),
        2,
        "expected 2 paginated Pod list pages: {queries:?}"
    );
    assert!(
        queries.iter().all(|q| q.contains("fieldSelector=")
            && q.contains("Failed")
            && q.contains("Succeeded")),
        "expected phase fieldSelector on every Pod list call: {queries:?}"
    );
    assert_eq!(
        *deleted_leases.lock().unwrap(),
        vec![expired_lease_name],
        "expected expired orphan Lease to be pruned"
    );
    srv.abort();
}

#[tokio::test]
async fn prune_expired_leases_bounds_stalled_delete_without_failing_caller() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Server intentionally stalls every Lease DELETE for 15s (exceeding the 2s prune cap).
    let srv = tokio::spawn(async move {
        while let Ok((_stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
            });
        }
    });
    let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
    let client = kube::Client::try_from(config).unwrap();
    let api: Api<Lease> = Api::namespaced(client, "edge");
    let stale = Lease {
        metadata: ObjectMeta {
            name: Some("rgnix-replica-deadbeef".into()),
            namespace: Some("edge".into()),
            ..Default::default()
        },
        spec: Some(LeaseSpec {
            holder_identity: Some("gone-uid".into()),
            renew_time: Some(MicroTime(
                Utc::now() - k8s_openapi::chrono::TimeDelta::seconds(300),
            )),
            lease_duration_seconds: Some(20),
            ..Default::default()
        }),
    };
    let candidates = expired_lease_candidates(
        &[stale],
        &BTreeSet::new(),
        "rgnix-replica-own",
        Utc::now().timestamp(),
    );
    assert_eq!(candidates.len(), 1);
    let started = std::time::Instant::now();
    prune_expired_leases(&api, candidates).await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "stalled Lease DELETE must be bounded by timeout, took {:?}",
        started.elapsed()
    );
    srv.abort();
}

#[tokio::test]
async fn wait_value_and_mcp_wait_ready_return_json_without_stdout_corruption() {
    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("admin.token");
    let token = "b".repeat(48);
    std::fs::write(&token_path, &token).unwrap();

    // Reject invalid timeout bounds cleanly without panicking.
    for bad_timeout in [0u64, 3601, u64::MAX] {
        let bad = WaitOptions {
            admin_url: "http://127.0.0.1:1".into(),
            token_file: token_path.clone(),
            expected_sha256: "a".repeat(64),
            replicas: 1,
            timeout_seconds: bad_timeout,
            ca_file: None,
        };
        assert!(bad.wait_value().is_err());
    }

    let expected_sha = "a".repeat(64);
    let body = serde_json::json!({
        "converged": true,
        "target": { "active_sha256": expected_sha },
        "replicas": [{ "replica": "pod-0" }]
    })
    .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body_srv = body.clone();
    let srv = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let body_srv = body_srv.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    move |_req: http::Request<hyper::body::Incoming>| {
                        let body_srv = body_srv.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .header("content-type", "application/json")
                                    .body(http_body_util::Full::new(bytes::Bytes::from(body_srv)))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 1. Direct wait_value returns converged Value cleanly without printing to stdout.
    let admin_url = format!("http://{addr}");
    let wait_opts = WaitOptions {
        admin_url: admin_url.clone(),
        token_file: token_path.clone(),
        expected_sha256: expected_sha.clone(),
        replicas: 1,
        timeout_seconds: 5,
        ca_file: None,
    };
    let val = tokio::task::spawn_blocking(move || wait_opts.wait_value())
        .await
        .unwrap()
        .expect("wait_value must succeed");
    assert_eq!(val["converged"], true);

    // 2. MCP rgnix_wait_ready via run_mcp_io_with_policy emits strictly valid JSON-RPC frames.
    let policy = crate::script::agent::McpPolicy {
        admin_url: Some(admin_url),
        admin_token_file: Some(token_path),
        ..Default::default()
    };
    let req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "rgnix_wait_ready",
            "arguments": {
                "expected_sha256": expected_sha,
                "replicas": 1,
                "timeout_seconds": 5
            }
        }
    });
    let out = tokio::task::spawn_blocking(move || {
        let mut reader = std::io::Cursor::new(format!("{req}\n").into_bytes());
        let mut out = Vec::new();
        crate::script::agent::run_mcp_io_with_policy(&mut reader, &mut out, &policy).unwrap();
        out
    })
    .await
    .unwrap();
    let raw_out = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = raw_out.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "MCP output must be a single JSON-RPC line: {raw_out}"
    );
    let reply: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(reply["id"], 77);
    assert_eq!(reply["result"]["isError"], false);
    let payload: serde_json::Value =
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["converged"], true);
    assert_eq!(payload["fleet"]["converged"], true);
    srv.abort();
}
