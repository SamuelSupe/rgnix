use super::*;

fn state(min_requests: usize, error_percent: u32) -> Arc<State> {
    let policy = Policy::parse(&serde_json::json!({
        "revision":"window-test",
        "backends":[{"service":"stable","weight":1},{"service":"canary","weight":1}],
        "rollback":{"fallback":"stable","min_requests":min_requests,"error_percent":error_percent,"window_seconds":60,"max_p95_ms":100},
        "steps":[
            {"weights":{"stable":1,"canary":1},"duration_seconds":0},
            {"weights":{"stable":1,"canary":1},"duration_seconds":0}
        ]
    }).to_string()).unwrap();
    Rollouts::default().get(
        "ns/window",
        "uid",
        policy,
        BTreeMap::from([
            ("stable".into(), "stable".into()),
            ("canary".into(), "canary".into()),
        ]),
    )
}

fn samples(state: &State) -> (u64, u64, u64) {
    let (_, samples) = state.sample_report();
    (samples.count, samples.errors, samples.slow)
}

#[test]
fn p95_rollback_preserves_nearest_rank_and_strict_threshold_boundaries() {
    let state = state(20, 100);
    for _ in 0..19 {
        assert!(!state.completed("canary", false, Duration::from_millis(100), 0));
    }
    assert!(!state.completed("canary", false, Duration::from_millis(101), 0));
    assert_eq!(samples(&state), (20, 0, 1));
    assert!(!state.completed("canary", false, Duration::from_millis(100), 0));
    assert!(state.completed("canary", false, Duration::from_micros(100_001), 0));
    assert_eq!(state.select(&Default::default()), "stable");
    assert_eq!(samples(&state), (22, 0, 2));
}

#[test]
fn expired_errors_do_not_trigger_rollback_or_appear_in_diagnostics() {
    let state = state(2, 50);
    assert!(!state.completed("canary", true, Duration::ZERO, 0));
    state.window.lock().unwrap().samples[0].0 -= Duration::from_millis(60_100);
    assert!(!state.completed("canary", false, Duration::ZERO, 0));
    assert_eq!(samples(&state), (1, 0, 0));
    state.window.lock().unwrap().samples[0].0 -= Duration::from_secs(61);
    assert_eq!(state.diagnostic()["samples"], 0);
}

#[test]
fn error_rollback_ignores_stable_and_old_stage_completions_and_includes_equality() {
    let state = state(10, 20);
    assert!(!state.completed("stable", true, Duration::from_secs(1), 0));
    assert!(!state.completed("canary", true, Duration::from_secs(1), 1));
    for _ in 0..8 {
        assert!(!state.completed("canary", false, Duration::ZERO, 0));
    }
    assert!(!state.completed("canary", true, Duration::ZERO, 0));
    assert!(state.completed("canary", true, Duration::ZERO, 0));
    assert_eq!(samples(&state), (10, 2, 0));
}

#[test]
fn sample_capacity_expiry_and_stage_changes_remove_all_old_counts() {
    let state = state(10000, 100);
    assert!(!state.completed("canary", true, Duration::from_millis(101), 0));
    for _ in 0..9999 {
        assert!(!state.completed("canary", false, Duration::ZERO, 0));
    }
    assert_eq!(samples(&state), (10000, 1, 1));
    assert!(!state.completed("canary", false, Duration::ZERO, 0));
    assert_eq!(samples(&state), (10000, 0, 0));
    assert!(!state.completed("canary", true, Duration::from_millis(101), 0));
    let expired = Instant::now() - Duration::from_secs(62);
    for sample in &mut state.window.lock().unwrap().samples {
        sample.0 = expired;
    }
    // Replica reporting must expire samples even when no new request arrives.
    assert_eq!(samples(&state), (0, 0, 0));
    assert!(!state.completed("canary", true, Duration::from_millis(101), 0));
    let previous_key = state.sample_key();
    state
        .sync_progress(Some(
            &serde_json::to_string(&Progress {
                revision: state.policy.revision.clone(),
                policy_hash: state.policy_hash(),
                stage: 1,
                started_at: 1,
                ..Default::default()
            })
            .unwrap(),
        ))
        .unwrap();
    assert_ne!(state.sample_key(), previous_key);
    assert_eq!(samples(&state), (0, 0, 0));
    assert!(!state.completed("canary", true, Duration::from_secs(1), 0));
    assert!(!state.completed("canary", false, Duration::ZERO, 1));
    assert_eq!(samples(&state), (1, 0, 0));
}

#[test]
fn replica_reports_keep_error_counts_with_their_stage_during_transitions() {
    let state = state(20, 100);
    let stages = [0, 1].map(|stage| {
        serde_json::to_string(&Progress {
            revision: state.policy.revision.clone(),
            policy_hash: state.policy_hash(),
            stage,
            started_at: 1,
            ..Default::default()
        })
        .unwrap()
    });
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for i in 0..512 {
                let stage = i % 2;
                state.sync_progress(Some(&stages[stage])).unwrap();
                state.completed("canary", stage == 1, Duration::ZERO, stage);
            }
        });
        start.wait();
        for _ in 0..512 {
            let (_, samples, progress) = state.sample_report_with_progress();
            // Only stage 1 ever sees failures, even if reporting starts mid-transition.
            let expected = if progress.stage == 1 {
                samples.count
            } else {
                0
            };
            assert_eq!(samples.errors, expected, "stage {}", progress.stage);
        }
    });
}

#[test]
fn evaluating_older_progress_preserves_the_live_stage_and_samples() {
    let state = state(20, 100);
    let older = Progress {
        revision: state.policy.revision.clone(),
        policy_hash: state.policy_hash(),
        started_at: 20,
        ..Default::default()
    };
    let current = Progress {
        stage: 1,
        started_at: 30,
        ..older.clone()
    };
    state
        .sync_progress(Some(&serde_json::to_string(&current).unwrap()))
        .unwrap();
    assert!(!state.completed("canary", false, Duration::ZERO, 1));
    assert_ne!(state.sample_key_at(&older), state.sample_key());

    let next = state
        .next_progress(
            older,
            40,
            true,
            Some(Samples {
                count: 20,
                ..Default::default()
            }),
        )
        .unwrap();
    assert_eq!(next.stage, 1);
    assert!(!next.promoted);
    assert_eq!(state.progress(), current);
    assert_eq!(samples(&state), (1, 0, 0));
}

#[test]
fn resumed_rollout_ignores_inflight_failure_from_pre_resume_window() {
    let state = state(1, 50);
    let paused = Progress {
        revision: state.policy.revision.clone(),
        policy_hash: state.policy_hash(),
        stage: 0,
        started_at: 100,
        paused: true,
        ..Default::default()
    };
    state
        .sync_progress(Some(&serde_json::to_string(&paused).unwrap()))
        .unwrap();

    // Request dispatched while paused captures the pre-resume observation window.
    let (pre_stage, pre_epoch) = state.observation_window();
    assert_eq!(pre_stage, 0);

    // Resume opens a fresh observation window on the same stage (even if started_at stayed identical).
    let resumed_same_sec = Progress {
        paused: false,
        ..paused.clone()
    };
    state
        .sync_progress(Some(&serde_json::to_string(&resumed_same_sec).unwrap()))
        .unwrap();
    assert_eq!(samples(&state), (0, 0, 0));
    let (post_stage, post_epoch) = state.observation_window();
    assert_eq!(post_stage, 0);
    assert_ne!(post_epoch, pre_epoch);

    // Pre-resume request completing with 500 must NOT populate samples or trigger rollback.
    assert!(!state.completed_in_window(
        "canary",
        true,
        Duration::from_millis(5),
        pre_stage,
        pre_epoch,
    ));
    assert_eq!(samples(&state), (0, 0, 0));
    assert!(!state.rolled_back());

    // A later timestamp resume also advances epoch and isolates earlier in-flight requests.
    let resumed_next = Progress {
        started_at: 105,
        paused: false,
        ..paused
    };
    state
        .sync_progress(Some(&serde_json::to_string(&resumed_next).unwrap()))
        .unwrap();
    let (latest_stage, latest_epoch) = state.observation_window();
    assert_ne!(latest_epoch, post_epoch);
    assert!(!state.completed_in_window(
        "canary",
        true,
        Duration::from_millis(5),
        post_stage,
        post_epoch,
    ));
    assert_eq!(samples(&state), (0, 0, 0));
    assert!(!state.rolled_back());

    // Control: a request started in the current observation window DOES record and trigger rollback.
    assert!(state.completed_in_window(
        "canary",
        true,
        Duration::from_millis(5),
        latest_stage,
        latest_epoch,
    ));
    assert_eq!(samples(&state), (1, 1, 0));
    assert!(state.rolled_back());
}

#[test]
fn non_cohort_rollout_uses_smooth_weighted_round_robin() {
    for (w1, w2) in [(5000u32, 5000u32), (5001u32, 4999u32)] {
        let policy = Policy::parse(
            &serde_json::json!({
                "revision": "smooth-1",
                "backends": [
                    {"service": "stable", "weight": w1},
                    {"service": "canary", "weight": w2}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let state = Rollouts::default().get(
            "ns/smooth",
            "uid",
            policy,
            BTreeMap::from([
                ("stable".into(), "stable".into()),
                ("canary".into(), "canary".into()),
            ]),
        );
        let req = crate::script::RequestData::default();
        let mut first8_stable = 0usize;
        let mut first8_canary = 0usize;
        for _ in 0..8 {
            if state.select(&req) == "stable" {
                first8_stable += 1;
            } else {
                first8_canary += 1;
            }
        }
        assert_eq!(
            (first8_stable, first8_canary),
            (4, 4),
            "weights {w1}:{w2} must balance smoothly across first 8 requests"
        );
        let total = u64::from(w1) + u64::from(w2);
        let mut full_stable = 0u32;
        let mut full_canary = 0u32;
        for c in 0..total {
            if state.select_at(&req, c) == "stable" {
                full_stable += 1;
            } else {
                full_canary += 1;
            }
        }
        assert_eq!((full_stable, full_canary), (w1, w2));
    }
}

#[test]
fn cohort_hashing_reaches_every_positive_weight_including_10000_to_1() {
    // Full 64-bit mapping reaches bucket 10000 when total weight is 10001.
    assert_eq!(cohort_bucket(0, 10001, CohortHash::Full64), 0);
    assert_eq!(cohort_bucket(u64::MAX, 10001, CohortHash::Full64), 10000);

    let policy = Policy::parse(
        &serde_json::json!({
            "revision": "cohort-10000-1",
            "backends": [
                {"service": "stable", "weight": 10000},
                {"service": "canary", "weight": 1}
            ],
            "cohort": "header:x-user"
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(policy.effective_cohort_hash(), CohortHash::Full64);
    let backends = BTreeMap::from([
        ("stable".into(), "stable".into()),
        ("canary".into(), "canary".into()),
    ]);
    let replica_a = Rollouts::default().get("ns/cohort", "uid", policy.clone(), backends.clone());
    let replica_b = Rollouts::default().get("ns/cohort", "uid", policy, backends);

    let mut canary_hits = 0usize;
    for i in 0..60_000 {
        let req = crate::script::RequestData {
            headers: crate::script::RequestHeaders::from_multi(BTreeMap::from([(
                "x-user".into(),
                vec![format!("user-{i}")],
            )])),
            ..Default::default()
        };
        let choice_a = replica_a.select_at(&req, 0);
        if choice_a == "canary" {
            // Same cohort key must select identically across replicas.
            assert_eq!(replica_b.select_at(&req, 99), "canary");
            canary_hits += 1;
        }
    }
    assert!(
        canary_hits > 0,
        "positive canary weight 1 against stable 10000 must receive cohort traffic"
    );
}

fn user_req(user: &str) -> crate::script::RequestData {
    crate::script::RequestData {
        headers: crate::script::RequestHeaders::from_multi(BTreeMap::from([(
            "x-user".into(),
            vec![user.into()],
        )])),
        ..Default::default()
    }
}

fn legacy_mod10000_choice(revision: &str, user: &str) -> &'static str {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(revision.as_bytes());
    digest.update([0]);
    digest.update(user.as_bytes());
    let hash: [u8; 32] = digest.finalize().into();
    let legacy_n = u64::from_be_bytes(hash[..8].try_into().unwrap()) % 10000 * 2 / 10000;
    if legacy_n == 0 { "stable" } else { "canary" }
}

#[test]
fn cohort_hashing_preserves_legacy_v1_assignments_across_rolling_upgrade_and_supports_full64_opt_in()
 {
    let policy = Policy::parse(
        &serde_json::json!({
            "revision": "release-v1",
            "backends": [
                {"service": "stable", "weight": 1},
                {"service": "canary", "weight": 1}
            ],
            "cohort": "header:x-user"
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(policy.effective_cohort_hash(), CohortHash::Mod10000);
    // Serialized policy omits unset cohort_hash so policy_hash matches v1.0.0 identically.
    assert!(
        !serde_json::to_string(&policy)
            .unwrap()
            .contains("cohort_hash")
    );

    let backends = BTreeMap::from([
        ("stable".into(), "stable".into()),
        ("canary".into(), "canary".into()),
    ]);
    let state = Rollouts::default().get("ns/upgrade", "uid", policy.clone(), backends.clone());
    for i in 0..120 {
        let user = format!("cohort-user-{i}");
        assert_eq!(
            state.select_at(&user_req(&user), 0),
            legacy_mod10000_choice("release-v1", &user),
            "cohort user {user} drifted from v1.0.0 assignment during rolling upgrade"
        );
    }

    // Explicit full64 opt-in on a new revision switches algorithm and changes policy_hash.
    let v2_policy = Policy::parse(
        &serde_json::json!({
            "revision": "release-v2",
            "backends": [
                {"service": "stable", "weight": 1},
                {"service": "canary", "weight": 1}
            ],
            "cohort": "header:x-user",
            "cohort_hash": "full64"
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(v2_policy.effective_cohort_hash(), CohortHash::Full64);
    let state_v2 = Rollouts::default().get("ns/upgrade", "uid", v2_policy, backends);
    assert_ne!(state_v2.policy_hash(), state.policy_hash());

    // Explicit mod10000 must be rejected when total weight exceeds 10000.
    assert!(
        Policy::parse(
            &serde_json::json!({
                "revision": "bad",
                "backends": [
                    {"service": "stable", "weight": 10000},
                    {"service": "canary", "weight": 1}
                ],
                "cohort": "header:x-user",
                "cohort_hash": "mod10000"
            })
            .to_string(),
        )
        .is_err()
    );
}

#[test]
fn cohort_hashing_preserves_current_stage_assignments_when_later_stage_has_larger_weights() {
    let policy = Policy::parse(
        &serde_json::json!({
            "revision": "release-staged-v1",
            "backends": [
                {"service": "stable", "weight": 1},
                {"service": "canary", "weight": 1}
            ],
            "cohort": "header:x-user",
            "rollback": {
                "fallback": "stable",
                "min_requests": 10,
                "error_percent": 50,
                "window_seconds": 60
            },
            "steps": [
                {
                    "weights": {"stable": 1, "canary": 1},
                    "duration_seconds": 60,
                    "min_requests": 10
                },
                {
                    "weights": {"stable": 6000, "canary": 6000},
                    "duration_seconds": 60,
                    "min_requests": 10
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        policy.effective_cohort_hash_for_stage(0),
        CohortHash::Mod10000
    );
    assert_eq!(
        policy.effective_cohort_hash_for_stage(1),
        CohortHash::Mod10000
    );

    let backends = BTreeMap::from([
        ("stable".into(), "stable".into()),
        ("canary".into(), "canary".into()),
    ]);
    let state = Rollouts::default().get("ns/staged", "uid", policy, backends.clone());
    for i in 0..120 {
        let user = format!("staged-user-{i}");
        assert_eq!(
            state.select_at(&user_req(&user), 0),
            legacy_mod10000_choice("release-staged-v1", &user),
            "stage 0 (1:1) drifted due to later stage (6000:6000) for {user}"
        );
    }

    // Even when a future stage genuinely needs full64 (10000:1), stage 0 (1:1) must still
    // preserve legacy mod10000 assignments during rolling upgrades, while stage 1 uses full64.
    let mixed = Policy::parse(
        &serde_json::json!({
            "revision": "release-mixed-v1",
            "backends": [
                {"service": "stable", "weight": 1},
                {"service": "canary", "weight": 1}
            ],
            "cohort": "header:x-user",
            "rollback": {
                "fallback": "stable",
                "min_requests": 10,
                "error_percent": 50,
                "window_seconds": 60
            },
            "steps": [
                {
                    "weights": {"stable": 1, "canary": 1},
                    "duration_seconds": 60,
                    "min_requests": 10
                },
                {
                    "weights": {"stable": 10000, "canary": 1},
                    "duration_seconds": 60,
                    "min_requests": 10
                }
            ]
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        mixed.effective_cohort_hash_for_stage(0),
        CohortHash::Mod10000
    );
    assert_eq!(mixed.effective_cohort_hash_for_stage(1), CohortHash::Full64);
    let mixed_state = Rollouts::default().get("ns/mixed", "uid", mixed, backends);
    for i in 0..120 {
        let user = format!("mixed-user-{i}");
        assert_eq!(
            mixed_state.select_at(&user_req(&user), 0),
            legacy_mod10000_choice("release-mixed-v1", &user)
        );
    }
}

#[test]
fn rollout_window_sizes_sample_cap_to_high_min_requests() {
    let min_req = 10_050u64;
    let policy = Policy::parse(
        &serde_json::json!({
            "revision": "high-min-req",
            "backends": [
                {"service": "stable", "weight": 90},
                {"service": "canary", "weight": 10}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": min_req,
                "error_percent": 50,
                "window_seconds": 60
            }
        })
        .to_string(),
    )
    .unwrap();
    let state = Rollouts::default().get(
        "ns/high-min-req",
        "uid-high-min",
        policy,
        BTreeMap::from([
            ("stable".into(), "stable".into()),
            ("canary".into(), "canary".into()),
        ]),
    );
    let (stage, epoch) = state.observation_window();
    for _ in 0..(min_req - 1) {
        assert!(
            !state.completed_in_window("canary", true, Duration::from_millis(5), stage, epoch,)
        );
    }
    assert!(!state.rolled_back());
    assert!(state.completed_in_window("canary", true, Duration::from_millis(5), stage, epoch,));
    assert!(state.rolled_back());
}

#[test]
fn rollback_error_basis_points_supports_sub_percent_slo_thresholds() {
    let policy = Policy::parse(
        &serde_json::json!({
            "revision": "sub-pct-1",
            "backends": [
                {"service": "stable", "weight": 50},
                {"service": "canary", "weight": 50}
            ],
            "rollback": {
                "fallback": "stable",
                "min_requests": 200,
                "error_basis_points": 50,
                "window_seconds": 60
            }
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        policy
            .rollback
            .as_ref()
            .unwrap()
            .effective_error_basis_points(),
        50
    );
    let state = Rollouts::default().get(
        "ns/subpct",
        "uid-sub",
        policy,
        BTreeMap::from([
            ("stable".into(), "stable".into()),
            ("canary".into(), "canary".into()),
        ]),
    );
    for _ in 0..199 {
        assert!(!state.completed("canary", false, Duration::from_millis(5), 0));
    }
    assert!(state.completed("canary", true, Duration::from_millis(5), 0));
    assert!(state.rolled_back());
}
