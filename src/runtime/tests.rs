use super::{Shared, serve::reload_bundle};
use crate::model::{Action, Listener, PathMatch, Route, RuntimeSnapshot, VirtualHost};
use crate::script::{Compiler, Decision, PluginConfig, RequestData};
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

fn test_plain_listener(address: SocketAddr) -> Listener {
    Listener {
        address,
        tls: false,
        http2: false,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    }
}

fn test_return_route(
    id: String,
    text: String,
    script: Option<Arc<crate::script::CompiledScript>>,
    plugin_config: Option<Arc<PluginConfig>>,
) -> Arc<Route> {
    Arc::new(Route {
        metrics: Default::default(),
        id,
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: PathMatch::NginxPrefix("/".into()),
        action: Action::Return { status: 200, text },
        settings: Default::default(),
        script,
        plugin_config,
        allowed_backends: Default::default(),
    })
}

fn single_host_snap(
    listeners: Vec<Listener>,
    host_listener: SocketAddr,
    route: Arc<Route>,
) -> RuntimeSnapshot {
    let mut snap = RuntimeSnapshot::empty(listeners);
    snap.hosts.push(VirtualHost {
        listener: host_listener,
        names: vec![String::new()],
        default: true,
        ingress: false,
        routes: vec![route],
        rewrites: vec![],
    });
    snap.reindex();
    snap
}

#[tokio::test]
async fn defense_watch_tracks_committed_bytes_through_retry_rollback_and_restart() -> Result<()> {
    use crate::{config::bundle::Bundle, defense::DefenseMode, history::History};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rgnix.conf");
    let policy = dir.path().join("policy.json");
    let history_dir = dir.path().join("history");
    let config = "http { server { listen 127.0.0.1:18080; rgnix_defense_policy policy.json; location / { return 200 ok; } } }";
    let mode = |snapshot: &RuntimeSnapshot| {
        snapshot.hosts[0].routes[0]
            .settings
            .defense
            .as_ref()
            .unwrap()
            .policy
            .mode
    };
    let compiler = Compiler::new()?;
    std::fs::write(&path, config)?;
    std::fs::write(&policy, r#"{"mode":"off"}"#)?;
    let captured = Arc::new(Bundle::capture(&path)?);
    // A second filesystem write lands between capture and publication.
    std::fs::write(&policy, r#"{"mode":"observe"}"#)?;
    let first = captured.compile(&compiler, 1)?;
    assert!(first.watched_defense_files.contains(&policy));
    assert_eq!(mode(&first), DefenseMode::Off);
    let original_hash = first.content_hash.clone();
    let mut history = History::open(&history_dir, &path)?;
    history.record(&first)?;
    let shared = Shared::for_test(first);
    shared.publication.lock().unwrap().durable = Some(history);
    let stale_watch = shared.snapshot.load_full();
    let watch = || reload_bundle(&shared, &path, Some(shared.snapshot.load_full()));

    // A rejected candidate must not acknowledge the policy edit.
    std::fs::write(&path, "http {")?;
    watch().await;
    assert_eq!(shared.snapshot.load().version, 1);
    std::fs::write(&path, config)?;
    watch().await;
    let second = shared.snapshot.load_full();
    assert_eq!(second.version, 2);
    assert_eq!(mode(&second), DefenseMode::Observe);
    assert_ne!(second.content_hash, original_hash);
    shared.rollback(1)?;
    reload_bundle(&shared, &path, Some(stale_watch)).await;
    watch().await;
    let rolled_back = shared.snapshot.load_full();
    assert_eq!(rolled_back.version, 3);
    assert_eq!(rolled_back.content_hash, original_hash);
    assert_eq!(mode(&rolled_back), DefenseMode::Off);
    drop(shared);

    std::fs::remove_file(&policy)?;
    let restarted = crate::history::initial(&path, Some(&history_dir), &compiler)?;
    assert_eq!(mode(&restarted), DefenseMode::Off);
    assert_eq!(restarted.content_hash, original_hash);
    let shared = Shared::for_test(restarted);
    std::fs::write(&policy, r#"{"mode":"enforce"}"#)?;
    reload_bundle(&shared, &path, Some(shared.snapshot.load_full())).await;
    assert_eq!(mode(&shared.snapshot.load()), DefenseMode::Enforce);
    Ok(())
}

#[test]
fn reload_keeps_inflight_leases_across_new_transports_and_changed_endpoints() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("limits.conf");
    let compiler = crate::script::Compiler::new().unwrap();
    let load = |port: u16, extra: &str, limit: usize| {
        std::fs::write(
            &path,
            format!(
                "http {{
                upstream app {{ server 127.0.0.1:{port}; rgnix_max_inflight {limit}; }}
                server {{ listen 127.0.0.1:18266; location / {{ proxy_pass http://app; }} {extra} }}
            }}"
            ),
        )
        .unwrap();
        crate::config::load(&path, &compiler, 1).unwrap()
    };
    let tls = "location /tls { proxy_pass https://app; }";
    let shared = Shared::for_test(load(8080, "", 1));
    let lease = shared.snapshot.load().backends["http://app"]
        .select("")
        .unwrap();
    for port in [8080, 8081] {
        shared.publish(load(port, tls, 1)).unwrap();
        let current = shared.snapshot.load();
        for key in ["app", "http://app", "https://app"] {
            assert!(
                current.backends[key].select("").is_none(),
                "{key} port {port}"
            );
        }
    }
    drop(lease);
    let current = shared.snapshot.load();
    let next = current.backends["https://app"].select("").unwrap();
    assert_eq!(next.address.port(), 8081);
    assert!(current.backends["http://app"].select("").is_none());

    let shared = Shared::for_test(load(8080, "", 0));
    let active = shared.snapshot.load().backends["http://app"]
        .select("")
        .unwrap();
    shared.publish(load(8080, tls, 0)).unwrap();
    shared.publish(load(8080, tls, 1)).unwrap();
    let current = shared.snapshot.load();
    assert!(current.backends["https://app"].select("").is_none());
    drop(active);
    assert!(current.backends["https://app"].select("").is_some());
}

#[test]
fn rcu_50_hot_reloads_reclaim_old_wasm_modules_and_configs_zero_leak() {
    let listener_addr: SocketAddr = "127.0.0.1:18090".parse().unwrap();
    let mut initial = RuntimeSnapshot::empty(vec![test_plain_listener(listener_addr)]);
    initial.reindex();
    let shared = Shared::for_test(initial);
    let worker_reg = shared.rcu.register_worker();

    let mut old_scripts: Vec<Weak<crate::script::CompiledScript>> = Vec::new();
    let mut old_configs: Vec<Weak<PluginConfig>> = Vec::new();

    for ver in 0..50u64 {
        let src = format!("function on_request() return resp.reply(200, \"ver-{ver}\") end");
        let script = shared.compiler.from_bytes(src.as_bytes(), false).unwrap();
        let cfg =
            Arc::new(PluginConfig::from_json_bytes(format!("{{\"v\":{ver}}}").as_bytes()).unwrap());
        old_scripts.push(Arc::downgrade(&script));
        old_configs.push(Arc::downgrade(&cfg));

        let route = test_return_route(format!("r-{ver}"), "ok".into(), Some(script), Some(cfg));
        shared
            .publish(single_host_snap(
                vec![test_plain_listener(listener_addr)],
                listener_addr,
                route,
            ))
            .unwrap();
        // Worker runs quiescent tick + even an endless-loop fuel trap doesn't wedge epoch progression.
        let loop_trap = shared
            .compiler
            .from_bytes(b"function on_request() while true do end end", false)
            .unwrap();
        assert!(loop_trap.request(RequestData::default()).is_err());
        let _ = shared.worker_snapshot();
        worker_reg.quiescent();
    }

    // Wait for grace period and verify all 49 superseded modules + configs are reclaimed (zero leaks).
    assert!(shared.rcu.synchronize(std::time::Duration::from_secs(1)));
    assert!(matches!(
        shared.worker_snapshot().0.hosts[0].routes[0]
            .script
            .as_ref()
            .unwrap()
            .request(RequestData::default())
            .unwrap()
            .1
            .decision,
        Decision::Reply { status: 200, .. }
    ));
    // `file_mode` intentionally retains at most 8 previous snapshots in rollback history
    // (`publication.previous`); every older evicted module and config (`0..41`) must reclaim.
    let leaked_evicted_scripts = old_scripts[..41]
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    let leaked_evicted_configs = old_configs[..41]
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    let retained_scripts = old_scripts[..49]
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    let retained_configs = old_configs[..49]
        .iter()
        .filter(|w| w.strong_count() > 0)
        .count();
    assert_eq!(
        leaked_evicted_scripts, 0,
        "evicted retired Wasm modules must reclaim after RCU grace period"
    );
    assert_eq!(
        leaked_evicted_configs, 0,
        "evicted retired PluginConfigs must reclaim after RCU grace period"
    );
    assert!(retained_scripts <= 8 && retained_configs <= 8);
}

#[test]
fn idle_listener_worker_does_not_pin_superseded_snapshots_across_reloads() {
    let listener_a: SocketAddr = "127.0.0.1:18091".parse().unwrap();
    let listener_b: SocketAddr = "127.0.0.1:18092".parse().unwrap();
    let listeners = vec![
        test_plain_listener(listener_a),
        test_plain_listener(listener_b),
    ];
    let mut initial = RuntimeSnapshot::empty(listeners.clone());
    initial.reindex();
    let shared = Shared::for_test(initial);

    let (warmed_tx, warmed_rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel();
    let idle_shared = shared.clone();
    let idle_thread = std::thread::spawn(move || {
        let rcu_reg = idle_shared.rcu.register_worker();
        let snap = idle_shared.worker_snapshot();
        assert_eq!(snap.version, 0);
        drop(snap);
        warmed_tx.send(()).unwrap();
        while stop_rx.try_recv().is_err() {
            idle_shared.evict_stale_worker_snapshot();
            rcu_reg.quiescent();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        idle_shared.clear_worker_snapshot();
    });
    warmed_rx.recv().unwrap();

    let active_rcu = shared.rcu.register_worker();
    let mut old_prepared: Vec<Weak<crate::proxy::hyper::Prepared>> = Vec::new();
    old_prepared.push(Arc::downgrade(
        shared.worker_snapshot().hyper.as_ref().unwrap(),
    ));

    for ver in 1..=16u64 {
        let route = test_return_route(format!("reload-{ver}"), format!("v{ver}"), None, None);
        shared
            .publish(single_host_snap(listeners.clone(), listener_a, route))
            .unwrap();
        let current = shared.worker_snapshot();
        if ver < 16 {
            old_prepared.push(Arc::downgrade(current.hyper.as_ref().unwrap()));
        }
        drop(current);
        active_rcu.quiescent();
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        active_rcu.quiescent();
        shared.rcu.try_reclaim();
        if shared.rcu.retired_len() == 0 && old_prepared.iter().all(|w| w.strong_count() == 0) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(15));
    }

    let leaked = old_prepared.iter().filter(|w| w.strong_count() > 0).count();
    assert_eq!(
        shared.rcu.retired_len(),
        0,
        "idle listener must not block RCU epoch reclamation"
    );
    assert_eq!(
        leaked, 0,
        "all 16 superseded Prepared snapshots (and their WorkerCache fds) must be reclaimed while the other listener is idle"
    );

    let _ = stop_tx.send(());
    idle_thread.join().unwrap();
    shared.clear_worker_snapshot();
}

#[test]
fn prop_reload_label_pruning_zero_active_loss_under_concurrent_workers() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let listener_addr: SocketAddr = "127.0.0.1:18099".parse().unwrap();
    let listeners = vec![test_plain_listener(listener_addr)];
    let mut initial = RuntimeSnapshot::empty(listeners.clone());
    initial.reindex();
    let telemetry = crate::telemetry::Telemetry::with_workers_and_label_limit(
        crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        },
        4,
        128,
    )
    .unwrap();
    let shared = Shared::for_test_with_telemetry(initial, 4, telemetry);
    let done = Arc::new(AtomicBool::new(false));

    // Concurrent workers continuously resolve route & backend labels on the latest snapshot
    // while the control thread rotates 80 brand-new routes on every reload (16 * 80 = 1,280 >> 128 cap).
    std::thread::scope(|s| {
        for w in 0..3usize {
            let shared = shared.clone();
            let done = done.clone();
            s.spawn(move || {
                crate::telemetry::sharded::register_worker(w);
                while !done.load(Ordering::Acquire) {
                    let snap = shared.worker_snapshot();
                    for host in &snap.hosts {
                        for route in &host.routes {
                            shared.telemetry.route_completed_duration_at(
                                w,
                                Some(route),
                                200,
                                std::time::Duration::from_micros(50),
                                None,
                            );
                        }
                    }
                    std::thread::yield_now();
                }
                shared.clear_worker_snapshot();
            });
        }

        for round in 0..16usize {
            let mut snap = RuntimeSnapshot::empty(listeners.clone());
            let mut routes = Vec::with_capacity(80);
            for i in 0..80usize {
                routes.push(test_return_route(
                    format!("gen-{round}-route-{i}"),
                    "ok".into(),
                    None,
                    None,
                ));
            }
            snap.hosts.push(VirtualHost {
                listener: listener_addr,
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes,
                rewrites: vec![],
            });
            snap.reindex();
            shared.publish(snap).unwrap();
            assert!(
                shared.telemetry.label_count() <= 128,
                "label_count {} exceeded limit 128 on round {round}",
                shared.telemetry.label_count()
            );
            // Every active route in the freshly committed snapshot MUST resolve without _overflow!
            for i in 0..80usize {
                let id = format!("gen-{round}-route-{i}");
                assert_eq!(
                    shared.telemetry.label("route", &id),
                    id,
                    "active route {id} collapsed to _overflow on round {round}"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        done.store(true, Ordering::Release);
    });

    // Final empty reload prunes retired route labels cleanly.
    let mut empty = RuntimeSnapshot::empty(listeners);
    empty.reindex();
    shared.publish(empty).unwrap();
    assert!(shared.telemetry.label_count() <= 1);
}
