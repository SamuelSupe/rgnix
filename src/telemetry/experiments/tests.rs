use super::*;
use crate::model::{PathMatch, VirtualHost};
use prometheus::proto::Metric;

fn snapshot(routes: &[(&str, &str, &[&str])]) -> RuntimeSnapshot {
    let mut snap = RuntimeSnapshot::empty(vec![]);
    let routes = routes
        .iter()
        .map(|&(name, id, variants)| {
            let mut route = Route::for_test(name, PathMatch::GatewayPrefix("/".into()));
            route.settings.experiment.experiment_id = Some(id.to_owned());
            route.settings.gateway = Some(crate::gateway::Policy {
                backends: variants.iter().map(|v| (Some(v.to_string()), 1)).collect(),
                ..Default::default()
            });
            Arc::new(route)
        })
        .collect();
    snap.hosts.push(VirtualHost {
        listener: "127.0.0.1:8080".parse().unwrap(),
        names: vec![],
        default: true,
        ingress: false,
        routes,
        rewrites: vec![],
    });
    snap
}

fn samples(r: &Registry, family: &str) -> Vec<Metric> {
    r.gather()
        .into_iter()
        .find(|f| f.name() == family)
        .map(|mut f| f.take_metric())
        .unwrap_or_default()
}

fn counter(r: &Registry, family: &str, key: &str, value: &str) -> u64 {
    samples(r, family)
        .iter()
        .filter(|m| {
            m.get_label()
                .iter()
                .any(|p| p.name() == key && p.value() == value)
        })
        .map(|m| m.counter.as_ref().unwrap().value() as u64)
        .sum()
}

#[test]
fn default_keeps_the_original_four_labels_and_no_detailed_series() {
    let r = Registry::new();
    let metrics = Experiments::register(&r, 2, Config::default()).unwrap();
    let snap = snapshot(&[("r", "test", &["v1"])]);
    metrics.publish(&snap);
    assert!(
        metrics
            .start("r", "v1", "primary", Some("test"), false)
            .is_none()
    );
    metrics.record_legacy("r", "v1", "primary", 200);
    assert_eq!(r.gather().len(), 1);
    let samples = samples(&r, REQUESTS.0);
    let labels: HashMap<_, _> = samples[0]
        .get_label()
        .iter()
        .map(|p| (p.name(), p.value()))
        .collect();
    assert_eq!(
        labels,
        HashMap::from([
            ("route", "r"),
            ("variant", "v1"),
            ("traffic_type", "primary"),
            ("status_class", "2xx")
        ])
    );
}

#[test]
fn projected_dimensions_share_one_group_and_do_not_mix_untagged_requests() {
    let r = Registry::new();
    let metrics = Experiments::register(
        &r,
        4,
        Config {
            id: false,
            variant: false,
            warmup: false,
            traffic: false,
            max_groups: 1,
            ..Config::enabled_for_test()
        },
    )
    .unwrap();
    let snap = snapshot(&[("r", "test", &["v1", "v2"])]);
    metrics.publish(&snap);
    metrics.record_legacy("r", "v1", "primary", 200);
    for (name, traffic, warmup) in [
        ("v1", "primary", true),
        ("v2", "canary", false),
        ("v2", "shadow", false),
    ] {
        metrics
            .start("r", name, traffic, Some("test"), warmup)
            .unwrap()
            .finish(Outcome::Http(200), 17);
    }
    assert_eq!(counter(&r, REQUESTS.0, "status_class", "2xx"), 3);
    let bytes = samples(&r, BYTES.0);
    assert_eq!(bytes.len(), 1);
    assert_eq!(bytes[0].get_label().len(), 1);
    assert_eq!(bytes[0].get_label()[0].name(), "route");
    assert_eq!(bytes[0].counter.as_ref().unwrap().value(), 51.);
    assert_eq!(samples(&r, DURATION.0)[0].get_histogram().sample_count(), 3);
}

#[test]
fn publication_limits_ids_and_routes_and_reclaims_slots_for_a_new_id() {
    let r = Registry::new();
    let metrics = Experiments::register(
        &r,
        2,
        Config {
            max_experiments: 1,
            max_groups: 2,
            ..Config::enabled_for_test()
        },
    )
    .unwrap();
    let snap = snapshot(&[
        ("r1", "A", &["v"]),
        ("r2", "A", &["v"]),
        ("r3", "B", &["v"]),
        ("r4", "A", &["v"]),
        ("empty", "", &["v"]),
        ("long", &"a".repeat(129), &["v"]),
        ("bad", "bad\nid", &["v"]),
    ]);
    metrics.publish(&snap);
    let overflow = "rgnix_experiment_metrics_overflow_total";
    assert_eq!(samples(&r, ACTIVE.0).len(), 2);
    assert_eq!(counter(&r, overflow, "reason", "experiments"), 1);
    assert_eq!(counter(&r, overflow, "reason", "routes"), 1);
    assert_eq!(counter(&r, overflow, "reason", "invalid_id"), 3);
    let late = metrics
        .start("r1", "v", "shadow", Some("A"), false)
        .unwrap();
    let next = snapshot(&[("r1", "B", &["v"])]);
    metrics.publish(&next);
    late.finish(Outcome::Timeout, 1);
    metrics.dropped("r1", "v", Some("A"), false, "budget");
    assert!(samples(&r, REQUESTS.0).is_empty());
    assert!(samples(&r, DROPS.0).is_empty());
    assert!(
        metrics
            .start("r1", "v", "shadow", Some("B"), false)
            .is_some()
    );
    assert_eq!(counter(&r, DROPS.0, "reason", "cancelled"), 1);
    assert_eq!(
        samples(&r, INFLIGHT.0)[0].gauge.as_ref().unwrap().value(),
        0.
    );
}

#[test]
fn concurrent_first_use_is_bounded_and_reload_evicts_only_the_retired_route_variant() {
    let r = Registry::new();
    let metrics = Experiments::register(
        &r,
        4,
        Config {
            max_groups: 2,
            ..Config::enabled_for_test()
        },
    )
    .unwrap();
    let snap = snapshot(&[("r1", "A", &["v1", "v2"]), ("r2", "A", &["v1"])]);
    metrics.publish(&snap);
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                barrier.wait();
                for route in ["r1", "r2"] {
                    metrics
                        .start(route, "v1", "primary", Some("A"), false)
                        .unwrap()
                        .finish(Outcome::Http(200), 1);
                }
            });
        }
    });
    assert_eq!(counter(&r, REQUESTS.0, "status_class", "2xx"), 16);
    assert!(
        metrics
            .start("r1", "v2", "shadow", Some("A"), false)
            .is_none()
    );
    assert_eq!(
        counter(
            &r,
            "rgnix_experiment_metrics_overflow_total",
            "reason",
            "groups"
        ),
        1
    );
    let next = snapshot(&[("r1", "A", &["v2"]), ("r2", "A", &["v1"])]);
    metrics.publish(&next);
    assert!(
        metrics
            .start("r1", "v1", "primary", Some("A"), false)
            .is_none()
    );
    metrics
        .start("r1", "v2", "primary", Some("A"), false)
        .unwrap()
        .finish(Outcome::Http(201), 1);
    assert_eq!(counter(&r, REQUESTS.0, "status_class", "2xx"), 9);
    assert_eq!(samples(&r, DURATION.0).len(), 2);
}
