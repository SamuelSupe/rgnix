use crate::runtime::{Limits, Shared};
use anyhow::Result;
use prometheus::{
    GaugeVec, Opts,
    core::{Collector, Desc},
    proto::MetricFamily,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Weak, atomic::Ordering},
};

fn runtime_object_limit(telemetry_limit: usize) -> usize {
    static OVERRIDE: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    let configured = *OVERRIDE.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<usize>(
            "RGNIX_TELEMETRY_RUNTIME_MAX_OBJECTS",
            128,
            65_536,
        )
    });
    configured.unwrap_or_else(|| telemetry_limit.clamp(2048, 65_536))
}
const GAUGES: &[(&str, &str, &[&str])] = &[
    ("rgnix_engine_info", "Selected HTTP engine", &["engine"]),
    (
        "rgnix_build_info",
        "Binary and runtime identity",
        &["version", "mode", "arch", "os"],
    ),
    ("rgnix_healthy", "Controller health, matching healthz", &[]),
    ("rgnix_ready", "Readiness, matching readyz", &[]),
    (
        "rgnix_config_resources",
        "Entries in the active runtime snapshot",
        &["kind"],
    ),
    (
        "rgnix_budget_in_use",
        "Occupied process resource permits",
        &["budget"],
    ),
    (
        "rgnix_budget_limit",
        "Process resource permit limits",
        &["budget"],
    ),
    (
        "rgnix_backend_endpoints",
        "Current backend endpoints; health states may overlap",
        &["backend", "state"],
    ),
    (
        "rgnix_backend_inflight",
        "Outstanding requests holding a backend lease",
        &["backend"],
    ),
    (
        "rgnix_backend_inflight_limit",
        "Backend concurrency limit; zero means unlimited",
        &["backend"],
    ),
    (
        "rgnix_backend_dns_age_seconds",
        "Age of the last successful DNS resolution, including initial configuration",
        &["backend"],
    ),
    (
        "rgnix_namespace_budget_in_use",
        "Occupied namespace permits retained by runtime snapshots",
        &["tenant_namespace", "resource"],
    ),
    (
        "rgnix_namespace_budget_limit",
        "Effective namespace resource limits",
        &["tenant_namespace", "resource"],
    ),
    (
        "rgnix_limiter_entries",
        "Allocated rate and concurrency limiter entries",
        &["tenant_namespace"],
    ),
    (
        "rgnix_limiter_capacity",
        "Maximum rate and concurrency limiter entries",
        &["tenant_namespace"],
    ),
    (
        "rgnix_rollout_stage",
        "Current zero-based rollout stage",
        &["owner"],
    ),
    (
        "rgnix_rollout_state",
        "Current rollout state flags",
        &["owner", "state"],
    ),
    (
        "rgnix_metric_gate_passed",
        "External metric gate passed and is fresh for the active controls",
        &["gate"],
    ),
    (
        "rgnix_metric_gate_checked_timestamp_seconds",
        "Last gate check for the active controls; zero if never checked",
        &["gate"],
    ),
    (
        "rgnix_ingress_leader",
        "Last confirmed local Lease claim is still within its lifetime",
        &[],
    ),
    (
        "rgnix_metric_labels",
        "Retained request metric label identities",
        &[],
    ),
    (
        "rgnix_metric_label_limit",
        "Maximum retained request metric label identities",
        &[],
    ),
    (
        "rgnix_metrics_omitted",
        "Current objects beyond the per-category exposition limit",
        &["kind"],
    ),
    (
        "rgnix_certificate_expiry_timestamp_seconds",
        "Certificate expiration time",
        &["listener", "host"],
    ),
    (
        "rgnix_certificate_valid",
        "Certificate time and hostname validity",
        &["listener", "host"],
    ),
];

fn gauges() -> Result<BTreeMap<&'static str, GaugeVec>> {
    GAUGES
        .iter()
        .map(|(name, help, labels)| Ok((*name, GaugeVec::new(Opts::new(*name, *help), labels)?)))
        .collect()
}

pub struct RuntimeCollector {
    shared: Weak<Shared>,
    limits: [usize; 4],
    descs: Vec<Desc>,
}
impl RuntimeCollector {
    pub fn new(shared: &Arc<Shared>, limits: &Limits) -> Result<Self> {
        Ok(Self {
            shared: Arc::downgrade(shared),
            limits: [
                limits.max_inflight,
                limits.max_plugin_instances,
                limits.max_mirrors,
                crate::runtime::max_concurrent_simulations(),
            ],
            descs: gauges()?
                .values()
                .flat_map(|g| g.desc().into_iter().cloned())
                .collect(),
        })
    }
}
fn build_mode_label(file_mode: bool, has_gateway: bool) -> &'static str {
    if file_mode {
        "standalone"
    } else if has_gateway {
        "gateway"
    } else {
        "ingress"
    }
}

impl Collector for RuntimeCollector {
    fn desc(&self) -> Vec<&Desc> {
        self.descs.iter().collect()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        let Some(shared) = self.shared.upgrade() else {
            return vec![];
        };
        // Each scrape owns its samples: deleted objects disappear and concurrent
        // scrapes cannot observe another scrape's partially reset vectors.
        let metrics = gauges().expect("validated metric descriptors");
        let set = |name: &str, labels: &[&str], value: f64| {
            metrics[name].with_label_values(labels).set(value);
        };
        let snapshot = shared.snapshot.load_full();
        let object_limit = runtime_object_limit(shared.telemetry.label_limit());
        set("rgnix_engine_info", &["hyper"], 1.0);
        set(
            "rgnix_build_info",
            &[
                env!("CARGO_PKG_VERSION"),
                build_mode_label(shared.file_mode, snapshot.gateway.is_some()),
                std::env::consts::ARCH,
                std::env::consts::OS,
            ],
            1.0,
        );
        set(
            "rgnix_healthy",
            &[],
            u8::from(
                shared.telemetry.healthy.load(Ordering::Acquire)
                    && shared.telemetry.runtime_healthy(),
            ) as f64,
        );
        set(
            "rgnix_ready",
            &[],
            u8::from(shared.telemetry.is_ready()) as f64,
        );
        for (kind, count) in [
            ("listeners", snapshot.listeners.len()),
            ("hosts", snapshot.hosts.len()),
            (
                "routes",
                snapshot.hosts.iter().map(|h| h.routes.len()).sum(),
            ),
            ("backends", snapshot.backends.len()),
            ("certificates", snapshot.certificates.len()),
            (
                "script_routes",
                snapshot
                    .hosts
                    .iter()
                    .flat_map(|h| &h.routes)
                    .filter(|r| r.script.is_some())
                    .count(),
            ),
        ] {
            set("rgnix_config_resources", &[kind], count as f64);
        }
        for ((budget, available), limit) in [
            ("inflight", shared.requests.available_permits()),
            ("plugin", shared.plugins.available_permits()),
            ("mirror", shared.mirrors.available_permits()),
            ("simulation", shared.simulations.available_permits()),
        ]
        .into_iter()
        .zip(self.limits)
        {
            set(
                "rgnix_budget_in_use",
                &[budget],
                limit.saturating_sub(available) as f64,
            );
            set("rgnix_budget_limit", &[budget], limit as f64);
        }
        for (name, backend) in snapshot.backends.iter().take(object_limit) {
            let value = backend.observation();
            for (state, count) in [
                ("total", value.endpoints),
                ("eligible", value.eligible),
                ("ejected", value.ejected),
                ("unready", value.unready),
            ] {
                set("rgnix_backend_endpoints", &[name, state], count as f64);
            }
            set("rgnix_backend_inflight", &[name], value.active as f64);
            set(
                "rgnix_backend_inflight_limit",
                &[name],
                backend.options.max_inflight as f64,
            );
            if let Some(age) = value.dns_age {
                set("rgnix_backend_dns_age_seconds", &[name], age);
            }
        }
        set(
            "rgnix_metrics_omitted",
            &["backends"],
            snapshot.backends.len().saturating_sub(object_limit) as f64,
        );
        let (tenant_count, tenants) = shared.tenants.observations(object_limit);
        for tenant in tenants {
            let quota = tenant.quota.load();
            for ((resource, active), limit) in ["request", "plugin", "auth", "mirror"]
                .into_iter()
                .zip(tenant.active())
                .zip([
                    quota.max_inflight,
                    quota.max_plugins,
                    quota.max_auth,
                    quota.max_mirrors,
                ])
            {
                set(
                    "rgnix_namespace_budget_in_use",
                    &[&tenant.name, resource],
                    active as f64,
                );
                set(
                    "rgnix_namespace_budget_limit",
                    &[&tenant.name, resource],
                    limit as f64,
                );
            }
            let (entries, capacity) = tenant.traffic.observation();
            set("rgnix_limiter_entries", &[&tenant.name], entries as f64);
            set("rgnix_limiter_capacity", &[&tenant.name], capacity as f64);
        }
        set(
            "rgnix_metrics_omitted",
            &["namespaces"],
            tenant_count.saturating_sub(object_limit) as f64,
        );
        if shared.file_mode {
            let (entries, capacity) = shared.traffic.observation();
            set("rgnix_limiter_entries", &["_standalone"], entries as f64);
            set("rgnix_limiter_capacity", &["_standalone"], capacity as f64);
        }
        let rollouts: BTreeMap<_, _> = snapshot
            .hosts
            .iter()
            .flat_map(|h| &h.routes)
            .filter_map(|r| r.rollout.as_ref())
            .map(|s| {
                (
                    if s.kind == "Ingress" {
                        s.owner.clone()
                    } else {
                        format!("{}:{}", s.kind, s.owner)
                    },
                    s,
                )
            })
            .collect();
        for (owner, state) in rollouts.iter().take(object_limit) {
            let progress = state.progress();
            let waiting = state
                .policy
                .steps
                .get(progress.stage)
                .is_some_and(|s| s.approval)
                && !progress.promoted
                && !state.rolled_back()
                && progress.approved_stage != Some(progress.stage);
            set("rgnix_rollout_stage", &[owner], progress.stage as f64);
            for (name, enabled) in [
                ("paused", progress.paused),
                ("promoted", progress.promoted),
                ("rolled_back", state.rolled_back()),
                ("approval_pending", waiting),
            ] {
                set(
                    "rgnix_rollout_state",
                    &[owner, name],
                    u8::from(enabled) as f64,
                );
            }
        }
        set(
            "rgnix_metrics_omitted",
            &["rollouts"],
            rollouts.len().saturating_sub(object_limit) as f64,
        );
        let controls = shared.controls.active.load();
        let results = shared
            .metric_results
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = k8s_openapi::chrono::Utc::now().timestamp() as f64;
        for name in controls.metrics.gates.keys() {
            let result = results.get(name).filter(|r| r.digest == controls.digest);
            let passed = result.is_some_and(|r| r.passed(&controls.digest));
            set("rgnix_metric_gate_passed", &[name], u8::from(passed) as f64);
            set(
                "rgnix_metric_gate_checked_timestamp_seconds",
                &[name],
                result.map_or(0.0, |r| now - r.checked.elapsed().as_secs_f64()),
            );
        }
        drop(results);
        if !shared.file_mode {
            set(
                "rgnix_ingress_leader",
                &[],
                u8::from(
                    shared
                        .telemetry
                        .controller
                        .leader_until
                        .load(Ordering::Relaxed) as f64
                        > now,
                ) as f64,
            );
        }
        set(
            "rgnix_metric_labels",
            &[],
            shared.telemetry.label_count() as f64,
        );
        set(
            "rgnix_metric_label_limit",
            &[],
            shared.telemetry.label_limit() as f64,
        );
        for host in snapshot.certificates.iter().take(object_limit) {
            let listener = host.listener.to_string();
            let labels = [listener.as_str(), host.name.as_str()];
            set(
                "rgnix_certificate_valid",
                &labels,
                u8::from(
                    host.certificate.as_ref().is_some_and(|cert| {
                        cert.valid_time().is_ok() && cert.matches_name(&host.name)
                    }),
                ) as f64,
            );
            if let Some(expires) = host
                .certificate
                .as_ref()
                .and_then(|cert| cert.expires_at().ok())
            {
                set(
                    "rgnix_certificate_expiry_timestamp_seconds",
                    &labels,
                    expires as f64,
                );
            }
        }
        set(
            "rgnix_metrics_omitted",
            &["certificates"],
            snapshot.certificates.len().saturating_sub(object_limit) as f64,
        );
        metrics.values().flat_map(Collector::collect).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_collector_reports_gateway_mode_and_certificate_omissions() {
        assert_eq!(build_mode_label(true, false), "standalone");
        assert_eq!(build_mode_label(false, true), "gateway");
        assert_eq!(build_mode_label(false, false), "ingress");

        let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
        snap.gateway = Some(crate::gateway::Routing::default());
        let shared = Shared::for_test(snap);
        let collector = RuntimeCollector::new(&shared, &Limits::for_test()).unwrap();
        let families = collector.collect();
        let build_info = families
            .iter()
            .find(|f| f.name() == "rgnix_build_info")
            .expect("rgnix_build_info");
        let mode_label = build_info.get_metric()[0]
            .get_label()
            .iter()
            .find(|l| l.name() == "mode")
            .map(|l| l.value())
            .unwrap();
        assert_eq!(mode_label, build_mode_label(shared.file_mode, true));

        let omitted = families
            .iter()
            .find(|f| f.name() == "rgnix_metrics_omitted")
            .expect("rgnix_metrics_omitted");
        assert!(
            omitted.get_metric().iter().any(|m| {
                m.get_label()
                    .iter()
                    .any(|l| l.name() == "kind" && l.value() == "certificates")
            }),
            "expected rgnix_metrics_omitted{{kind=\"certificates\"}}"
        );
    }
}
