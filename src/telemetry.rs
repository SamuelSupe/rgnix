mod controller;
mod data_plane;
pub(crate) mod experiments;
pub(crate) use data_plane::IoUringMetrics;
mod request;
mod runtime;
pub mod sharded;
pub(crate) use request::BackendMetrics;
pub(crate) use request::DefenseRouteMetrics;
pub(crate) use request::RouteMetrics;
pub(crate) mod traffic;
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    Encoder, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry, TextEncoder,
    core::Collector,
};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const DEFAULT_MAX_LABELS: usize = 2048;

fn configured_max_labels() -> usize {
    crate::runtime::env_parse_clamped("RGNIX_TELEMETRY_MAX_LABELS", DEFAULT_MAX_LABELS, 128, 65536)
}

pub(crate) fn reg_ic(registry: &Registry, name: &str, help: &str) -> Result<IntCounter> {
    let m = IntCounter::new(name, help)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}
pub(crate) fn reg_icv(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
) -> Result<IntCounterVec> {
    let m = IntCounterVec::new(prometheus::Opts::new(name, help), labels)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}
pub(crate) fn reg_ig(registry: &Registry, name: &str, help: &str) -> Result<IntGauge> {
    let m = IntGauge::new(name, help)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}
pub(crate) fn reg_igv(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
) -> Result<IntGaugeVec> {
    let m = IntGaugeVec::new(prometheus::Opts::new(name, help), labels)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}
pub(crate) fn reg_hv(
    registry: &Registry,
    name: &str,
    help: &str,
    labels: &[&str],
) -> Result<HistogramVec> {
    let m = HistogramVec::new(prometheus::HistogramOpts::new(name, help), labels)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}
pub(crate) fn reg_g(registry: &Registry, name: &str, help: &str) -> Result<prometheus::Gauge> {
    let m = prometheus::Gauge::new(name, help)?;
    registry.register(Box::new(m.clone()))?;
    Ok(m)
}

macro_rules! __metric_type {
    (counter) => {
        prometheus::IntCounter
    };
    (counter_vec) => {
        prometheus::IntCounterVec
    };
    (gauge) => {
        prometheus::IntGauge
    };
    (gauge_vec) => {
        prometheus::IntGaugeVec
    };
    (f64_gauge) => {
        prometheus::Gauge
    };
    (histogram_vec) => {
        prometheus::HistogramVec
    };
    (sharded_counter) => {
        $crate::telemetry::sharded::Counter
    };
    (sharded_counter_vec) => {
        $crate::telemetry::sharded::CounterVec
    };
    (sharded_histogram) => {
        $crate::telemetry::sharded::Histogram
    };
    (sharded_histogram_vec) => {
        $crate::telemetry::sharded::HistogramVec
    };
}
pub(crate) use __metric_type;

macro_rules! __register_metric {
    ($r:expr, $w:expr, counter($name:expr, $help:expr)) => {
        $crate::telemetry::reg_ic($r, $name, $help)?
    };
    ($r:expr, $w:expr, counter_vec($name:expr, $help:expr, $labels:expr)) => {
        $crate::telemetry::reg_icv($r, $name, $help, $labels)?
    };
    ($r:expr, $w:expr, gauge($name:expr, $help:expr)) => {
        $crate::telemetry::reg_ig($r, $name, $help)?
    };
    ($r:expr, $w:expr, gauge_vec($name:expr, $help:expr, $labels:expr)) => {
        $crate::telemetry::reg_igv($r, $name, $help, $labels)?
    };
    ($r:expr, $w:expr, f64_gauge($name:expr, $help:expr)) => {
        $crate::telemetry::reg_g($r, $name, $help)?
    };
    ($r:expr, $w:expr, histogram_vec($name:expr, $help:expr, $labels:expr)) => {
        $crate::telemetry::reg_hv($r, $name, $help, $labels)?
    };
    ($r:expr, $w:expr, sharded_counter($name:expr, $help:expr)) => {
        $crate::telemetry::sharded::Counter::register($r, $name, $help, $w)?
    };
    ($r:expr, $w:expr, sharded_counter_vec($name:expr, $help:expr, $labels:expr)) => {
        $crate::telemetry::sharded::CounterVec::register($r, $name, $help, $labels, $w)?
    };
    ($r:expr, $w:expr, sharded_histogram($name:expr, $help:expr)) => {
        $crate::telemetry::sharded::Histogram::register(
            $r,
            prometheus::HistogramOpts::new($name, $help),
            $w,
        )?
    };
    ($r:expr, $w:expr, sharded_histogram($name:expr, $help:expr, $buckets:expr)) => {
        $crate::telemetry::sharded::Histogram::register(
            $r,
            prometheus::HistogramOpts::new($name, $help).buckets($buckets),
            $w,
        )?
    };
    ($r:expr, $w:expr, sharded_histogram_vec($name:expr, $help:expr, $labels:expr)) => {
        $crate::telemetry::sharded::HistogramVec::register($r, $name, $help, $labels, $w)?
    };
}
pub(crate) use __register_metric;

/// Declares a Prometheus metrics struct and its `register_metrics` constructor
/// in one place so every metric's name, type, help text, and labels have a single
/// source of truth.
macro_rules! define_metrics {
    (
        $(#[$meta:meta])*
        $vis:vis struct $Name:ident ($reg:ident, $workers:ident $(, $arg:ident : $arg_ty:ty)* $(,)?) {
            metrics {
                $( $fvis:vis $field:ident : $kind:ident ( $($margs:expr),+ $(,)? ) ),* $(,)?
            }
            $( extra {
                $( $evis:vis $efield:ident : $ety:ty = $einit:expr ),* $(,)?
            } )?
        }
    ) => {
        $(#[$meta])*
        $vis struct $Name {
            $( $fvis $field: $crate::telemetry::__metric_type!($kind), )*
            $( $( $evis $efield: $ety, )* )?
        }
        impl $Name {
            #[allow(clippy::too_many_arguments)]
            fn register_metrics(
                $reg: &prometheus::Registry,
                $workers: usize,
                $( $arg: $arg_ty, )*
            ) -> anyhow::Result<Self> {
                let _ = $workers;
                Ok(Self {
                    $( $field: $crate::telemetry::__register_metric!($reg, $workers, $kind($($margs),+)), )*
                    $( $( $efield: $einit, )* )?
                })
            }
        }
    };
}
pub(crate) use define_metrics;

#[derive(Clone, Default)]
struct LabelRegistry {
    // Direct-indexed slots for the 5 hot label kinds avoid outer HashMap SipHash on every lookup:
    // 0: route, 1: backend, 2: namespace, 3: variant, 4: plugin_metric.
    known: [HashSet<String>; 5],
    other: HashMap<&'static str, HashSet<String>>,
    total: usize,
}

impl LabelRegistry {
    #[inline(always)]
    fn kind_slot(kind: &str) -> Option<usize> {
        match kind {
            "route" => Some(0),
            "backend" => Some(1),
            "namespace" => Some(2),
            "variant" => Some(3),
            "plugin_metric" => Some(4),
            _ => None,
        }
    }

    #[inline(always)]
    fn contains(&self, kind: &str, value: &str) -> bool {
        if let Some(slot) = Self::kind_slot(kind) {
            self.known[slot].contains(value)
        } else {
            self.other
                .get(kind)
                .is_some_and(|labels| labels.contains(value))
        }
    }

    fn insert(&mut self, kind: &'static str, value: String) -> bool {
        let inserted = if let Some(slot) = Self::kind_slot(kind) {
            self.known[slot].insert(value)
        } else {
            self.other.entry(kind).or_default().insert(value)
        };
        if inserted {
            self.total += 1;
        }
        inserted
    }

    fn recompute_total(&mut self) {
        self.total = self.known.iter().map(HashSet::len).sum::<usize>()
            + self.other.values().map(HashSet::len).sum::<usize>();
    }
}

define_metrics! {
    pub struct Telemetry(
        r,
        workers,
        data_plane: Arc<data_plane::DataPlane>,
        traffic: traffic::Traffic,
        controller: controller::Controller,
        otlp: Option<crate::otlp::Exporter>,
        traces: Option<crate::otlp::Exporter>,
        trace_ratio: Option<f64>,
        dropped_logs: IntCounter,
        files: Arc<crate::logging::FileLogs>,
        max_labels: usize,
        experiments: experiments::Experiments,
    ) {
        metrics {
            pub config_updated: f64_gauge("rgnix_config_last_success_timestamp_seconds", "Last successful snapshot publication, including standalone startup"),
            pub config_update_seconds: histogram_vec("rgnix_config_update_seconds", "Configuration build and publication duration", &["source", "result"]),
            route_requests: sharded_counter_vec("rgnix_route_requests_total", "Completed requests by configured route", &["route", "status_class"]),
            grpc_requests: sharded_counter_vec("rgnix_grpc_requests_total", "Completed RPCs by route and gRPC status", &["route", "grpc_status"]),
            route_duration: sharded_histogram_vec("rgnix_route_request_seconds", "Request duration by configured route", &["route"]),
            pub(crate) backend_requests: sharded_counter_vec("rgnix_backend_requests_total", "Completed requests by configured backend", &["backend", "result"]),
            pub draining: gauge("rgnix_draining", "Process has begun connection draining"),
            pub requests: sharded_counter_vec("rgnix_requests_total", "Completed requests", &["status"]),
            pub duration: sharded_histogram("rgnix_request_seconds", "Request duration"),
            pub plugin_errors: counter("rgnix_plugin_errors_total", "Plugin traps or invalid actions"),
            pub plugin_evaluations: sharded_counter_vec("rgnix_plugin_evaluations_total", "Plugin evaluations by route and decision outcome", &["route", "decision"]),
            pub plugin_error_reasons: counter_vec("rgnix_plugin_error_reasons_total", "Plugin failures by route and error category", &["route", "reason"]),
            pub plugin_calls: sharded_counter("rgnix_plugin_calls_total", "Request and response plugin evaluations"),
            pub plugin_duration: sharded_histogram("rgnix_plugin_seconds", "Plugin evaluation duration including request instantiation", vec![0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.001, 0.01, 0.1]),
            pub plugin_logs_dropped: counter("rgnix_plugin_logs_dropped_total", "Plugin logs dropped by request cap or tenant rate limit"),
            pub plugin_metrics: counter_vec("rgnix_plugin_metric_total", "Allowlisted custom counter metrics incremented by Wasm plugins", &["name"]),
            pub upstream_errors: counter("rgnix_upstream_errors_total", "Upstream errors"),
            pub reload_errors: counter("rgnix_reload_errors_total", "Rejected configuration updates"),
            pub reloads: counter("rgnix_reloads_total", "Published configuration updates"),
            pub version: gauge("rgnix_config_version", "Current configuration version"),
            pub config_degraded: gauge("rgnix_config_diagnostics", "Current configuration diagnostics"),
            pub checkpoint_healthy: gauge("rgnix_checkpoint_healthy", "Last checkpoint persistence succeeded"),
            pub checkpoint_errors: counter("rgnix_checkpoint_errors_total", "Checkpoint persistence failures"),
            pub report_errors: counter("rgnix_report_errors_total", "Kubernetes reporting failures or timeouts"),
            pub config_info: gauge_vec("rgnix_config_info", "Active configuration fingerprint", &["sha256"]),
            pub rejected: counter_vec("rgnix_rejected_requests_total", "Requests rejected by process resource budgets", &["budget"]),
            pub upstream_ejections: counter("rgnix_upstream_ejections_total", "Endpoints excluded after repeated transport failures"),
            pub rollbacks: counter("rgnix_traffic_rollbacks_total", "Automatic traffic rollbacks"),
            pub mirror_results: counter_vec("rgnix_mirror_requests_total", "Mirror outcomes", &["result"]),
            tenant_rejected: counter_vec("rgnix_namespace_rejections_total", "Requests rejected by namespace budgets", &["namespace", "resource"]),
            label_overflow: counter_vec("rgnix_metric_label_overflow_total", "Metric observations assigned to the overflow label", &["kind"]),
            pub control_reloads: counter("rgnix_control_reloads_total", "Access and tenant policy updates"),
            pub control_reload_errors: counter("rgnix_control_reload_errors_total", "Rejected access and tenant policy updates"),
            pub control_domain_reloads: counter_vec("rgnix_control_domain_reloads_total", "Control configuration reloads by domain", &["domain"]),
            pub control_domain_reload_errors: counter_vec("rgnix_control_domain_reload_errors_total", "Rejected control configuration reloads by domain", &["domain"]),
            pub control_auth_generation: gauge("rgnix_control_auth_generation", "Monotonic generation of the active management authentication policy"),
            pub control_auth_healthy: gauge("rgnix_control_auth_healthy", "Whether the last management authentication policy reload succeeded"),
            pub control_auth_fail_closed: gauge("rgnix_control_auth_fail_closed", "Whether management authentication is failing closed due to staleness or emergency disable"),
            pub tls_handshakes: counter_vec("rgnix_tls_handshakes_total", "Completed TLS handshakes by direction, protocol, TLS version, key exchange group, and PQC status", &["direction", "protocol", "tls_version", "kx_group", "pqc"]),
            pub tls_pqc_capable: gauge_vec("rgnix_tls_pqc_capable", "Whether runtime TLS engines support ML-KEM hybrid PQC key exchange", &["engine"]),
            pub defense_evaluations: sharded_counter_vec("rgnix_defense_evaluations_total", "L1 defense evaluations", &["route", "mode", "action"]),
            pub defense_rule_hits: counter_vec("rgnix_defense_rule_hits_total", "L1 defense rule and decoy hits", &["route", "ruleset", "severity"]),
            pub defense_eval_duration: sharded_histogram("rgnix_defense_eval_seconds", "L1 defense evaluation duration in seconds", vec![5e-6, 1e-5, 2.5e-5, 5e-5, 1e-4, 2.5e-4, 1e-3, 5e-3]),
            pub defense_taint_entries: gauge_vec("rgnix_defense_taint_entries", "Active taint entries", &["scope"]),
            pub defense_taint_evictions: counter_vec("rgnix_defense_taint_evictions_total", "Taint evictions", &["scope"]),
            pub defense_tarpit_active: gauge("rgnix_defense_tarpit_active", "Active tarpit streams"),
            pub defense_tarpit_overflow: counter("rgnix_defense_tarpit_overflow_total", "Tarpit overflows"),
            pub defense_xdp_bans: counter_vec("rgnix_defense_xdp_bans_total", "L1 defense XDP bans", &["reason"]),
            pub defense_forensic_dropped: counter("rgnix_defense_forensic_dropped_total", "Dropped forensic logs"),
            pub defense_gossip_packets: counter_vec("rgnix_defense_gossip_packets_total", "Multi-replica taint gossip UDP packets", &["direction", "result"]),
            pub ratelimit_gossip_packets: counter_vec("rgnix_ratelimit_gossip_packets_total", "Multi-replica rate-limit gossip (RGL1) UDP packets", &["direction", "result"]),
            pub gossip_peers_configured: gauge("rgnix_gossip_peers_configured", "Number of configured or discovered gossip peer endpoints"),
            pub gossip_peers_healthy: gauge("rgnix_gossip_peers_healthy", "Number of gossip peers observed with authenticated traffic within the liveness window"),
            pub gossip_last_rx_timestamp: gauge("rgnix_gossip_last_rx_timestamp_seconds", "Unix timestamp of the most recent valid authenticated gossip packet received"),
            pub ratelimit_gossip_degraded: gauge("rgnix_ratelimit_gossip_degraded", "1 when gossip rate-limiting has configured peers but zero healthy peers are reachable"),
            pub defense_honeypot_fallback: counter_vec("rgnix_defense_honeypot_fallback_total", "Honeypot diversion fallbacks when honeypot backend is unhealthy", &["fallback"]),
            pub defense_response_feedback: counter_vec("rgnix_defense_response_feedback_total", "Response-phase taint feedback triggers (404 scan / 401-403 auth bruteforce)", &["route", "reason"]),
        }
        extra {
            pub experiment_requests: sharded::CounterVec = experiments.legacy.clone(),
            pub(crate) experiments: experiments::Experiments = experiments,
            pub(crate) data_plane: Arc<data_plane::DataPlane> = data_plane,
            pub traffic: traffic::Traffic = traffic,
            pub controller: controller::Controller = controller,
            pub otlp: Option<crate::otlp::Exporter> = otlp,
            pub traces: Option<crate::otlp::Exporter> = traces,
            pub trace_ratio: Option<f64> = trace_ratio,
            pub dropped_logs: IntCounter = dropped_logs,
            pub files: Arc<crate::logging::FileLogs> = files,
            status_counts: Vec<std::sync::OnceLock<sharded::Counter>> = (0..1000).map(|_| std::sync::OnceLock::new()).collect(),
            unmatched: std::sync::OnceLock<RouteMetrics> = Default::default(),
            labels: ArcSwap<LabelRegistry> = ArcSwap::from_pointee(LabelRegistry::default()),
            labels_write: std::sync::Mutex<()> = std::sync::Mutex::new(()),
            max_labels: usize = max_labels.clamp(128, 65536),
            pub healthy: AtomicBool = AtomicBool::new(true),
            pub ready: AtomicBool = AtomicBool::new(false),
            pub(crate) controller_synced: AtomicBool = AtomicBool::new(false),
            pub(crate) listeners_ready: AtomicBool = AtomicBool::new(true),
            pub registry: Registry = r.clone(),
            plugin_log_bucket: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, f64)>> = std::sync::Mutex::new(std::collections::HashMap::new()),
            tls_handshakes_fast: [std::sync::OnceLock<IntCounter>; 60] = std::array::from_fn(|_| std::sync::OnceLock::new()),
        }
    }
}

impl Telemetry {
    pub fn with_workers(otlp: crate::otlp::Options, workers: usize) -> Result<Arc<Self>> {
        Self::with_workers_and_label_limit(otlp, workers, configured_max_labels())
    }

    pub(crate) fn with_workers_and_label_limit(
        otlp: crate::otlp::Options,
        workers: usize,
        max_labels: usize,
    ) -> Result<Arc<Self>> {
        Self::configured(otlp, workers, max_labels, experiments::Config::from_env()?)
    }

    #[cfg(test)]
    pub(crate) fn with_experiment_metrics_for_test() -> Arc<Self> {
        Self::configured(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            2,
            DEFAULT_MAX_LABELS,
            experiments::Config::enabled_for_test(),
        )
        .unwrap()
    }

    fn configured(
        otlp: crate::otlp::Options,
        workers: usize,
        max_labels: usize,
        experiment_config: experiments::Config,
    ) -> Result<Arc<Self>> {
        let workers = workers.max(1);
        let registry = Registry::new();
        let data_plane = data_plane::DataPlane::with_workers(&registry, workers)?;
        #[cfg(target_os = "linux")]
        registry.register(Box::new(
            prometheus::process_collector::ProcessCollector::for_self(),
        ))?;
        let traffic = traffic::Traffic::with_workers(&registry, workers)?;
        let controller = controller::Controller::new(&registry)?;
        anyhow::ensure!(
            otlp.trace_sample_ratio.is_finite() && (0.0..=1.0).contains(&otlp.trace_sample_ratio),
            "trace sample ratio must be 0..1"
        );
        let traces = crate::otlp::Exporter::start_traces(otlp.clone(), &registry)?;
        let trace_ratio = traces.as_ref().map(|_| otlp.trace_sample_ratio);
        let otlp = crate::otlp::Exporter::start(otlp, &registry)?;
        let dropped_logs = reg_ic(
            &registry,
            "rgnix_access_logs_dropped_total",
            "Access records dropped by queue overflow or file I/O failure",
        )?;
        let files = crate::logging::FileLogs::start(&registry, dropped_logs.clone())?;
        let this = Self::register_metrics(
            &registry,
            workers,
            data_plane,
            traffic,
            controller,
            otlp,
            traces,
            trace_ratio,
            dropped_logs,
            files,
            max_labels,
            experiments::Experiments::register(&registry, workers, experiment_config)?,
        )?;
        let caps = crate::tls_policy::CryptoCapabilities::detect();
        this.tls_pqc_capable
            .with_label_values(&["openssl"])
            .set(i64::from(caps.openssl_pqc_ready()));
        this.tls_pqc_capable
            .with_label_values(&["rustls"])
            .set(i64::from(caps.rustls_pqc_ready()));
        Ok(Arc::new(this))
    }
    #[inline]
    pub fn record_tls_handshake(
        &self,
        direction: &'static str,
        protocol: &'static str,
        tls_version: &'static str,
        kx_group: Option<&'static str>,
    ) {
        let group = kx_group.unwrap_or("other");
        let fast_indices = (
            match direction {
                "downstream" => Some(0),
                "upstream" => Some(1),
                _ => None,
            },
            match protocol {
                "h1" => Some(0),
                "h2" => Some(1),
                "h3" => Some(2),
                _ => None,
            },
            match tls_version {
                "1.3" => Some(0),
                "1.2" => Some(1),
                _ => None,
            },
            match group {
                "X25519MLKEM768" => Some(0),
                "X25519" => Some(1),
                "SecP256r1MLKEM768" => Some(2),
                "secp256r1" => Some(3),
                "other" => Some(4),
                _ => None,
            },
        );
        if let (Some(d_idx), Some(p_idx), Some(v_idx), Some(g_idx)) = fast_indices {
            let slot = ((d_idx * 3 + p_idx) * 2 + v_idx) * 5 + g_idx;
            let counter = self.tls_handshakes_fast[slot].get_or_init(|| {
                let pqc = if crate::tls_policy::is_pqc_group_label(group) {
                    "true"
                } else {
                    "false"
                };
                self.tls_handshakes.with_label_values(&[
                    direction,
                    protocol,
                    tls_version,
                    group,
                    pqc,
                ])
            });
            counter.inc();
        } else {
            let pqc = if crate::tls_policy::is_pqc_group_label(group) {
                "true"
            } else {
                "false"
            };
            self.tls_handshakes
                .with_label_values(&[direction, protocol, tls_version, group, pqc])
                .inc();
        }
    }
    pub fn access(&self, path: PathBuf, line: String) {
        self.files.access(path, line);
    }
    pub(crate) fn allow_plugin_log(&self, namespace: &str) -> bool {
        static CONFIG: std::sync::OnceLock<(usize, f64, f64)> = std::sync::OnceLock::new();
        let &(max_ns, rate, burst) = CONFIG.get_or_init(|| {
            let max_ns = crate::runtime::env_parse_clamped(
                "RGNIX_PLUGIN_LOG_MAX_NAMESPACES",
                1024usize,
                16,
                65_536,
            );
            let rate = crate::runtime::env_parse_clamped(
                "RGNIX_PLUGIN_LOG_RATE_PER_SEC",
                100u64,
                1,
                100_000,
            ) as f64;
            let burst =
                crate::runtime::env_parse_clamped("RGNIX_PLUGIN_LOG_BURST", 200u64, 1, 1_000_000)
                    as f64;
            (max_ns, rate, burst.max(rate))
        });
        let mut buckets = self
            .plugin_log_bucket
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if buckets.len() >= max_ns && !buckets.contains_key(namespace) {
            buckets.retain(|_, (last, _)| now.duration_since(*last).as_secs() < 60);
            if buckets.len() >= max_ns {
                return false;
            }
        }
        let (last, tokens) = buckets.entry(namespace.to_owned()).or_insert((now, rate));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * rate).min(burst);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
    #[inline]
    pub(crate) fn label_count(&self) -> usize {
        self.labels.load().total
    }
    #[inline]
    pub(crate) fn label_limit(&self) -> usize {
        self.max_labels
    }
    /// Prune retired route, backend, namespace, variant, and plugin_metric labels
    /// on snapshot reload so long-running clusters with churning preview/canary
    /// releases never exhaust the label registry permanently.
    pub(crate) fn prune_labels_for_snapshot(&self, snapshot: &crate::model::RuntimeSnapshot) {
        let mut active_routes: HashSet<&str> = HashSet::from(["_unmatched"]);
        let mut active_namespaces: HashSet<&str> = HashSet::new();
        let mut active_plugin_metrics: HashSet<String> = HashSet::new();
        for host in &snapshot.hosts {
            for route in &host.routes {
                active_routes.insert(route.id.as_str());
                if let Some(ns) = route.namespace.as_deref() {
                    active_namespaces.insert(ns);
                }
                if let Some(tenant) = route.tenant.as_deref() {
                    active_namespaces.insert(tenant.name.as_str());
                }
                if let Some(cfg) = route.plugin_config.as_deref() {
                    for name in cfg.allowed_metrics.iter() {
                        active_plugin_metrics.insert(name.to_string());
                        if let Some(tenant) = route.tenant.as_deref() {
                            active_plugin_metrics.insert(format!("{}:{name}", tenant.name));
                        }
                    }
                }
            }
        }
        let mut active_backends: HashSet<&str> =
            snapshot.backends.keys().map(String::as_str).collect();
        active_backends.insert("-");
        let mut active_variants: HashSet<&str> = HashSet::from(["-"]);
        for (key, backend) in &snapshot.backends {
            active_variants.insert(key.as_str());
            active_variants.insert(backend.hostname.as_str());
            if let Some(v) = backend.tags.variant.as_deref() {
                active_variants.insert(v);
            }
        }

        {
            let _guard = self.labels_write.lock().unwrap_or_else(|e| e.into_inner());
            let current = self.labels.load();
            if current.total != 0 {
                let mut next = (**current).clone();
                next.known[0].retain(|v| active_routes.contains(v.as_str()));
                next.known[1].retain(|v| active_backends.contains(v.as_str()));
                next.known[2].retain(|v| active_namespaces.contains(v.as_str()));
                next.known[3].retain(|v| active_variants.contains(v.as_str()));
                next.known[4].retain(|v| active_plugin_metrics.contains(v));
                next.recompute_total();
                if next.total != current.total {
                    self.labels.store(Arc::new(next));
                }
            }
        }

        // Also evict retired series from underlying ShardedMap and Prometheus IntCounterVec
        // collectors so config/preview churn cannot leak RAM or inflate /metrics cardinality.
        let keep_route = |r: &str| r == "_overflow" || active_routes.contains(r);
        let keep_backend = |b: &str| b == "_overflow" || active_backends.contains(b);
        let keep_ns = |n: &str| n == "_overflow" || active_namespaces.contains(n);
        let keep_variant = |v: &str| v == "_overflow" || active_variants.contains(v);
        let keep_pm = |m: &str| m == "_overflow" || active_plugin_metrics.contains(m);

        self.route_requests
            .retain(|ls| ls.first().is_some_and(|r| keep_route(r)));
        self.grpc_requests
            .retain(|ls| ls.first().is_some_and(|r| keep_route(r)));
        self.route_duration
            .retain(|ls| ls.first().is_some_and(|r| keep_route(r)));
        self.backend_requests
            .retain(|ls| ls.first().is_some_and(|b| keep_backend(b)));
        self.plugin_evaluations
            .retain(|ls| ls.first().is_some_and(|r| keep_route(r)));
        self.experiments.prune_legacy(keep_route, keep_variant);
        self.defense_evaluations
            .retain(|ls| ls.first().is_some_and(|r| keep_route(r)));
        self.traffic
            .upstream_connect
            .retain(|ls| ls.first().is_some_and(|b| keep_backend(b)));
        self.traffic
            .upstream_headers
            .retain(|ls| ls.first().is_some_and(|b| keep_backend(b)));
        self.traffic
            .upstream_duration
            .retain(|ls| ls.first().is_some_and(|b| keep_backend(b)));

        prune_int_counter_vec(&self.plugin_error_reasons, &["route", "reason"], |ls| {
            keep_route(ls[0])
        });
        prune_int_counter_vec(&self.plugin_metrics, &["name"], |ls| keep_pm(ls[0]));
        prune_int_counter_vec(&self.tenant_rejected, &["namespace", "resource"], |ls| {
            keep_ns(ls[0])
        });
        prune_int_counter_vec(
            &self.defense_rule_hits,
            &["route", "ruleset", "severity"],
            |ls| keep_route(ls[0]),
        );
        prune_int_counter_vec(
            &self.defense_response_feedback,
            &["route", "reason"],
            |ls| keep_route(ls[0]),
        );
    }
    #[inline]
    pub(crate) fn label<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        let label = self.resolve_label(kind, value);
        if label != value {
            self.label_overflow.with_label_values(&[kind]).inc();
        }
        label
    }
    #[inline]
    fn resolve_label<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        if self.labels.load().contains(kind, value) {
            return value;
        }
        self.resolve_label_slow(kind, value)
    }
    #[cold]
    fn resolve_label_slow<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        let _guard = self.labels_write.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.labels.load();
        if current.contains(kind, value) {
            return value;
        }
        if current.total < self.max_labels {
            let mut next = (**current).clone();
            next.insert(kind, value.to_owned());
            self.labels.store(Arc::new(next));
            value
        } else {
            "_overflow"
        }
    }
    pub(crate) fn namespace_rejected(&self, namespace: &str, resource: &str) {
        let namespace = self.label("namespace", namespace);
        self.tenant_rejected
            .with_label_values(&[namespace, resource])
            .inc();
    }
    pub(crate) fn observe_runtime(
        shared: &Arc<crate::runtime::Shared>,
        limits: &crate::runtime::Limits,
    ) -> Result<()> {
        shared
            .telemetry
            .registry
            .register(Box::new(runtime::RuntimeCollector::new(shared, limits)?))?;
        Ok(())
    }
    pub fn completed(
        &self,
        route: Option<&crate::model::Route>,
        backend: Option<&str>,
        status: u16,
        seconds: f64,
        failed: bool,
        grpc_status: Option<u16>,
    ) {
        self.route_completed(route, status, seconds, grpc_status);
        if let Some(backend) = backend {
            let backend = self.label("backend", backend);
            self.backend_requests
                .inc_with_label_values(&[backend, if failed { "error" } else { "ok" }]);
        }
    }

    pub(crate) fn route_completed(
        &self,
        route: Option<&crate::model::Route>,
        status: u16,
        seconds: f64,
        grpc_status: Option<u16>,
    ) {
        self.route_completed_duration_at(
            sharded::worker_slot(),
            route,
            status,
            std::time::Duration::from_secs_f64(seconds.max(0.0)),
            grpc_status,
        );
    }

    #[inline]
    pub(crate) fn route_completed_duration_at(
        &self,
        worker: usize,
        route: Option<&crate::model::Route>,
        status: u16,
        elapsed: std::time::Duration,
        grpc_status: Option<u16>,
    ) {
        let metrics = match route {
            Some(route) => route
                .metrics
                .get_or_init(|| RouteMetrics::new(self, &route.id)),
            None => self
                .unmatched
                .get_or_init(|| RouteMetrics::new(self, "_unmatched")),
        };
        metrics.completed_duration_at(worker, self, status, elapsed, grpc_status);
    }
    pub(crate) fn runtime_healthy(&self) -> bool {
        self.data_plane.healthy()
    }
    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && self.listeners_ready.load(Ordering::Acquire)
            && self.draining.get() == 0
            && self.runtime_healthy()
    }
    pub(crate) fn is_synced(&self) -> bool {
        self.controller_synced.load(Ordering::Acquire)
            && self.listeners_ready.load(Ordering::Acquire)
            && self.draining.get() == 0
            && self.healthy.load(Ordering::Acquire)
            && self.runtime_healthy()
    }
    pub fn render(&self, path: &str) -> (u16, Vec<u8>, &'static str) {
        match path {
            "/healthz" => {
                if self.healthy.load(Ordering::Acquire) && self.runtime_healthy() {
                    (200, b"ok\n".to_vec(), "text/plain")
                } else {
                    (503, b"controller failed\n".to_vec(), "text/plain")
                }
            }
            "/readyz" => {
                if self.is_ready() {
                    (200, b"ready\n".to_vec(), "text/plain")
                } else {
                    (503, b"not ready\n".to_vec(), "text/plain")
                }
            }
            "/readyz/synced" => {
                if self.is_synced() {
                    (200, b"synced\n".to_vec(), "text/plain")
                } else {
                    (503, b"not synced\n".to_vec(), "text/plain")
                }
            }
            "/metrics" => {
                self.data_plane.update_metrics();
                let mut output = vec![];
                match TextEncoder::new().encode(&self.registry.gather(), &mut output) {
                    Ok(()) => (200, output, "text/plain; version=0.0.4"),
                    Err(_) => (500, vec![], "text/plain"),
                }
            }
            _ => (404, b"not found\n".to_vec(), "text/plain"),
        }
    }
}

fn prune_int_counter_vec(
    vec: &IntCounterVec,
    label_names: &[&str],
    mut keep: impl FnMut(&[&str]) -> bool,
) {
    let families = vec.collect();
    let mut to_remove: Vec<Vec<String>> = Vec::new();
    for family in &families {
        for metric in family.get_metric() {
            let pairs = metric.get_label();
            let mut vals: Vec<&str> = Vec::with_capacity(label_names.len());
            let mut ok = true;
            for &name in label_names {
                if let Some(lp) = pairs.iter().find(|p| p.name() == name) {
                    vals.push(lp.value());
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !keep(&vals) {
                to_remove.push(vals.into_iter().map(str::to_owned).collect());
            }
        }
    }
    for vals in &to_remove {
        let refs: Vec<&str> = vals.iter().map(String::as_str).collect();
        let _ = vec.remove_label_values(&refs);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_otlp_disabled() -> crate::otlp::Options {
        crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        }
    }

    #[test]
    fn lock_free_label_registry_caps_cardinality_and_supports_concurrent_reads() {
        let telemetry = Telemetry::with_workers(test_otlp_disabled(), 4).unwrap();
        for i in 0..2048 {
            let name = format!("svc-{i}");
            assert_eq!(telemetry.label("backend", &name), name);
        }
        assert_eq!(telemetry.label_count(), 2048);
        assert_eq!(telemetry.label("backend", "svc-overflow"), "_overflow");
        assert_eq!(telemetry.label_count(), 2048);

        std::thread::scope(|s| {
            for t in 0..8 {
                let tel = &telemetry;
                s.spawn(move || {
                    for i in 0..500 {
                        let name = format!("svc-{}", (t * 100 + i) % 2048);
                        assert_eq!(tel.label("backend", &name), name);
                    }
                    assert_eq!(tel.label("backend", "still-overflow"), "_overflow");
                });
            }
        });
    }

    #[test]
    fn label_registry_prunes_retired_labels_on_reload_and_respects_custom_limit() {
        let telemetry =
            Telemetry::with_workers_and_label_limit(test_otlp_disabled(), 2, 256).unwrap();
        assert_eq!(telemetry.label_limit(), 256);

        // Simulate 10 reloads of 100 ephemeral preview routes + variants + plugin_metrics
        // (far exceeding the 256 cap cumulatively).
        for round in 0..10 {
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
            let mut routes = Vec::new();
            let pcfg = Arc::new(crate::script::PluginConfig {
                allowed_metrics: Arc::new(std::collections::BTreeSet::from([Box::<str>::from(
                    format!("m_{round}"),
                )])),
                ..Default::default()
            });
            for i in 0..100 {
                let id = format!("preview-g{round}-r{i}");
                routes.push(Arc::new(crate::model::Route {
                    metrics: Default::default(),
                    id,
                    namespace: Some(format!("ns-{round}")),
                    tenant: None,
                    rollout: None,
                    matcher: crate::model::PathMatch::NginxPrefix("/".into()),
                    action: crate::model::Action::Return {
                        status: 200,
                        text: "ok".into(),
                    },
                    settings: Default::default(),
                    script: None,
                    plugin_config: (i == 0).then(|| pcfg.clone()),
                    allowed_backends: Default::default(),
                }));
            }
            snap.hosts.push(crate::model::VirtualHost {
                listener: "127.0.0.1:8080".parse().unwrap(),
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes,
                rewrites: vec![],
            });
            telemetry.prune_labels_for_snapshot(&snap);
            for i in 0..100 {
                let id = format!("preview-g{round}-r{i}");
                assert_eq!(
                    telemetry.label("route", &id),
                    id,
                    "active route after reload pruning must never collapse to _overflow"
                );
            }
            assert_eq!(
                telemetry.label("namespace", &format!("ns-{round}")),
                format!("ns-{round}")
            );
            assert_eq!(
                telemetry.label("plugin_metric", &format!("m_{round}")),
                format!("m_{round}")
            );
            assert_eq!(
                telemetry.label("variant", &format!("canary-{round}")),
                format!("canary-{round}")
            );
            assert!(telemetry.label_count() <= 106);
        }
        // Final empty reload must prune all retired variants and plugin_metrics.
        telemetry.prune_labels_for_snapshot(&crate::model::RuntimeSnapshot::empty(vec![]));
        assert_eq!(telemetry.label_count(), 0);
    }

    #[test]
    fn prune_labels_for_snapshot_evicts_retired_sharded_and_prometheus_series() {
        let tel =
            Telemetry::configured(test_otlp_disabled(), 2, 256, experiments::Config::default())
                .unwrap();
        let active_route = "route-active";
        let retired_route = "route-retired";
        let active_backend = "be-active";
        let retired_backend = "be-retired";

        // Populate every sharded + Prometheus vec with both active, retired, and _overflow series.
        for r in [active_route, retired_route, "_overflow"] {
            tel.route_requests.inc_with_label_values(&[r, "2xx"]);
            tel.grpc_requests.inc_with_label_values(&[r, "0"]);
            tel.route_duration.observe_with_label_values(&[r], 0.01);
            tel.plugin_evaluations.inc_with_label_values(&[r, "allow"]);
            tel.defense_evaluations
                .inc_with_label_values(&[r, "enforce", "allow"]);
            tel.plugin_error_reasons
                .with_label_values(&[r, "trap"])
                .inc();
            tel.defense_rule_hits
                .with_label_values(&[r, "sqli", "high"])
                .inc();
            tel.defense_response_feedback
                .with_label_values(&[r, "404"])
                .inc();
        }
        tel.experiment_requests.inc_with_label_values(&[
            active_route,
            "v-active",
            "primary",
            "2xx",
        ]);
        tel.experiment_requests.inc_with_label_values(&[
            active_route,
            "v-retired",
            "primary",
            "2xx",
        ]);
        tel.experiment_requests.inc_with_label_values(&[
            retired_route,
            "v-active",
            "primary",
            "2xx",
        ]);
        for b in [active_backend, retired_backend, "_overflow"] {
            tel.backend_requests.inc_with_label_values(&[b, "ok"]);
            tel.traffic
                .upstream_connect
                .observe_with_label_values(&[b, "false"], 0.002);
            tel.traffic
                .upstream_headers
                .observe_with_label_values(&[b], 0.003);
            tel.traffic
                .upstream_duration
                .observe_with_label_values(&[b], 0.005);
        }
        for ns in ["ns-active", "ns-retired", "_overflow"] {
            tel.tenant_rejected
                .with_label_values(&[ns, "concurrency"])
                .inc();
        }
        for pm in ["pm_active", "pm_retired", "_overflow"] {
            tel.plugin_metrics.with_label_values(&[pm]).inc();
        }

        let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
        let pcfg = Arc::new(crate::script::PluginConfig {
            allowed_metrics: Arc::new(std::collections::BTreeSet::from([Box::<str>::from(
                "pm_active",
            )])),
            ..Default::default()
        });
        snap.hosts.push(crate::model::VirtualHost {
            listener: "127.0.0.1:8080".parse().unwrap(),
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                metrics: Default::default(),
                id: active_route.into(),
                namespace: Some("ns-active".into()),
                tenant: None,
                rollout: None,
                matcher: crate::model::PathMatch::NginxPrefix("/".into()),
                action: crate::model::Action::Return {
                    status: 200,
                    text: "ok".into(),
                },
                settings: Default::default(),
                script: None,
                plugin_config: Some(pcfg),
                allowed_backends: Default::default(),
            })],
            rewrites: vec![],
        });
        let mut be = crate::backend::Backend::new(
            vec![],
            false,
            "be-active.ns.svc".into(),
            "be-active.ns.svc".into(),
        );
        be.tags.variant = Some("v-active".into());
        snap.backends.insert(active_backend.into(), Arc::new(be));

        tel.prune_labels_for_snapshot(&snap);
        let (code, body, _) = tel.render("/metrics");
        assert_eq!(code, 200);
        let scraped = String::from_utf8(body).unwrap();

        for retired in [
            retired_route,
            retired_backend,
            "ns-retired",
            "v-retired",
            "pm_retired",
        ] {
            assert!(
                !scraped.contains(retired),
                "retired label `{retired}` must be evicted from /metrics after reload"
            );
        }
        for kept in [
            active_route,
            active_backend,
            "ns-active",
            "v-active",
            "pm_active",
            "_overflow",
        ] {
            assert!(
                scraped.contains(kept),
                "active/sentinel label `{kept}` must remain in /metrics after reload"
            );
        }
    }

    #[ignore]
    #[test]
    fn bench_runtime_io_hotpaths() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        // 1. 8-thread concurrent Telemetry::label + sharded defense/backend/histogram hotpath
        let tel = Telemetry::with_workers(test_otlp_disabled(), 8).unwrap();
        let _ = tel.label("backend", "orders-svc");
        let _ = tel.label("route", "api-orders");
        let per_thread = 100_000usize;
        let t0 = Instant::now();
        std::thread::scope(|s| {
            for w in 0..8usize {
                let tel = &tel;
                s.spawn(move || {
                    sharded::register_worker(w);
                    let d = Duration::from_millis(12);
                    for _ in 0..per_thread {
                        let b = tel.label("backend", "orders-svc");
                        tel.backend_requests.inc_with_label_values(&[b, "ok"]);
                        tel.traffic
                            .upstream_duration
                            .observe_with_label_values(&[b], 0.012);
                        tel.duration.observe_duration_at(w, d);
                        tel.defense_evaluations
                            .with_label_values(&["api-orders", "enforce", "allow"])
                            .inc();
                    }
                });
            }
        });
        let dt_tel = t0.elapsed();
        println!(
            "BENCH runtime-io 8t telemetry hotpath (800k reqs): {:.3} ms ({:.2} ns/req wall, {:.2} M req/s)",
            dt_tel.as_secs_f64() * 1e3,
            dt_tel.as_secs_f64() * 1e9 / (8.0 * per_thread as f64),
            (8.0 * per_thread as f64) / dt_tel.as_secs_f64() / 1e6
        );

        // 2. Access log JSON direct streaming vs Value::render
        let json_policy = crate::logging::access::Policy {
            json: true,
            ..Default::default()
        };
        let n = 20_000usize;
        let t1 = Instant::now();
        for _ in 0..n {
            black_box(
                json_policy.render_json(&crate::logging::access::AccessJsonFields {
                    timestamp: "2026-12-06T18:00:00Z",
                    client: "203.0.113.42",
                    method: "GET",
                    uri: "/api/v1/orders?page=2&token=secret123&sort=desc",
                    protocol: "HTTP/1.1",
                    status: 200,
                    bytes: 4096,
                    referer: "https://app.example.com/dashboard?api_key=mykey",
                    user_agent: "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36",
                    route: "api-orders",
                    backend: "orders-svc",
                    upstream: "10.0.1.15:8080",
                    config: "abcdef123456",
                    trace_id: "4bf92f3577b34da6a3ce929d0e0e4736",
                    span_id: "00f067aa0ba902b7",
                    parent_span_id: "-",
                    upstream_span_id: "11f067aa0ba902b8",
                    trace_sampled: true,
                    grpc_status: None,
                    ssl_protocol: "TLSv1.3",
                    ssl_cipher: "TLS_AES_128_GCM_SHA256",
                    ssl_curve: "X25519MLKEM768",
                    traffic_type: "primary",
                    variant: "-",
                    service_version: "-",
                    exp_id: "-",
                    pair_id: "-",
                    script_decision: "-",
                    script_reason: "-",
                    git_commit: "-",
                    warmup: false,
                }),
            );
        }
        let dt_json_direct = t1.elapsed();
        println!(
            "BENCH runtime-io access_log render_json ({n} lines): {:.3} ms ({:.2} us/op)",
            dt_json_direct.as_secs_f64() * 1e3,
            dt_json_direct.as_secs_f64() * 1e6 / n as f64
        );

        // 3. OTLP Trace::new + client() + inject() + hex() on pass-through & unsampled traffic
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"
                .parse()
                .unwrap(),
        );
        let t2 = Instant::now();
        let mut out_hdrs = http::HeaderMap::new();
        for _ in 0..100_000usize {
            let tr = crate::otlp::trace::Trace::new(&hdrs, None).unwrap();
            let cl = tr.client("GET", "orders-svc", "primary");
            cl.inject(&mut out_hdrs);
            black_box(crate::otlp::trace::hex(&tr.trace_id));
        }
        let dt_otlp = t2.elapsed();
        println!(
            "BENCH runtime-io otlp trace passthrough+client+inject+hex (100k): {:.3} ms ({:.2} ns/op)",
            dt_otlp.as_secs_f64() * 1e3,
            dt_otlp.as_secs_f64() * 1e9 / 100_000.0
        );
    }
}
