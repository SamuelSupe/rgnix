mod controller;
mod data_plane;
pub(crate) use data_plane::IoUringMetrics;
mod request;
mod runtime;
pub mod sharded;
pub(crate) use request::BackendMetrics;
pub(crate) use request::RouteMetrics;
pub(crate) mod traffic;
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    Encoder, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry, TextEncoder,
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
    std::env::var("RGNIX_TELEMETRY_MAX_LABELS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(DEFAULT_MAX_LABELS, |v| v.clamp(128, 65536))
}

#[derive(Clone, Default)]
struct LabelRegistry {
    by_kind: HashMap<&'static str, HashSet<String>>,
    total: usize,
}

pub struct Telemetry {
    pub(crate) data_plane: Arc<data_plane::DataPlane>,
    pub traffic: traffic::Traffic,
    pub controller: controller::Controller,
    pub config_updated: prometheus::Gauge,
    pub config_update_seconds: HistogramVec,
    pub otlp: Option<crate::otlp::Exporter>,
    pub traces: Option<crate::otlp::Exporter>,
    pub trace_ratio: Option<f64>,
    route_requests: sharded::CounterVec,
    grpc_requests: sharded::CounterVec,
    route_duration: sharded::HistogramVec,
    pub(crate) backend_requests: sharded::CounterVec,
    status_counts: Vec<std::sync::OnceLock<sharded::Counter>>,
    unmatched: std::sync::OnceLock<RouteMetrics>,
    labels: ArcSwap<LabelRegistry>,
    labels_write: std::sync::Mutex<()>,
    max_labels: usize,
    pub healthy: AtomicBool,
    pub ready: AtomicBool,
    pub(crate) listeners_ready: AtomicBool,
    pub draining: IntGauge,
    pub registry: Registry,
    pub requests: sharded::CounterVec,
    pub duration: sharded::Histogram,
    pub plugin_errors: IntCounter,
    pub plugin_evaluations: sharded::CounterVec,
    pub plugin_error_reasons: IntCounterVec,
    pub experiment_requests: sharded::CounterVec,
    pub plugin_calls: sharded::Counter,
    pub plugin_duration: sharded::Histogram,
    pub plugin_logs_dropped: IntCounter,
    pub plugin_metrics: IntCounterVec,
    plugin_log_bucket:
        std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, f64)>>,
    pub upstream_errors: IntCounter,
    pub reload_errors: IntCounter,
    pub reloads: IntCounter,
    pub version: IntGauge,
    pub dropped_logs: IntCounter,
    pub config_degraded: IntGauge,
    pub checkpoint_healthy: IntGauge,
    pub checkpoint_errors: IntCounter,
    pub report_errors: IntCounter,
    pub config_info: IntGaugeVec,
    pub rejected: IntCounterVec,
    pub upstream_ejections: IntCounter,
    pub rollbacks: IntCounter,
    pub mirror_results: IntCounterVec,
    tenant_rejected: IntCounterVec,
    label_overflow: IntCounterVec,
    pub files: Arc<crate::logging::FileLogs>,
    pub control_reloads: IntCounter,
    pub control_reload_errors: IntCounter,
    pub tls_handshakes: IntCounterVec,
    tls_handshakes_fast: [std::sync::OnceLock<IntCounter>; 60],
    pub tls_pqc_capable: IntGaugeVec,
    pub defense_evaluations: sharded::CounterVec,
    pub defense_rule_hits: IntCounterVec,
    pub defense_eval_duration: sharded::Histogram,
    pub defense_taint_entries: IntGaugeVec,
    pub defense_taint_evictions: IntCounterVec,
    pub defense_tarpit_active: IntGauge,
    pub defense_tarpit_overflow: IntCounter,
    pub defense_xdp_bans: IntCounterVec,
    pub defense_forensic_dropped: IntCounter,
    pub defense_gossip_packets: IntCounterVec,
    pub defense_honeypot_fallback: IntCounterVec,
    pub defense_response_feedback: IntCounterVec,
}
impl Telemetry {
    pub fn with_workers(otlp: crate::otlp::Options, workers: usize) -> Result<Arc<Self>> {
        Self::with_workers_and_label_limit(otlp, workers, configured_max_labels())
    }

    fn with_workers_and_label_limit(
        otlp: crate::otlp::Options,
        workers: usize,
        max_labels: usize,
    ) -> Result<Arc<Self>> {
        use prometheus::*;
        let workers = workers.max(1);
        let registry = Registry::new();
        let reg = |c: sharded::CounterVec| -> Result<sharded::CounterVec> {
            registry.register(Box::new(c.clone()))?;
            Ok(c)
        };
        let data_plane = data_plane::DataPlane::new(&registry)?;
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
        let route_duration = sharded::HistogramVec::new(
            HistogramOpts::new(
                "rgnix_route_request_seconds",
                "Request duration by configured route",
            ),
            &["route"],
            workers,
        )?;
        registry.register(Box::new(route_duration.clone()))?;
        let duration = sharded::Histogram::with_opts(
            HistogramOpts::new("rgnix_request_seconds", "Request duration"),
            workers,
        )?;
        registry.register(Box::new(duration.clone()))?;
        let plugin_calls = sharded::Counter::new(
            "rgnix_plugin_calls_total",
            "Request and response plugin evaluations",
            workers,
        )?;
        registry.register(Box::new(plugin_calls.clone()))?;
        let plugin_duration = sharded::Histogram::with_opts(
            HistogramOpts::new(
                "rgnix_plugin_seconds",
                "Plugin evaluation duration including request instantiation",
            )
            .buckets(vec![
                0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.001, 0.01, 0.1,
            ]),
            workers,
        )?;
        registry.register(Box::new(plugin_duration.clone()))?;
        let defense_eval_duration = sharded::Histogram::with_opts(
            HistogramOpts::new(
                "rgnix_defense_eval_seconds",
                "L1 defense evaluation duration in seconds",
            )
            .buckets(vec![5e-6, 1e-5, 2.5e-5, 5e-5, 1e-4, 2.5e-4, 1e-3, 5e-3]),
            workers,
        )?;
        registry.register(Box::new(defense_eval_duration.clone()))?;
        macro_rules! ic {
            ($n:expr, $h:expr) => {
                register_int_counter_with_registry!($n, $h, registry)?
            };
        }
        macro_rules! icv {
            ($n:expr, $h:expr, $l:expr) => {
                register_int_counter_vec_with_registry!($n, $h, $l, registry)?
            };
        }
        macro_rules! ig {
            ($n:expr, $h:expr) => {
                register_int_gauge_with_registry!($n, $h, registry)?
            };
        }
        macro_rules! igv {
            ($n:expr, $h:expr, $l:expr) => {
                register_int_gauge_vec_with_registry!($n, $h, $l, registry)?
            };
        }
        macro_rules! scv {
            ($n:expr, $h:expr, $l:expr) => {
                reg(sharded::CounterVec::new(Opts::new($n, $h), $l, workers)?)?
            };
        }
        let dropped_logs = ic!(
            "rgnix_access_logs_dropped_total",
            "Access records dropped by queue overflow or file I/O failure"
        );
        let files = crate::logging::FileLogs::start(&registry, dropped_logs.clone())?;
        let tls_handshakes = icv!(
            "rgnix_tls_handshakes_total",
            "Completed TLS handshakes by direction, protocol, TLS version, key exchange group, and PQC status",
            &["direction", "protocol", "tls_version", "kx_group", "pqc"]
        );
        let tls_pqc_capable = igv!(
            "rgnix_tls_pqc_capable",
            "Whether runtime TLS engines support ML-KEM hybrid PQC key exchange",
            &["engine"]
        );
        let caps = crate::tls_policy::CryptoCapabilities::detect();
        tls_pqc_capable
            .with_label_values(&["openssl"])
            .set(i64::from(caps.openssl_pqc_ready()));
        tls_pqc_capable
            .with_label_values(&["rustls"])
            .set(i64::from(caps.rustls_pqc_ready()));
        Ok(Arc::new(Self {
            traffic,
            controller,
            config_updated: register_gauge_with_registry!(
                "rgnix_config_last_success_timestamp_seconds",
                "Last successful snapshot publication, including standalone startup",
                registry
            )?,
            config_update_seconds: register_histogram_vec_with_registry!(
                "rgnix_config_update_seconds",
                "Configuration build and publication duration",
                &["source", "result"],
                registry
            )?,
            label_overflow: icv!(
                "rgnix_metric_label_overflow_total",
                "Metric observations assigned to the overflow label",
                &["kind"]
            ),
            control_reloads: ic!(
                "rgnix_control_reloads_total",
                "Access and tenant policy updates"
            ),
            control_reload_errors: ic!(
                "rgnix_control_reload_errors_total",
                "Rejected access and tenant policy updates"
            ),
            otlp,
            traces,
            trace_ratio,
            route_requests: scv!(
                "rgnix_route_requests_total",
                "Completed requests by configured route",
                &["route", "status_class"]
            ),
            grpc_requests: scv!(
                "rgnix_grpc_requests_total",
                "Completed RPCs by route and gRPC status",
                &["route", "grpc_status"]
            ),
            route_duration,
            backend_requests: scv!(
                "rgnix_backend_requests_total",
                "Completed requests by configured backend",
                &["backend", "result"]
            ),
            status_counts: (0..1000).map(|_| std::sync::OnceLock::new()).collect(),
            unmatched: Default::default(),
            labels: ArcSwap::from_pointee(LabelRegistry::default()),
            labels_write: std::sync::Mutex::new(()),
            max_labels: max_labels.clamp(128, 65536),
            data_plane,
            healthy: AtomicBool::new(true),
            draining: ig!("rgnix_draining", "Process has begun connection draining"),
            ready: AtomicBool::new(false),
            listeners_ready: AtomicBool::new(true),
            requests: scv!("rgnix_requests_total", "Completed requests", &["status"]),
            duration,
            plugin_errors: ic!(
                "rgnix_plugin_errors_total",
                "Plugin traps or invalid actions"
            ),
            plugin_evaluations: scv!(
                "rgnix_plugin_evaluations_total",
                "Plugin evaluations by route and decision outcome",
                &["route", "decision"]
            ),
            plugin_error_reasons: icv!(
                "rgnix_plugin_error_reasons_total",
                "Plugin failures by route and error category",
                &["route", "reason"]
            ),
            experiment_requests: scv!(
                "rgnix_experiment_requests_total",
                "Stained Gateway requests by route, variant, traffic type and status class",
                &["route", "variant", "traffic_type", "status_class"]
            ),
            plugin_calls,
            plugin_duration,
            plugin_logs_dropped: ic!(
                "rgnix_plugin_logs_dropped_total",
                "Plugin logs dropped by request cap or tenant rate limit"
            ),
            plugin_metrics: icv!(
                "rgnix_plugin_metric_total",
                "Allowlisted custom counter metrics incremented by Wasm plugins",
                &["name"]
            ),
            plugin_log_bucket: std::sync::Mutex::new(std::collections::HashMap::new()),
            upstream_errors: ic!("rgnix_upstream_errors_total", "Upstream errors"),
            reload_errors: ic!(
                "rgnix_reload_errors_total",
                "Rejected configuration updates"
            ),
            reloads: ic!("rgnix_reloads_total", "Published configuration updates"),
            version: ig!("rgnix_config_version", "Current configuration version"),
            dropped_logs,
            config_degraded: ig!(
                "rgnix_config_diagnostics",
                "Current configuration diagnostics"
            ),
            checkpoint_healthy: ig!(
                "rgnix_checkpoint_healthy",
                "Last checkpoint persistence succeeded"
            ),
            checkpoint_errors: ic!(
                "rgnix_checkpoint_errors_total",
                "Checkpoint persistence failures"
            ),
            report_errors: ic!(
                "rgnix_report_errors_total",
                "Kubernetes reporting failures or timeouts"
            ),
            config_info: igv!(
                "rgnix_config_info",
                "Active configuration fingerprint",
                &["sha256"]
            ),
            rejected: icv!(
                "rgnix_rejected_requests_total",
                "Requests rejected by process resource budgets",
                &["budget"]
            ),
            upstream_ejections: ic!(
                "rgnix_upstream_ejections_total",
                "Endpoints excluded after repeated transport failures"
            ),
            rollbacks: ic!(
                "rgnix_traffic_rollbacks_total",
                "Automatic traffic rollbacks"
            ),
            mirror_results: icv!(
                "rgnix_mirror_requests_total",
                "Mirror outcomes",
                &["result"]
            ),
            tenant_rejected: icv!(
                "rgnix_namespace_rejections_total",
                "Requests rejected by namespace budgets",
                &["namespace", "resource"]
            ),
            files,
            tls_handshakes,
            tls_handshakes_fast: std::array::from_fn(|_| std::sync::OnceLock::new()),
            tls_pqc_capable,
            defense_evaluations: scv!(
                "rgnix_defense_evaluations_total",
                "L1 defense evaluations",
                &["route", "mode", "action"]
            ),
            defense_rule_hits: icv!(
                "rgnix_defense_rule_hits_total",
                "L1 defense rule and decoy hits",
                &["route", "ruleset", "severity"]
            ),
            defense_eval_duration,
            defense_taint_entries: igv!(
                "rgnix_defense_taint_entries",
                "Active taint entries",
                &["scope"]
            ),
            defense_taint_evictions: icv!(
                "rgnix_defense_taint_evictions_total",
                "Taint evictions",
                &["scope"]
            ),
            defense_tarpit_active: ig!("rgnix_defense_tarpit_active", "Active tarpit streams"),
            defense_tarpit_overflow: ic!("rgnix_defense_tarpit_overflow_total", "Tarpit overflows"),
            defense_xdp_bans: icv!(
                "rgnix_defense_xdp_bans_total",
                "L1 defense XDP bans",
                &["reason"]
            ),
            defense_forensic_dropped: ic!(
                "rgnix_defense_forensic_dropped_total",
                "Dropped forensic logs"
            ),
            defense_gossip_packets: icv!(
                "rgnix_defense_gossip_packets_total",
                "Multi-replica taint gossip UDP packets",
                &["direction", "result"]
            ),
            defense_honeypot_fallback: icv!(
                "rgnix_defense_honeypot_fallback_total",
                "Honeypot diversion fallbacks when honeypot backend is unhealthy",
                &["fallback"]
            ),
            defense_response_feedback: icv!(
                "rgnix_defense_response_feedback_total",
                "Response-phase taint feedback triggers (404 scan / 401-403 auth bruteforce)",
                &["route", "reason"]
            ),
            registry,
        }))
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
        let pqc = if crate::tls_policy::is_pqc_group_label(group) {
            "true"
        } else {
            "false"
        };
        let d_idx = match direction {
            "downstream" => 0,
            "upstream" => 1,
            _ => {
                self.tls_handshakes
                    .with_label_values(&[direction, protocol, tls_version, group, pqc])
                    .inc();
                return;
            }
        };
        let p_idx = match protocol {
            "h1" => 0,
            "h2" => 1,
            "h3" => 2,
            _ => {
                self.tls_handshakes
                    .with_label_values(&[direction, protocol, tls_version, group, pqc])
                    .inc();
                return;
            }
        };
        let v_idx = match tls_version {
            "1.3" => 0,
            "1.2" => 1,
            _ => {
                self.tls_handshakes
                    .with_label_values(&[direction, protocol, tls_version, group, pqc])
                    .inc();
                return;
            }
        };
        let g_idx = match group {
            "X25519MLKEM768" => 0,
            "X25519" => 1,
            "SecP256r1MLKEM768" => 2,
            "secp256r1" => 3,
            "other" => 4,
            _ => {
                self.tls_handshakes
                    .with_label_values(&[direction, protocol, tls_version, group, pqc])
                    .inc();
                return;
            }
        };
        let slot = ((d_idx * 3 + p_idx) * 2 + v_idx) * 5 + g_idx;
        let counter = self.tls_handshakes_fast[slot].get_or_init(|| {
            self.tls_handshakes
                .with_label_values(&[direction, protocol, tls_version, group, pqc])
        });
        counter.inc();
    }
    pub fn access(&self, path: PathBuf, line: String) {
        self.files.access(path, line);
    }
    pub(crate) fn allow_plugin_log(&self, namespace: &str) -> bool {
        let mut buckets = self
            .plugin_log_bucket
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if buckets.len() >= 1024 && !buckets.contains_key(namespace) {
            buckets.retain(|_, (last, _)| now.duration_since(*last).as_secs() < 60);
            if buckets.len() >= 1024 {
                return false;
            }
        }
        let (last, tokens) = buckets.entry(namespace.to_owned()).or_insert((now, 100.0));
        let elapsed = now.duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * 100.0).min(200.0);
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
    /// Prune retired route, backend, and namespace labels on snapshot reload so
    /// long-running clusters with churning preview/canary releases never exhaust
    /// the label registry permanently.
    pub(crate) fn prune_labels_for_snapshot(&self, snapshot: &crate::model::RuntimeSnapshot) {
        let mut active_routes: HashSet<&str> = HashSet::new();
        active_routes.insert("_unmatched");
        let mut active_namespaces: HashSet<&str> = HashSet::new();
        for host in &snapshot.hosts {
            for route in &host.routes {
                active_routes.insert(route.id.as_str());
                if let Some(ns) = route.namespace.as_deref() {
                    active_namespaces.insert(ns);
                }
                if let Some(tenant) = route.tenant.as_deref() {
                    active_namespaces.insert(tenant.name.as_str());
                }
            }
        }
        let mut active_backends: HashSet<&str> =
            snapshot.backends.keys().map(String::as_str).collect();
        active_backends.insert("-");

        let _guard = self.labels_write.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.labels.load();
        if current.total == 0 {
            return;
        }
        let mut next = (**current).clone();
        if let Some(routes) = next.by_kind.get_mut("route") {
            routes.retain(|v| active_routes.contains(v.as_str()));
        }
        if let Some(backends) = next.by_kind.get_mut("backend") {
            backends.retain(|v| active_backends.contains(v.as_str()));
        }
        if let Some(namespaces) = next.by_kind.get_mut("namespace") {
            namespaces.retain(|v| active_namespaces.contains(v.as_str()));
        }
        next.total = next.by_kind.values().map(HashSet::len).sum();
        if next.total != current.total {
            self.labels.store(Arc::new(next));
        }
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
        if self
            .labels
            .load()
            .by_kind
            .get(kind)
            .is_some_and(|labels| labels.contains(value))
        {
            return value;
        }
        self.resolve_label_slow(kind, value)
    }
    #[cold]
    fn resolve_label_slow<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        let _guard = self.labels_write.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.labels.load();
        if current
            .by_kind
            .get(kind)
            .is_some_and(|labels| labels.contains(value))
        {
            return value;
        }
        if current.total < self.max_labels {
            let mut next = (**current).clone();
            if next
                .by_kind
                .entry(kind)
                .or_default()
                .insert(value.to_owned())
            {
                next.total += 1;
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_free_label_registry_caps_cardinality_and_supports_concurrent_reads() {
        let telemetry = Telemetry::with_workers(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            4,
        )
        .unwrap();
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
        let telemetry = Telemetry::with_workers_and_label_limit(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            2,
            256,
        )
        .unwrap();
        assert_eq!(telemetry.label_limit(), 256);

        // Simulate 10 reloads of 100 ephemeral preview routes each (1000 cumulative > 256 cap).
        for round in 0..10 {
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
            let mut routes = Vec::new();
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
                    plugin_config: None,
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
            assert!(telemetry.label_count() <= 105);
        }
    }

    #[ignore]
    #[test]
    fn bench_runtime_io_hotpaths() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        // 1. 8-thread concurrent Telemetry::label + sharded defense/backend/histogram hotpath
        let tel = Telemetry::with_workers(
            crate::otlp::Options {
                otlp_logs_endpoint: None,
                otlp_traces_endpoint: None,
                trace_sample_ratio: 0.0,
            },
            8,
        )
        .unwrap();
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
