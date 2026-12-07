mod controller;
mod data_plane;
mod request;
mod runtime;
pub mod sharded;
pub(crate) use request::BackendMetrics;
pub(crate) use request::RouteMetrics;
pub(crate) mod traffic;
use anyhow::Result;
use prometheus::{
    Encoder, Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec, Registry,
    TextEncoder,
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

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
    labels: std::sync::RwLock<
        std::collections::BTreeMap<&'static str, std::collections::BTreeSet<String>>,
    >,
    pub healthy: AtomicBool,
    pub ready: AtomicBool,
    pub(crate) listeners_ready: AtomicBool,
    pub draining: IntGauge,
    pub registry: Registry,
    pub requests: sharded::CounterVec,
    pub duration: sharded::Histogram,
    pub plugin_errors: IntCounter,
    pub plugin_calls: sharded::Counter,
    pub plugin_duration: Histogram,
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
    pub certificate_expiry: IntGaugeVec,
    pub certificate_valid: IntGaugeVec,
    pub control_reloads: IntCounter,
    pub control_reload_errors: IntCounter,
    pub tls_handshakes: IntCounterVec,
    tls_handshakes_fast: [std::sync::OnceLock<IntCounter>; 60],
    pub tls_pqc_capable: IntGaugeVec,
}
impl Telemetry {
    pub fn with_workers(otlp: crate::otlp::Options, workers: usize) -> Result<Arc<Self>> {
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
        let dropped_logs = register_int_counter_with_registry!(
            "rgnix_access_logs_dropped_total",
            "Access records dropped by queue overflow or file I/O failure",
            registry
        )?;
        let files = crate::logging::FileLogs::start(&registry, dropped_logs.clone())?;
        let tls_handshakes = register_int_counter_vec_with_registry!(
            "rgnix_tls_handshakes_total",
            "Completed TLS handshakes by direction, protocol, TLS version, key exchange group, and PQC status",
            &["direction", "protocol", "tls_version", "kx_group", "pqc"],
            registry
        )?;
        let tls_pqc_capable = register_int_gauge_vec_with_registry!(
            "rgnix_tls_pqc_capable",
            "Whether runtime TLS engines support ML-KEM hybrid PQC key exchange",
            &["engine"],
            registry
        )?;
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
            label_overflow: register_int_counter_vec_with_registry!(
                "rgnix_metric_label_overflow_total",
                "Metric observations assigned to the overflow label",
                &["kind"],
                registry
            )?,
            certificate_expiry: register_int_gauge_vec_with_registry!(
                "rgnix_certificate_expiry_timestamp_seconds",
                "Certificate expiration time",
                &["listener", "host"],
                registry
            )?,
            certificate_valid: register_int_gauge_vec_with_registry!(
                "rgnix_certificate_valid",
                "Certificate time and hostname validity",
                &["listener", "host"],
                registry
            )?,
            control_reloads: register_int_counter_with_registry!(
                "rgnix_control_reloads_total",
                "Access and tenant policy updates",
                registry
            )?,
            control_reload_errors: register_int_counter_with_registry!(
                "rgnix_control_reload_errors_total",
                "Rejected access and tenant policy updates",
                registry
            )?,
            otlp,
            traces,
            trace_ratio,
            route_requests: reg(sharded::CounterVec::new(
                Opts::new(
                    "rgnix_route_requests_total",
                    "Completed requests by configured route",
                ),
                &["route", "status_class"],
                workers,
            )?)?,
            grpc_requests: reg(sharded::CounterVec::new(
                Opts::new(
                    "rgnix_grpc_requests_total",
                    "Completed RPCs by route and gRPC status",
                ),
                &["route", "grpc_status"],
                workers,
            )?)?,
            route_duration,
            backend_requests: reg(sharded::CounterVec::new(
                Opts::new(
                    "rgnix_backend_requests_total",
                    "Completed requests by configured backend",
                ),
                &["backend", "result"],
                workers,
            )?)?,
            status_counts: (0..1000).map(|_| std::sync::OnceLock::new()).collect(),
            unmatched: Default::default(),
            labels: Default::default(),
            data_plane,
            healthy: AtomicBool::new(true),
            draining: register_int_gauge_with_registry!(
                "rgnix_draining",
                "Process has begun connection draining",
                registry
            )?,
            ready: AtomicBool::new(false),
            listeners_ready: AtomicBool::new(true),
            requests: reg(sharded::CounterVec::new(
                Opts::new("rgnix_requests_total", "Completed requests"),
                &["status"],
                workers,
            )?)?,
            duration,
            plugin_errors: register_int_counter_with_registry!(
                "rgnix_plugin_errors_total",
                "Plugin traps or invalid actions",
                registry
            )?,
            plugin_calls,
            plugin_duration: register_histogram_with_registry!(
                "rgnix_plugin_seconds",
                "Plugin evaluation duration including request instantiation",
                vec![
                    0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.001, 0.01, 0.1
                ],
                registry
            )?,
            plugin_logs_dropped: register_int_counter_with_registry!(
                "rgnix_plugin_logs_dropped_total",
                "Plugin logs dropped by request cap or tenant rate limit",
                registry
            )?,
            plugin_metrics: register_int_counter_vec_with_registry!(
                "rgnix_plugin_metric_total",
                "Allowlisted custom counter metrics incremented by Wasm plugins",
                &["name"],
                registry
            )?,
            plugin_log_bucket: std::sync::Mutex::new(std::collections::HashMap::new()),
            upstream_errors: register_int_counter_with_registry!(
                "rgnix_upstream_errors_total",
                "Upstream errors",
                registry
            )?,
            reload_errors: register_int_counter_with_registry!(
                "rgnix_reload_errors_total",
                "Rejected configuration updates",
                registry
            )?,
            reloads: register_int_counter_with_registry!(
                "rgnix_reloads_total",
                "Published configuration updates",
                registry
            )?,
            version: register_int_gauge_with_registry!(
                "rgnix_config_version",
                "Current configuration version",
                registry
            )?,
            dropped_logs,
            config_degraded: register_int_gauge_with_registry!(
                "rgnix_config_diagnostics",
                "Current configuration diagnostics",
                registry
            )?,
            checkpoint_healthy: register_int_gauge_with_registry!(
                "rgnix_checkpoint_healthy",
                "Last checkpoint persistence succeeded",
                registry
            )?,
            checkpoint_errors: register_int_counter_with_registry!(
                "rgnix_checkpoint_errors_total",
                "Checkpoint persistence failures",
                registry
            )?,
            report_errors: register_int_counter_with_registry!(
                "rgnix_report_errors_total",
                "Kubernetes reporting failures or timeouts",
                registry
            )?,
            config_info: register_int_gauge_vec_with_registry!(
                "rgnix_config_info",
                "Active configuration fingerprint",
                &["sha256"],
                registry
            )?,
            rejected: register_int_counter_vec_with_registry!(
                "rgnix_rejected_requests_total",
                "Requests rejected by process resource budgets",
                &["budget"],
                registry
            )?,
            upstream_ejections: register_int_counter_with_registry!(
                "rgnix_upstream_ejections_total",
                "Endpoints excluded after repeated transport failures",
                registry
            )?,
            rollbacks: register_int_counter_with_registry!(
                "rgnix_traffic_rollbacks_total",
                "Automatic traffic rollbacks",
                registry
            )?,
            mirror_results: register_int_counter_vec_with_registry!(
                "rgnix_mirror_requests_total",
                "Mirror outcomes",
                &["result"],
                registry
            )?,
            tenant_rejected: register_int_counter_vec_with_registry!(
                "rgnix_namespace_rejections_total",
                "Requests rejected by namespace budgets",
                &["namespace", "resource"],
                registry
            )?,
            files,
            tls_handshakes,
            tls_handshakes_fast: std::array::from_fn(|_| std::sync::OnceLock::new()),
            tls_pqc_capable,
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
    pub(crate) fn label<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        let label = self.resolve_label(kind, value);
        if label != value {
            self.label_overflow.with_label_values(&[kind]).inc();
        }
        label
    }
    fn resolve_label<'a>(&self, kind: &'static str, value: &'a str) -> &'a str {
        if self
            .labels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(kind)
            .is_some_and(|labels| labels.contains(value))
        {
            return value;
        }
        let mut labels = self.labels.write().unwrap_or_else(|e| e.into_inner());
        if labels
            .get(kind)
            .is_some_and(|labels| labels.contains(value))
            || labels.values().map(|values| values.len()).sum::<usize>() < 2048
        {
            labels.entry(kind).or_default().insert(value.to_owned());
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
        if !self.data_plane.healthy() {
            return false;
        }
        true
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
