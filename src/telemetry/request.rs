use super::Telemetry;
use super::sharded::{Counter as IntCounter, Histogram};
use std::sync::OnceLock;

pub(crate) struct BackendMetrics {
    pub connect: [Histogram; 2],
    pub headers: Histogram,
    pub duration: Histogram,
    results: [IntCounter; 2],
}

impl BackendMetrics {
    pub(crate) fn new(telemetry: &Telemetry, backend: &str) -> Option<Self> {
        // Overflow observations keep the original path so every observation
        // still increments the label overflow counter.
        if telemetry.resolve_label("backend", backend) != backend {
            return None;
        }
        Some(Self {
            connect: ["false", "true"].map(|reused| {
                telemetry
                    .traffic
                    .upstream_connect
                    .with_label_values(&[backend, reused])
            }),
            headers: telemetry
                .traffic
                .upstream_headers
                .with_label_values(&[backend]),
            duration: telemetry
                .traffic
                .upstream_duration
                .with_label_values(&[backend]),
            results: ["ok", "error"].map(|result| {
                telemetry
                    .backend_requests
                    .with_label_values(&[backend, result])
            }),
        })
    }

    #[inline]
    pub(crate) fn completed_at(&self, worker: usize, failed: bool) {
        self.results[usize::from(failed)].inc_at(worker);
    }
}

/// Pre-resolved per-route defense fast-path metrics: avoids per-request label
/// hashing / `ArcSwap` lookups and samples exact `Instant::now()` 1-in-64 while
/// keeping Prometheus `_count`, bucket counts, and `_sum` accurate.
pub(crate) struct DefenseRouteMetrics {
    pub route_hash: u64,
    allow_counter: IntCounter,
}

impl DefenseRouteMetrics {
    pub(crate) fn new(
        telemetry: &Telemetry,
        route_id: &str,
        mode: crate::defense::DefenseMode,
    ) -> Self {
        let rlbl = telemetry.label("route", route_id);
        let allow_counter =
            telemetry
                .defense_evaluations
                .with_label_values(&[rlbl, mode.as_str(), "allow"]);
        Self {
            route_hash: crate::defense::taint::route_hash(route_id),
            allow_counter,
        }
    }

    #[inline]
    pub(crate) fn record_fast_allow(
        &self,
        telemetry: &Telemetry,
        worker: usize,
        elapsed: std::time::Duration,
    ) {
        telemetry
            .defense_eval_duration
            .observe_duration_at(worker, elapsed);
        self.allow_counter.inc_at(worker);
    }
}

#[derive(Clone)]
pub(crate) struct RouteMetrics {
    label: String,
    overflow: bool,
    requests: [OnceLock<IntCounter>; 10],
    grpc: [OnceLock<IntCounter>; 17],
    duration: Histogram,
}

impl RouteMetrics {
    pub(super) fn new(telemetry: &Telemetry, route: &str) -> Self {
        let label = telemetry.resolve_label("route", route);
        Self {
            label: label.into(),
            overflow: label != route,
            requests: Default::default(),
            grpc: Default::default(),
            duration: telemetry.route_duration.with_label_values(&[label]),
        }
    }

    #[inline]
    pub(crate) fn completed_duration_at(
        &self,
        worker: usize,
        telemetry: &Telemetry,
        status: u16,
        elapsed: std::time::Duration,
        grpc: Option<u16>,
    ) {
        if self.overflow {
            telemetry.label_overflow.with_label_values(&["route"]).inc();
        }
        let class = usize::from(status / 100);
        let count = || {
            telemetry
                .route_requests
                .with_label_values(&[&self.label, &format!("{class}xx")])
        };
        if let Some(slot) = self.requests.get(class) {
            slot.get_or_init(count).inc_at(worker);
        } else {
            count().inc_at(worker);
        }
        self.duration.observe_duration_at(worker, elapsed);
        if let Some(code) = grpc {
            let count = || {
                telemetry
                    .grpc_requests
                    .with_label_values(&[&self.label, &code.to_string()])
            };
            if let Some(slot) = self.grpc.get(usize::from(code)) {
                slot.get_or_init(count).inc_at(worker);
            } else {
                count().inc_at(worker);
            }
        }
    }
}

impl Telemetry {
    #[inline]
    pub(crate) fn request_completed_at(&self, worker: usize, status: u16) {
        let count = || self.requests.with_label_values(&[&status.to_string()]);
        if let Some(slot) = self.status_counts.get(usize::from(status)) {
            slot.get_or_init(count).inc_at(worker);
        } else {
            count().inc_at(worker);
        }
    }
}
