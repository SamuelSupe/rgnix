use anyhow::Result;
use prometheus::{IntGauge, Registry};
use std::sync::atomic::AtomicI64;

crate::telemetry::define_metrics! {
    pub struct Controller(r, _w) {
        metrics {
            pub watch_events: counter_vec("rgnix_ingress_watch_events_total", "Successful Kubernetes watch events", &["kind", "event"]),
            pub watch_errors: counter_vec("rgnix_ingress_watch_errors_total", "Kubernetes watch errors", &["kind"]),
            pub watch_last_event: gauge_vec("rgnix_ingress_watch_last_event_timestamp_seconds", "Most recent successful watch event, not a liveness heartbeat", &["kind"]),
            pub resources: gauge_vec("rgnix_ingress_cached_resources", "Resources in watch caches before dependency filtering", &["kind"]),
            pub selected: gauge("rgnix_ingress_selected_resources", "Ingress resources selected by the active class"),
            pub lease_results: counter_vec("rgnix_ingress_lease_attempts_total", "Lease acquisition and renewal attempts", &["result"]),
            streams: gauge_vec("rgnix_ingress_watch_streams", "Watch streams grouped by kind and state", &["kind", "state"]),
        }
        extra {
            pub leader_until: AtomicI64 = AtomicI64::new(0),
        }
    }
}

impl Controller {
    pub fn new(registry: &Registry) -> Result<Self> {
        Self::register_metrics(registry, 1)
    }
    pub fn watch(&self, kind: &str) -> Watch {
        let total = self.streams.with_label_values(&[kind, "configured"]);
        total.inc();
        Watch {
            total,
            synced: self.streams.with_label_values(&[kind, "synchronized"]),
            healthy: self.streams.with_label_values(&[kind, "healthy"]),
            is_synced: false,
            is_healthy: false,
        }
    }
}

pub struct Watch {
    total: IntGauge,
    synced: IntGauge,
    healthy: IntGauge,
    is_synced: bool,
    is_healthy: bool,
}
impl Watch {
    pub fn synchronized(&mut self, value: bool) {
        self.synced
            .add(i64::from(value) - i64::from(self.is_synced));
        self.is_synced = value;
    }
    pub fn healthy(&mut self, value: bool) {
        self.healthy
            .add(i64::from(value) - i64::from(self.is_healthy));
        self.is_healthy = value;
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.synchronized(false);
        self.healthy(false);
        self.total.dec();
    }
}
