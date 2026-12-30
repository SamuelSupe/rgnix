use anyhow::Result;
use prometheus::{IntGauge, Registry};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

crate::telemetry::define_metrics! {
    pub struct Controller(r, _w) {
        metrics {
            pub watch_events: counter_vec("rgnix_ingress_watch_events_total", "Successful Kubernetes watch events", &["kind", "event"]),
            pub watch_errors: counter_vec("rgnix_ingress_watch_errors_total", "Kubernetes watch errors", &["kind"]),
            pub watch_last_event: gauge_vec("rgnix_ingress_watch_last_event_timestamp_seconds", "Most recent successful watch event, not a liveness heartbeat", &["kind"]),
            pub resources: gauge_vec("rgnix_ingress_cached_resources", "Resources in watch caches before dependency filtering", &["kind"]),
            pub selected: gauge("rgnix_ingress_selected_resources", "Ingress resources selected by the active class"),
            pub lease_results: counter_vec("rgnix_ingress_lease_attempts_total", "Lease acquisition and renewal attempts", &["result"]),
            pub gateway_target_generation: gauge("rgnix_gateway_target_generation", "Latest Kubernetes metadata.generation observed for the bound Gateway"),
            pub gateway_acknowledged_generation: gauge("rgnix_gateway_acknowledged_generation", "Latest Gateway metadata.generation published to the active data plane"),
            pub watch_unhealthy_seconds: gauge_vec("rgnix_control_watch_unhealthy_seconds", "Continuous seconds a Kubernetes watch stream has been unhealthy", &["kind"]),
            pub config_fresh: gauge("rgnix_config_fresh", "1 when critical Kubernetes watch streams are synchronized and healthy, 0 when stale/degraded"),
            pub stale_policy_rejections: counter("rgnix_stale_policy_rejections_total", "Requests rejected fail-closed because a SecurityPolicy exceeded its maxStaleSeconds freshness contract"),
            streams: gauge_vec("rgnix_ingress_watch_streams", "Watch streams grouped by kind and state", &["kind", "state"]),
        }
        extra {
            pub leader_until: AtomicI64 = AtomicI64::new(0),
            security_unhealthy_since: AtomicI64 = AtomicI64::new(0),
            manual_security_unhealthy_since: AtomicI64 = AtomicI64::new(0),
            security_unhealthy_watches: std::sync::Mutex<std::collections::HashMap<u64, i64>> =
                std::sync::Mutex::new(std::collections::HashMap::new()),
            next_watch_id: AtomicUsize = AtomicUsize::new(1),
            critical_unhealthy_count: AtomicUsize = AtomicUsize::new(0),
            critical_unsynced_count: AtomicUsize = AtomicUsize::new(0),
        }
    }
}

fn is_security_kind(kind: &str) -> bool {
    matches!(kind, "SecurityPolicy" | "Secret" | "Gateway")
}

fn is_critical_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Gateway"
            | "HTTPRoute"
            | "GRPCRoute"
            | "RoutePolicy"
            | "SecurityPolicy"
            | "Secret"
            | "Ingress"
    )
}

impl Controller {
    pub fn new(registry: &Registry) -> Result<Self> {
        let ctrl = Self::register_metrics(registry, 1)?;
        ctrl.config_fresh.set(1);
        Ok(ctrl)
    }

    pub fn watch(&self, kind: &str) -> Watch<'_> {
        let total = self.streams.with_label_values(&[kind, "configured"]);
        total.inc();
        let critical = is_critical_kind(kind);
        let security = is_security_kind(kind);
        if critical {
            self.critical_unsynced_count.fetch_add(1, Ordering::AcqRel);
            self.config_fresh.set(0);
        }
        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed) as u64;
        Watch {
            controller: self,
            id: watch_id,
            kind: kind.to_owned(),
            total,
            synced: self.streams.with_label_values(&[kind, "synchronized"]),
            healthy: self.streams.with_label_values(&[kind, "healthy"]),
            unhealthy_secs: self.watch_unhealthy_seconds.with_label_values(&[kind]),
            is_synced: false,
            is_healthy: false,
            has_reported: false,
            unhealthy_since: None,
            critical,
            security,
        }
    }

    pub fn record_gateway_generations(&self, target: i64, acknowledged: i64) {
        self.gateway_target_generation.set(target);
        self.gateway_acknowledged_generation.set(acknowledged);
    }

    pub fn refresh_freshness(&self) {
        let fresh = self.critical_unhealthy_count.load(Ordering::Acquire) == 0
            && self.critical_unsynced_count.load(Ordering::Acquire) == 0
            && self.security_unhealthy_since.load(Ordering::Acquire) == 0;
        self.config_fresh.set(i64::from(fresh));
    }

    #[inline]
    pub fn security_stale_seconds(&self, now_unix: i64) -> u64 {
        let since = self.security_unhealthy_since.load(Ordering::Acquire);
        if since <= 0 {
            0
        } else {
            now_unix.saturating_sub(since).max(0) as u64
        }
    }

    fn publish_security_unhealthy_since_locked(
        &self,
        watches: &std::collections::HashMap<u64, i64>,
    ) {
        let manual = self.manual_security_unhealthy_since.load(Ordering::Acquire);
        let earliest = watches.values().copied().min().unwrap_or(0);
        let combined = match (earliest > 0, manual > 0) {
            (true, true) => earliest.min(manual),
            (true, false) => earliest,
            (false, true) => manual,
            (false, false) => 0,
        };
        self.security_unhealthy_since
            .store(combined, Ordering::Release);
    }

    fn set_security_watch_unhealthy(&self, watch_id: u64, unhealthy_since: Option<i64>) {
        let mut watches = self
            .security_unhealthy_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match unhealthy_since {
            Some(since) => {
                watches.entry(watch_id).or_insert(since.max(1));
            }
            None => {
                watches.remove(&watch_id);
            }
        }
        self.publish_security_unhealthy_since_locked(&watches);
    }

    pub fn mark_security_unhealthy_at(&self, since_unix: i64) {
        let watches = self
            .security_unhealthy_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.manual_security_unhealthy_since
            .store(since_unix.max(1), Ordering::Release);
        self.publish_security_unhealthy_since_locked(&watches);
        self.config_fresh.set(0);
    }

    pub fn mark_security_healthy(&self) {
        let watches = self
            .security_unhealthy_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.manual_security_unhealthy_since
            .store(0, Ordering::Release);
        self.publish_security_unhealthy_since_locked(&watches);
        drop(watches);
        self.refresh_freshness();
    }

    pub fn freshness_diagnostic(&self) -> serde_json::Value {
        let now = now_unix_secs();
        serde_json::json!({
            "target_generation": self.gateway_target_generation.get(),
            "acknowledged_generation": self.gateway_acknowledged_generation.get(),
            "config_fresh": self.config_fresh.get() == 1,
            "security_stale_seconds": self.security_stale_seconds(now),
            "stale_policy_rejections": self.stale_policy_rejections.get(),
        })
    }
}

pub struct Watch<'a> {
    controller: &'a Controller,
    id: u64,
    kind: String,
    total: IntGauge,
    synced: IntGauge,
    healthy: IntGauge,
    unhealthy_secs: IntGauge,
    is_synced: bool,
    is_healthy: bool,
    has_reported: bool,
    unhealthy_since: Option<i64>,
    critical: bool,
    security: bool,
}
impl Watch<'_> {
    pub fn synchronized(&mut self, value: bool) {
        if self.critical && self.is_synced != value {
            if value {
                let _ = self.controller.critical_unsynced_count.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |c| Some(c.saturating_sub(1)),
                );
            } else {
                self.controller
                    .critical_unsynced_count
                    .fetch_add(1, Ordering::AcqRel);
            }
        }
        self.synced
            .add(i64::from(value) - i64::from(self.is_synced));
        self.is_synced = value;
        self.controller.refresh_freshness();
    }

    pub fn healthy(&mut self, value: bool) {
        let was_bad = self.has_reported && !self.is_healthy;
        self.has_reported = true;
        self.healthy
            .add(i64::from(value) - i64::from(self.is_healthy));
        self.is_healthy = value;
        let now = now_unix_secs();
        if value {
            self.unhealthy_since = None;
            self.unhealthy_secs.set(0);
            if was_bad {
                if self.critical {
                    let _ = self.controller.critical_unhealthy_count.try_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |c| Some(c.saturating_sub(1)),
                    );
                }
                if self.security {
                    self.controller.set_security_watch_unhealthy(self.id, None);
                }
            }
        } else {
            let since = *self.unhealthy_since.get_or_insert(now);
            self.unhealthy_secs.set(now.saturating_sub(since).max(0));
            if !was_bad {
                if self.critical {
                    self.controller
                        .critical_unhealthy_count
                        .fetch_add(1, Ordering::AcqRel);
                }
                if self.security {
                    self.controller
                        .set_security_watch_unhealthy(self.id, Some(since));
                }
            }
        }
        let _ = &self.kind;
        self.controller.refresh_freshness();
    }

    pub fn tick_unhealthy_age(&self) {
        if let Some(since) = self.unhealthy_since {
            self.unhealthy_secs
                .set(now_unix_secs().saturating_sub(since).max(0));
        }
    }
}
impl Drop for Watch<'_> {
    fn drop(&mut self) {
        if !self.is_synced && self.critical {
            let _ = self.controller.critical_unsynced_count.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |c| Some(c.saturating_sub(1)),
            );
        }
        if self.has_reported && !self.is_healthy {
            if self.critical {
                let _ = self.controller.critical_unhealthy_count.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |c| Some(c.saturating_sub(1)),
                );
            }
            if self.security {
                self.controller.set_security_watch_unhealthy(self.id, None);
            }
        }
        self.synced.add(-i64::from(self.is_synced));
        self.healthy.add(-i64::from(self.is_healthy));
        self.unhealthy_secs.set(0);
        self.total.dec();
        self.controller.refresh_freshness();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_security_watches_preserve_earliest_unhealthy_timestamp() {
        let reg = Registry::new();
        let ctrl = Controller::new(&reg).unwrap();
        let mut w1 = ctrl.watch("Secret");
        let mut w2 = ctrl.watch("SecurityPolicy");
        w1.synchronized(true);
        w2.synchronized(true);
        w1.healthy(true);
        w2.healthy(true);
        assert_eq!(ctrl.security_unhealthy_since.load(Ordering::Acquire), 0);

        w1.healthy(false);
        let t1 = ctrl.security_unhealthy_since.load(Ordering::Acquire);
        assert!(t1 > 0);
        w2.healthy(false);
        assert!(ctrl.security_unhealthy_since.load(Ordering::Acquire) > 0);

        // Recovering w1 while w2 is still unhealthy must NOT clear security_unhealthy_since.
        w1.healthy(true);
        assert!(
            ctrl.security_unhealthy_since.load(Ordering::Acquire) > 0,
            "remaining unhealthy security watch must keep security_unhealthy_since active"
        );
        assert_eq!(ctrl.config_fresh.get(), 0);

        // Dropping w2 clears the last unhealthy watch and restores freshness.
        drop(w2);
        assert_eq!(ctrl.security_unhealthy_since.load(Ordering::Acquire), 0);
        assert_eq!(ctrl.config_fresh.get(), 1);
    }
}
