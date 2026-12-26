use anyhow::Result;
use prometheus::{GaugeVec, Histogram, HistogramVec, IntCounter, IntGaugeVec, Registry};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
pub(crate) struct IoUringMetrics {
    pub(crate) enabled: IntGaugeVec,
    pub(crate) net_enabled: IntGaugeVec,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) submissions: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) completions: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) cancelled: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) errors: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) accepts: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) accept_drops: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) recv_bytes: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) send_bytes: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) send_zc: IntCounter,
    #[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
    pub(crate) buf_ring_enobufs: IntCounter,
}

impl IoUringMetrics {
    pub(crate) fn new(registry: &Registry) -> Result<Arc<Self>> {
        let enabled = prometheus::register_int_gauge_vec_with_registry!(
            "rgnix_io_uring_enabled",
            "Whether io_uring async file I/O is active on data-plane workers (1=enabled, 0=fallback/off)",
            &["reason"],
            registry
        )?;
        let net_enabled = prometheus::register_int_gauge_vec_with_registry!(
            "rgnix_io_uring_net_enabled",
            "Whether io_uring network I/O (multishot accept/recv, provided buf ring, send/send_zc) is active (1=enabled, 0=fallback/off)",
            &["reason"],
            registry
        )?;
        let submissions = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_submissions_total",
            "Total io_uring submission queue entries submitted",
            registry
        )?;
        let completions = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_completions_total",
            "Total io_uring completion queue entries reaped",
            registry
        )?;
        let cancelled = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_cancelled_ops_total",
            "Total in-flight io_uring operations cancelled on Future drop",
            registry
        )?;
        let errors = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_errors_total",
            "Total io_uring operations completing with an OS error",
            registry
        )?;
        let accepts = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_accepts_total",
            "Total TCP connections accepted via io_uring multishot accept",
            registry
        )?;
        let accept_drops = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_accept_drops_total",
            "Total accepted TCP connections closed due to emergency io_uring accept queue overflow",
            registry
        )?;
        let recv_bytes = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_recv_bytes_total",
            "Total bytes received via io_uring network recv/recv_multi",
            registry
        )?;
        let send_bytes = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_send_bytes_total",
            "Total bytes transmitted via io_uring network send/send_zc",
            registry
        )?;
        let send_zc = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_send_zc_total",
            "Total zero-copy send_zc operations submitted on io_uring sockets",
            registry
        )?;
        let buf_ring_enobufs = prometheus::register_int_counter_with_registry!(
            "rgnix_io_uring_buf_ring_enobufs_total",
            "Total times io_uring provided buffer ring was temporarily exhausted (ENOBUFS)",
            registry
        )?;
        Ok(Arc::new(Self {
            enabled,
            net_enabled,
            submissions,
            completions,
            cancelled,
            errors,
            accepts,
            accept_drops,
            recv_bytes,
            send_bytes,
            send_zc,
            buf_ring_enobufs,
        }))
    }

    pub(crate) fn record_probe(
        &self,
        available: bool,
        reason: &str,
        net_available: bool,
        net_reason: &str,
    ) {
        self.enabled.reset();
        self.enabled
            .with_label_values(&[reason])
            .set(i64::from(available));
        self.net_enabled.reset();
        self.net_enabled
            .with_label_values(&[net_reason])
            .set(i64::from(net_available));
    }
}

pub struct DataPlane {
    enabled: AtomicBool,
    timeout_ms: AtomicU64,
    origin: Instant,
    workers: Mutex<Vec<Arc<Worker>>>,
    healthy: IntGaugeVec,
    age: GaugeVec,
    wakeup_probe: AtomicBool,
    wakeup_lag: HistogramVec,
    io_uring: Arc<IoUringMetrics>,
}

pub(crate) struct Worker {
    name: String,
    origin: Instant,
    heartbeat: AtomicU64,
    wakeup_lag: Option<Histogram>,
}

const PROBE_INTERVAL: Duration = Duration::from_millis(1);

pub(crate) struct WakeupProbe {
    stopped: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for WakeupProbe {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
    }
}

impl DataPlane {
    pub fn new(registry: &Registry) -> Result<Arc<Self>> {
        let healthy = prometheus::register_int_gauge_vec_with_registry!(
            "rgnix_runtime_service_healthy",
            "Native runtime service reactor heartbeat is fresh",
            &["service"],
            registry
        )?;
        let age = prometheus::register_gauge_vec_with_registry!(
            "rgnix_runtime_service_heartbeat_age_seconds",
            "Age of the native runtime service reactor heartbeat",
            &["service"],
            registry
        )?;
        let wakeup_lag = prometheus::register_histogram_vec_with_registry!(
            "rgnix_runtime_wakeup_lag_seconds",
            "Diagnostic wakeup delay after a scheduled deadline; reference uses an independent thread",
            &["service"],
            vec![
                0.00025, 0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.25, 1.0
            ],
            registry
        )?;
        let io_uring = IoUringMetrics::new(registry)?;
        Ok(Arc::new(Self {
            enabled: AtomicBool::new(false),
            timeout_ms: AtomicU64::new(5000),
            origin: Instant::now(),
            workers: Mutex::new(Vec::new()),
            healthy,
            age,
            wakeup_probe: AtomicBool::new(false),
            wakeup_lag,
            io_uring,
        }))
    }
    pub(crate) fn io_uring_metrics(&self) -> Arc<IoUringMetrics> {
        self.io_uring.clone()
    }
    pub(crate) fn record_io_uring_probe(
        &self,
        available: bool,
        reason: &str,
        net_available: bool,
        net_reason: &str,
    ) {
        self.io_uring
            .record_probe(available, reason, net_available, net_reason);
    }
    pub(crate) fn enable(&self, timeout: Duration, probe: bool) -> Result<Option<WakeupProbe>> {
        self.timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
        self.enabled.store(true, Ordering::Release);
        self.wakeup_probe.store(probe, Ordering::Relaxed);
        if !probe {
            return Ok(None);
        }
        let metric = self.wakeup_lag.with_label_values(&["reference"]);
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let thread = std::thread::Builder::new()
            .name("rgnix-wakeup-reference".into())
            .spawn(move || {
                let mut deadline = Instant::now() + PROBE_INTERVAL;
                while !stop.load(Ordering::Acquire) {
                    std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let now = Instant::now();
                    if now < deadline {
                        continue;
                    }
                    metric.observe(now.saturating_duration_since(deadline).as_secs_f64());
                    deadline = now + PROBE_INTERVAL;
                }
            })?;
        Ok(Some(WakeupProbe {
            stopped,
            thread: Some(thread),
        }))
    }
    pub(crate) fn register(&self, name: String) -> Arc<Worker> {
        let wakeup_lag = self
            .wakeup_probe
            .load(Ordering::Relaxed)
            .then(|| self.wakeup_lag.with_label_values(&[&name]));
        let worker = Arc::new(Worker {
            name,
            origin: self.origin,
            heartbeat: AtomicU64::new(0),
            wakeup_lag,
        });
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(worker.clone());
        worker
    }
    pub fn healthy(&self) -> bool {
        if !self.enabled.load(Ordering::Acquire) {
            return true;
        }
        let now = self.origin.elapsed().as_millis() as u64 + 1;
        let timeout = self.timeout_ms.load(Ordering::Relaxed);
        let workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        !workers.is_empty()
            && workers.iter().all(|w| {
                let last = w.heartbeat.load(Ordering::Acquire);
                last != 0 && now.saturating_sub(last) <= timeout
            })
    }
    pub fn update_metrics(&self) {
        let now = self.origin.elapsed().as_millis() as u64 + 1;
        let timeout = self.timeout_ms.load(Ordering::Relaxed);
        for worker in self
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            let last = worker.heartbeat.load(Ordering::Acquire);
            let age = now.saturating_sub(last);
            self.age
                .with_label_values(&[&worker.name])
                .set(age as f64 / 1000.);
            self.healthy
                .with_label_values(&[&worker.name])
                .set(i64::from(last != 0 && age <= timeout));
        }
    }
}

impl Worker {
    pub(crate) async fn run(self: Arc<Self>) {
        let period = if self.wakeup_lag.is_some() {
            PROBE_INTERVAL
        } else {
            Duration::from_millis(250)
        };
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let deadline = interval.tick().await;
            let now = Instant::now();
            self.heartbeat.store(
                now.saturating_duration_since(self.origin).as_millis() as u64 + 1,
                Ordering::Release,
            );
            if let Some(metric) = &self.wakeup_lag {
                metric.observe(
                    now.saturating_duration_since(deadline.into_std())
                        .as_secs_f64(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reactor_stall_is_observed_while_reference_keeps_running_and_stops_on_drop() {
        let data = DataPlane::new(&Registry::new()).unwrap();
        let reference = data.enable(Duration::from_secs(5), true).unwrap().unwrap();
        let worker = data.register("blocked-test".into());
        let reactor = worker.wakeup_lag.clone().unwrap();
        let independent = data.wakeup_lag.with_label_values(&["reference"]);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                let task = tokio::spawn(worker.run());
                tokio::time::sleep(Duration::from_millis(5)).await;
                let before = independent.get_sample_count();
                let blocked = Instant::now();
                std::thread::sleep(Duration::from_millis(30));
                while independent.get_sample_count() == before
                    && blocked.elapsed() < Duration::from_secs(1)
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                assert!(independent.get_sample_count() > before);
                tokio::time::sleep(Duration::from_millis(3)).await;
                assert!(reactor.get_sample_sum() >= 0.02);
                task.abort();
            });
        drop(reference);
        let count = independent.get_sample_count();
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(independent.get_sample_count(), count);
    }
}
