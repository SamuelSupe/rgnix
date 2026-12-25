use super::rotation::{self, FileSink, Rotation};
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    IntCounter, IntCounterVec, IntGauge, Registry,
    core::{Collector, Desc},
    proto::{self, Metric, MetricFamily, MetricType},
};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver},
    },
    thread::{JoinHandle, Thread},
    time::{Duration, Instant},
};

const LOG_SHARDS: usize = 8;
const SHARD_CAPACITY: usize = 512;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Access,
    Error,
}

#[repr(align(128))]
struct LogShard {
    queue: Mutex<VecDeque<(PathBuf, String, Kind)>>,
    pending: AtomicUsize,
}

impl LogShard {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            pending: AtomicUsize::new(0),
        }
    }
}

struct LogQueue {
    shards: [LogShard; LOG_SHARDS],
    open: AtomicBool,
    notified: AtomicBool,
    reopen: Arc<AtomicBool>,
    worker_thread: OnceLock<Thread>,
}

impl LogQueue {
    fn new(reopen: Arc<AtomicBool>) -> Self {
        Self {
            shards: std::array::from_fn(|_| LogShard::new()),
            open: AtomicBool::new(true),
            notified: AtomicBool::new(false),
            reopen,
            worker_thread: OnceLock::new(),
        }
    }

    #[inline]
    fn wake(&self) {
        if let Some(thread) = self.worker_thread.get() {
            thread.unpark();
        }
    }

    #[inline]
    fn has_work(&self) -> bool {
        self.reopen.load(Ordering::SeqCst)
            || !self.open.load(Ordering::SeqCst)
            || self
                .shards
                .iter()
                .any(|s| s.pending.load(Ordering::SeqCst) > 0)
    }

    fn total_pending(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.pending.load(Ordering::Relaxed))
            .sum()
    }
}

struct PendingCollector {
    desc: Desc,
    queue: Arc<LogQueue>,
}

impl Collector for PendingCollector {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::GAUGE);
        let mut gauge = proto::Gauge::default();
        gauge.set_value(self.queue.total_pending() as f64);
        let mut metric = Metric::default();
        metric.set_label(self.desc.const_label_pairs.clone());
        metric.set_gauge(gauge);
        family.set_metric(vec![metric]);
        vec![family]
    }
}

#[derive(Clone)]
struct Metrics {
    access_dropped: IntCounter,
    error_dropped: IntCounter,
    io_errors: IntCounterVec,
    rotations: IntCounter,
    reopens: IntCounter,
    shutdown_pending: IntCounter,
}

impl Metrics {
    fn drop_record(&self, kind: Kind) {
        match kind {
            Kind::Access => &self.access_dropped,
            Kind::Error => &self.error_dropped,
        }
        .inc();
    }
}

pub struct FileLogs {
    queue: Arc<LogQueue>,
    policy: Arc<ArcSwap<Rotation>>,
    metrics: Metrics,
    worker: Mutex<Option<(Receiver<()>, JoinHandle<()>)>>,
    signal: signal_hook::SigId,
}

impl FileLogs {
    pub fn start(registry: &Registry, access_dropped: IntCounter) -> Result<Arc<Self>> {
        let error_dropped = IntCounter::new(
            "rgnix_error_logs_dropped_total",
            "Error records dropped by queue overflow or file I/O failure",
        )?;
        let rotations = IntCounter::new(
            "rgnix_log_rotations_total",
            "Successful local log file rotations",
        )?;
        let reopens = IntCounter::new(
            "rgnix_log_reopens_total",
            "Successful local log file reopen operations",
        )?;
        let io_errors = IntCounterVec::new(
            prometheus::Opts::new("rgnix_log_io_errors_total", "Local log filesystem failures"),
            &["operation"],
        )?;
        let pending_proto = IntGauge::new(
            "rgnix_file_logs_pending",
            "Local log records queued or being written",
        )?;
        let pending_desc = pending_proto.desc().into_iter().next().unwrap().clone();
        let shutdown_pending = IntCounter::new(
            "rgnix_file_logs_shutdown_pending_total",
            "Records still pending when the file log shutdown deadline expired",
        )?;
        registry.register(Box::new(shutdown_pending.clone()))?;
        for counter in [&error_dropped, &rotations, &reopens] {
            registry.register(Box::new(counter.clone()))?;
        }
        registry.register(Box::new(io_errors.clone()))?;
        let metrics = Metrics {
            access_dropped,
            error_dropped,
            io_errors,
            rotations,
            reopens,
            shutdown_pending,
        };
        let worker_metrics = metrics.clone();
        let policy = Arc::new(ArcSwap::from_pointee(Rotation::default()));
        let worker_policy = policy.clone();
        let reopen = Arc::new(AtomicBool::new(false));
        // Register before listeners start so an early USR1 cannot terminate the process.
        let signal = signal_hook::flag::register(signal_hook::consts::SIGUSR1, reopen.clone())?;
        let queue = Arc::new(LogQueue::new(reopen));
        registry.register(Box::new(PendingCollector {
            desc: pending_desc,
            queue: queue.clone(),
        }))?;
        let worker_queue = queue.clone();
        let (done, finished) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("file-logs".into())
            .spawn(move || {
                run(worker_queue, worker_policy, worker_metrics);
                let _ = done.send(());
            })?;
        let _ = queue.worker_thread.set(worker.thread().clone());
        Ok(Arc::new(Self {
            queue,
            policy,
            metrics,
            worker: Mutex::new(Some((finished, worker))),
            signal,
        }))
    }

    pub fn configure(&self, policy: Rotation) {
        self.policy.store(Arc::new(policy));
        self.reopen();
    }

    pub fn reopen(&self) {
        self.queue.reopen.store(true, Ordering::SeqCst);
        self.queue.notified.store(true, Ordering::SeqCst);
        self.queue.wake();
    }

    #[inline]
    pub(super) fn write(&self, path: PathBuf, line: String, kind: Kind) {
        if !self.queue.open.load(Ordering::Acquire) {
            self.metrics.drop_record(kind);
            return;
        }
        let idx = crate::telemetry::sharded::worker_slot() & (LOG_SHARDS - 1);
        let shard = &self.queue.shards[idx];
        {
            let mut q = shard.queue.lock().unwrap_or_else(|e| e.into_inner());
            if !self.queue.open.load(Ordering::Acquire)
                || shard.pending.load(Ordering::Acquire) >= SHARD_CAPACITY
            {
                drop(q);
                self.metrics.drop_record(kind);
                return;
            }
            q.push_back((path, line, kind));
            shard.pending.fetch_add(1, Ordering::SeqCst);
        }
        if !self.queue.notified.swap(true, Ordering::SeqCst) {
            self.queue.wake();
        }
    }

    #[inline]
    pub fn access(&self, path: PathBuf, line: String) {
        self.write(path, line, Kind::Access);
    }

    pub fn shutdown(&self) {
        self.queue.open.store(false, Ordering::SeqCst);
        self.queue.notified.store(true, Ordering::SeqCst);
        self.queue.wake();
        if let Some((done, worker)) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if done.recv_timeout(Duration::from_secs(5)).is_ok() {
                let _ = worker.join();
            } else {
                self.metrics
                    .shutdown_pending
                    .inc_by(self.queue.total_pending() as u64);
            }
        }
        signal_hook::low_level::unregister(self.signal);
    }
}

impl Drop for FileLogs {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(queue: Arc<LogQueue>, policy: Arc<ArcSwap<Rotation>>, metrics: Metrics) {
    // Dedicated bounded background worker for archive gzip compression and pruning so
    // rotating a large log file never stalls the main `file-logs` writer thread across vhosts.
    let (bg_tx, bg_rx) = mpsc::sync_channel::<(PathBuf, PathBuf, bool, usize)>(16);
    let bg_metrics = metrics.clone();
    let bg_worker = std::thread::Builder::new()
        .name("file-logs-bg".into())
        .spawn(move || {
            let mut bg_warning = None;
            while let Ok((path, archive, gzip, keep)) = bg_rx.recv() {
                if gzip && let Err(e) = rotation::compress(&archive) {
                    report(&bg_metrics, &mut bg_warning, "compress", &path, &e);
                }
                if let Err(e) = rotation::prune(&path, keep) {
                    report(&bg_metrics, &mut bg_warning, "cleanup", &path, &e);
                }
            }
        })
        .ok();
    let mut files: HashMap<PathBuf, FileSink> = HashMap::new();
    let mut warning = None;
    let mut drained: VecDeque<(PathBuf, String, Kind)> = VecDeque::with_capacity(SHARD_CAPACITY);
    let mut dirty: Vec<PathBuf> = Vec::with_capacity(16);

    let process_batch = |batch: &mut VecDeque<(PathBuf, String, Kind)>,
                         files: &mut HashMap<PathBuf, FileSink>,
                         dirty: &mut Vec<PathBuf>,
                         warning: &mut Option<Instant>,
                         current_policy: &Rotation| {
        dirty.clear();
        for (path, line, kind) in batch.drain(..) {
            if !files.contains_key(&path) {
                if files.len() >= 128 {
                    for f in files.values_mut() {
                        let _ = f.flush();
                    }
                    files.clear();
                }
                match FileSink::open(&path, current_policy) {
                    Ok(file) => {
                        files.insert(path.clone(), file);
                    }
                    Err(e) => {
                        report(&metrics, warning, "open", &path, &e);
                        metrics.drop_record(kind);
                        continue;
                    }
                }
            }
            let file = files.get_mut(&path).unwrap();
            file.set_policy(current_policy);
            match file.rotate_if_needed(&path, line.len() + 1) {
                Ok(Some(archive)) => {
                    metrics.rotations.inc();
                    let job = (
                        path.clone(),
                        archive,
                        current_policy.gzip,
                        current_policy.keep,
                    );
                    if (bg_worker.is_none() || bg_tx.try_send(job).is_err())
                        && let Err(e) = rotation::prune(&path, current_policy.keep)
                    {
                        report(&metrics, warning, "cleanup", &path, &e);
                    }
                }
                Ok(None) => {}
                Err(e) => report(&metrics, warning, "rotate", &path, &e),
            }
            if let Err(e) = file.write(&line) {
                report(&metrics, warning, "write", &path, &e);
                metrics.drop_record(kind);
                files.remove(&path);
            } else if !dirty.contains(&path) {
                dirty.push(path);
            }
        }
        for path in dirty.drain(..) {
            if let Some(file) = files.get_mut(&path)
                && let Err(e) = file.flush()
            {
                report(&metrics, warning, "write", &path, &e);
                files.remove(&path);
            }
        }
    };

    loop {
        if queue.reopen.swap(false, Ordering::AcqRel) {
            let current_policy = policy.load();
            for (path, file) in &mut files {
                match FileSink::open(path, &current_policy) {
                    Ok(new) => {
                        *file = new;
                        metrics.reopens.inc();
                    }
                    Err(e) => report(&metrics, &mut warning, "reopen", path, &e),
                }
            }
        }
        let mut any = false;
        for shard in &queue.shards {
            if queue.reopen.load(Ordering::Acquire) {
                any = true;
                break;
            }
            if shard.pending.load(Ordering::Acquire) == 0 {
                continue;
            }
            drained.clear();
            {
                let mut q = shard.queue.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::swap(&mut *q, &mut drained);
            }
            let count = drained.len();
            if count == 0 {
                continue;
            }
            any = true;
            let current_policy = policy.load();
            process_batch(
                &mut drained,
                &mut files,
                &mut dirty,
                &mut warning,
                &current_policy,
            );
            shard.pending.fetch_sub(count, Ordering::Release);
        }
        if any {
            continue;
        }
        if !queue.open.load(Ordering::SeqCst) {
            // Final lock-synchronized drain across all shards so no in-flight producer
            // that observed `open == true` before shutdown can be lost.
            let current_policy = policy.load();
            for shard in &queue.shards {
                drained.clear();
                {
                    let mut q = shard.queue.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::swap(&mut *q, &mut drained);
                }
                let count = drained.len();
                if count > 0 {
                    process_batch(
                        &mut drained,
                        &mut files,
                        &mut dirty,
                        &mut warning,
                        &current_policy,
                    );
                    shard.pending.fetch_sub(count, Ordering::Release);
                }
            }
            break;
        }
        queue.notified.store(false, Ordering::SeqCst);
        if !queue.has_work() {
            std::thread::park_timeout(Duration::from_millis(50));
        }
    }
    drop(bg_tx);
    if let Some(handle) = bg_worker {
        let _ = handle.join();
    }
}

fn report(
    metrics: &Metrics,
    warning: &mut Option<Instant>,
    operation: &str,
    path: &std::path::Path,
    error: &std::io::Error,
) {
    metrics.io_errors.with_label_values(&[operation]).inc();
    if warning.is_none_or(|last| last.elapsed() >= Duration::from_secs(5)) {
        // The file worker must never enqueue its own I/O errors back into itself.
        eprintln!("rgnix log {operation} {}: {error}", path.display());
        *warning = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_file_logs_drains_concurrent_workers_without_loss() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let registry = Registry::new();
        let dropped = IntCounter::new("test_dropped", "dropped").unwrap();
        let logs = FileLogs::start(&registry, dropped.clone()).unwrap();
        std::thread::scope(|s| {
            for worker in 0..8 {
                let logs = logs.clone();
                let path = path.clone();
                s.spawn(move || {
                    crate::telemetry::sharded::register_worker(worker);
                    for i in 0..50 {
                        logs.access(path.clone(), format!("w{worker}-{i}"));
                    }
                });
            }
        });
        logs.shutdown();
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 400);
        assert_eq!(dropped.get(), 0);
        assert_eq!(logs.queue.total_pending(), 0);
    }

    #[test]
    fn sharded_file_logs_strictly_bounds_pending_when_writer_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("blocked.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        // Open O_RDWR so writer open() succeeds without blocking, then fill the pipe buffer.
        let _keepalive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        let registry = Registry::new();
        let dropped = IntCounter::new("test_fifo_dropped", "dropped").unwrap();
        let logs = FileLogs::start(&registry, dropped.clone()).unwrap();

        // Flood all 8 shards with large lines so writer blocks on the full FIFO pipe buffer.
        let big = "x".repeat(8192);
        std::thread::scope(|s| {
            for worker in 0..8 {
                let logs = logs.clone();
                let fifo = fifo.clone();
                let big = big.clone();
                s.spawn(move || {
                    crate::telemetry::sharded::register_worker(worker);
                    for _ in 0..800 {
                        logs.access(fifo.clone(), big.clone());
                    }
                });
            }
        });
        assert!(
            logs.queue.total_pending() <= LOG_SHARDS * SHARD_CAPACITY,
            "pending {} exceeded strict bound {}",
            logs.queue.total_pending(),
            LOG_SHARDS * SHARD_CAPACITY
        );
        assert!(
            dropped.get() > 0,
            "overflow must drop when writer is blocked"
        );
        // Open reader before shutdown so worker unblocks and drains cleanly, then close keepalive for EOF.
        let mut drain_file = std::fs::File::open(&fifo).unwrap();
        let drainer = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = [0u8; 65536];
            while let Ok(n) = drain_file.read(&mut buf) {
                if n == 0 {
                    break;
                }
            }
        });
        logs.shutdown();
        drop(_keepalive);
        let _ = drainer.join();
    }
}
