use super::rotation::{self, FileSink, Rotation};
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    IntCounter, IntCounterVec, IntGauge, Registry,
    core::{Collector, Desc},
    proto::{self, Metric, MetricFamily, MetricType},
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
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
const TOTAL_CAPACITY: usize = LOG_SHARDS * SHARD_CAPACITY;
const DEFAULT_MAX_OPEN_FILES: usize = 256;
const BG_QUEUE_CAPACITY: usize = 256;
const BG_OVERFLOW_MAX: usize = 1024;

fn configured_max_open_files() -> usize {
    std::env::var("RGNIX_LOG_MAX_OPEN_FILES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(DEFAULT_MAX_OPEN_FILES, |v| v.clamp(16, 65536))
}

struct LruFiles {
    entries: HashMap<PathBuf, (FileSink, u64)>,
    order: BTreeMap<u64, PathBuf>,
    seq: u64,
    max_open: usize,
}

impl LruFiles {
    fn new(max_open: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            seq: 0,
            max_open: max_open.max(1),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn touch_mut(&mut self, path: &PathBuf) -> Option<&mut FileSink> {
        let next = self.next_seq();
        let (sink, old_seq) = self.entries.get_mut(path)?;
        let prev = *old_seq;
        *old_seq = next;
        self.order.remove(&prev);
        self.order.insert(next, path.clone());
        Some(sink)
    }

    fn insert(&mut self, path: PathBuf, file: FileSink) {
        if let Some((_, old_seq)) = self.entries.remove(&path) {
            self.order.remove(&old_seq);
        }
        while self.entries.len() >= self.max_open {
            let Some((&oldest_seq, _)) = self.order.first_key_value() else {
                break;
            };
            if let Some(victim_path) = self.order.remove(&oldest_seq)
                && let Some((mut victim, _)) = self.entries.remove(&victim_path)
            {
                let _ = victim.flush();
            }
        }
        let seq = self.next_seq();
        self.order.insert(seq, path.clone());
        self.entries.insert(path, (file, seq));
    }

    fn remove(&mut self, path: &PathBuf) {
        if let Some((_, seq)) = self.entries.remove(path) {
            self.order.remove(&seq);
        }
    }

    fn get_mut_no_touch(&mut self, path: &PathBuf) -> Option<&mut FileSink> {
        self.entries.get_mut(path).map(|(sink, _)| sink)
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (&PathBuf, &mut FileSink)> {
        self.entries.iter_mut().map(|(p, (sink, _))| (p, sink))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn contains_key(&self, path: &PathBuf) -> bool {
        self.entries.contains_key(path)
    }
}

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
    total_pending: AtomicUsize,
    open: AtomicBool,
    notified: AtomicBool,
    reopen: Arc<AtomicBool>,
    worker_thread: OnceLock<Thread>,
}

impl LogQueue {
    fn new(reopen: Arc<AtomicBool>) -> Self {
        Self {
            shards: std::array::from_fn(|_| LogShard::new()),
            total_pending: AtomicUsize::new(0),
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
            || self.total_pending.load(Ordering::SeqCst) > 0
    }

    fn total_pending(&self) -> usize {
        self.total_pending.load(Ordering::Relaxed)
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
        // Share the 4096-record total queue budget dynamically across active workers
        // while strictly bounding process-wide pending records to <= TOTAL_CAPACITY.
        let mut cur = self.queue.total_pending.load(Ordering::Acquire);
        loop {
            if cur >= TOTAL_CAPACITY {
                self.metrics.drop_record(kind);
                return;
            }
            match self.queue.total_pending.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        let idx = crate::telemetry::sharded::worker_slot() & (LOG_SHARDS - 1);
        let shard = &self.queue.shards[idx];
        {
            let mut q = shard.queue.lock().unwrap_or_else(|e| e.into_inner());
            if !self.queue.open.load(Ordering::Acquire) {
                drop(q);
                self.queue.total_pending.fetch_sub(1, Ordering::Release);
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
    let (bg_tx, bg_rx) = mpsc::sync_channel::<(PathBuf, PathBuf, bool, usize)>(BG_QUEUE_CAPACITY);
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
    let mut bg_overflow: VecDeque<(PathBuf, PathBuf, bool, usize)> = VecDeque::new();
    let mut files = LruFiles::new(configured_max_open_files());
    let mut warning = None;
    let mut drained: VecDeque<(PathBuf, String, Kind)> = VecDeque::with_capacity(SHARD_CAPACITY);
    let mut dirty: Vec<PathBuf> = Vec::with_capacity(16);

    let drain_bg_overflow = |bg_overflow: &mut VecDeque<(PathBuf, PathBuf, bool, usize)>| {
        if bg_worker.is_none() {
            return;
        }
        while let Some(job) = bg_overflow.pop_front() {
            match bg_tx.try_send(job) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(job)) => {
                    bg_overflow.push_front(job);
                    break;
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    bg_overflow.clear();
                    break;
                }
            }
        }
    };

    let process_batch = |batch: &mut VecDeque<(PathBuf, String, Kind)>,
                         files: &mut LruFiles,
                         dirty: &mut Vec<PathBuf>,
                         bg_overflow: &mut VecDeque<(PathBuf, PathBuf, bool, usize)>,
                         warning: &mut Option<Instant>,
                         current_policy: &Rotation| {
        dirty.clear();
        for (path, line, kind) in batch.drain(..) {
            let file = match files.touch_mut(&path) {
                Some(file) => file,
                None => match FileSink::open(&path, current_policy) {
                    Ok(file) => {
                        files.insert(path.clone(), file);
                        files.get_mut_no_touch(&path).unwrap()
                    }
                    Err(e) => {
                        report(&metrics, warning, "open", &path, &e);
                        metrics.drop_record(kind);
                        continue;
                    }
                },
            };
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
                    if bg_worker.is_some() {
                        if bg_overflow.is_empty() {
                            match bg_tx.try_send(job) {
                                Ok(()) => {}
                                Err(mpsc::TrySendError::Full(job)) => {
                                    bg_overflow.push_back(job);
                                }
                                Err(mpsc::TrySendError::Disconnected((p, _, _, keep))) => {
                                    if let Err(e) = rotation::prune(&p, keep) {
                                        report(&metrics, warning, "cleanup", &p, &e);
                                    }
                                }
                            }
                        } else if bg_overflow.len() < BG_OVERFLOW_MAX {
                            bg_overflow.push_back(job);
                        } else {
                            report(
                                &metrics,
                                warning,
                                "compress",
                                &path,
                                &std::io::Error::other("background gzip queue overflow"),
                            );
                            if let Err(e) = rotation::prune(&path, current_policy.keep) {
                                report(&metrics, warning, "cleanup", &path, &e);
                            }
                        }
                    } else if let Err(e) = rotation::prune(&path, current_policy.keep) {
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
            if let Some(file) = files.get_mut_no_touch(&path)
                && let Err(e) = file.flush()
            {
                report(&metrics, warning, "write", &path, &e);
                files.remove(&path);
            }
        }
    };

    loop {
        drain_bg_overflow(&mut bg_overflow);
        if queue.reopen.swap(false, Ordering::AcqRel) {
            let current_policy = policy.load();
            for (path, file) in files.iter_mut() {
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
                &mut bg_overflow,
                &mut warning,
                &current_policy,
            );
            shard.pending.fetch_sub(count, Ordering::Release);
            queue.total_pending.fetch_sub(count, Ordering::Release);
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
                        &mut bg_overflow,
                        &mut warning,
                        &current_policy,
                    );
                    shard.pending.fetch_sub(count, Ordering::Release);
                    queue.total_pending.fetch_sub(count, Ordering::Release);
                }
            }
            break;
        }
        queue.notified.store(false, Ordering::SeqCst);
        if !queue.has_work() {
            std::thread::park_timeout(Duration::from_millis(50));
        }
    }
    if bg_worker.is_some() {
        while let Some(job) = bg_overflow.pop_front() {
            if bg_tx.send(job).is_err() {
                break;
            }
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

    #[test]
    fn lru_fd_cache_evicts_only_oldest_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let policy = Rotation::default();
        let mut cache = LruFiles::new(3);
        let p0 = dir.path().join("v0.log");
        let p1 = dir.path().join("v1.log");
        let p2 = dir.path().join("v2.log");
        let p3 = dir.path().join("v3.log");
        cache.insert(p0.clone(), FileSink::open(&p0, &policy).unwrap());
        cache.insert(p1.clone(), FileSink::open(&p1, &policy).unwrap());
        cache.insert(p2.clone(), FileSink::open(&p2, &policy).unwrap());
        // Touch p0 so p1 becomes the LRU entry.
        assert!(cache.touch_mut(&p0).is_some());
        cache.insert(p3.clone(), FileSink::open(&p3, &policy).unwrap());
        assert_eq!(cache.len(), 3);
        assert!(cache.contains_key(&p0), "hot file p0 must stay cached");
        assert!(!cache.contains_key(&p1), "LRU file p1 must be evicted");
        assert!(cache.contains_key(&p2));
        assert!(cache.contains_key(&p3));
    }

    #[test]
    fn single_active_worker_uses_shared_4096_queue_capacity_without_512_cliff() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("shared.fifo");
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let _keepalive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        let registry = Registry::new();
        let dropped = IntCounter::new("test_shared_cap_dropped", "dropped").unwrap();
        let logs = FileLogs::start(&registry, dropped.clone()).unwrap();

        // Register a single worker slot and burst 2000 records (> old 512 per-shard cap).
        crate::telemetry::sharded::register_worker(0);
        let big = "y".repeat(4096);
        for _ in 0..2000 {
            logs.access(fifo.clone(), big.clone());
        }
        assert_eq!(
            dropped.get(),
            0,
            "single active worker must burst past 512 using shared 4096 queue budget"
        );
        assert!(logs.queue.total_pending() <= TOTAL_CAPACITY);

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
