use super::rotation::{self, FileSink, Rotation};
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    IntCounter, IntGauge, Registry,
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
const DEFAULT_TOTAL_CAPACITY: usize = LOG_SHARDS * SHARD_CAPACITY;
#[cfg(test)]
const TOTAL_CAPACITY: usize = DEFAULT_TOTAL_CAPACITY;
const DEFAULT_MAX_OPEN_FILES: usize = 256;
const BG_QUEUE_CAPACITY: usize = 256;
const BG_OVERFLOW_MAX: usize = 1024;

fn configured_queue_capacity() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_LOG_QUEUE_CAPACITY",
            DEFAULT_TOTAL_CAPACITY,
            512,
            262_144,
        )
    })
}

fn configured_shutdown_timeout() -> Duration {
    Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_LOG_SHUTDOWN_TIMEOUT_SECS",
        5u64,
        1,
        120,
    ))
}

fn configured_max_open_files() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_LOG_MAX_OPEN_FILES",
        DEFAULT_MAX_OPEN_FILES,
        16,
        65536,
    )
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
        if self.seq == u64::MAX {
            self.compact_sequences();
        }
        self.seq += 1;
        self.seq
    }

    #[cold]
    fn compact_sequences(&mut self) {
        let old = std::mem::take(&mut self.order);
        let mut next = 0u64;
        for (_, path) in old {
            next += 1;
            if let Some((_, seq)) = self.entries.get_mut(&path) {
                *seq = next;
                self.order.insert(next, path);
            }
        }
        self.seq = next;
    }

    fn touch_mut(&mut self, path: &PathBuf) -> Option<&mut FileSink> {
        let latest = self.seq;
        // Fast path: hot single-file or consecutive burst already at MRU position —
        // zero BTreeMap ops and zero PathBuf allocation!
        if self
            .entries
            .get(path)
            .is_some_and(|(_, seq)| *seq == latest)
        {
            return self.entries.get_mut(path).map(|(sink, _)| sink);
        }
        let next = self.next_seq();
        let (sink, old_seq) = self.entries.get_mut(path)?;
        let prev = *old_seq;
        *old_seq = next;
        let owned = self.order.remove(&prev).unwrap_or_else(|| path.clone());
        self.order.insert(next, owned);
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

#[repr(align(128))]
struct PaddedAtomicUsize(AtomicUsize);

#[repr(align(128))]
struct PaddedAtomicBool(AtomicBool);

struct LogQueue {
    shards: [LogShard; LOG_SHARDS],
    total_pending: PaddedAtomicUsize,
    notified: PaddedAtomicBool,
    open: AtomicBool,
    reopen: Arc<AtomicBool>,
    worker_thread: OnceLock<Thread>,
}

impl LogQueue {
    fn new(reopen: Arc<AtomicBool>) -> Self {
        Self {
            shards: std::array::from_fn(|_| LogShard::new()),
            total_pending: PaddedAtomicUsize(AtomicUsize::new(0)),
            notified: PaddedAtomicBool(AtomicBool::new(false)),
            open: AtomicBool::new(true),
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
            || self.total_pending.0.load(Ordering::SeqCst) > 0
    }

    fn total_pending(&self) -> usize {
        self.total_pending.0.load(Ordering::Relaxed)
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

crate::telemetry::define_metrics! {
    #[derive(Clone)]
    struct Metrics(r, _w, access_dropped: IntCounter) {
        metrics {
            error_dropped: counter("rgnix_error_logs_dropped_total", "Error records dropped by queue overflow or file I/O failure"),
            io_errors: counter_vec("rgnix_log_io_errors_total", "Local log filesystem failures", &["operation"]),
            rotations: counter("rgnix_log_rotations_total", "Successful local log file rotations"),
            reopens: counter("rgnix_log_reopens_total", "Successful local log file reopen operations"),
            shutdown_pending: counter("rgnix_file_logs_shutdown_pending_total", "Records still pending when the file log shutdown deadline expired"),
        }
        extra {
            access_dropped: IntCounter = access_dropped,
        }
    }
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
        let pending_proto = IntGauge::new(
            "rgnix_file_logs_pending",
            "Local log records queued or being written",
        )?;
        let pending_desc = pending_proto.desc().into_iter().next().unwrap().clone();
        let metrics = Metrics::register_metrics(registry, 1, access_dropped)?;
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
        self.queue.notified.0.store(true, Ordering::SeqCst);
        self.queue.wake();
    }

    #[inline]
    pub(super) fn write(&self, path: PathBuf, line: String, kind: Kind) {
        if !self.queue.open.load(Ordering::Acquire) {
            self.metrics.drop_record(kind);
            return;
        }
        // Share the configured total queue budget dynamically across active workers
        // while strictly bounding process-wide pending records to <= configured_queue_capacity().
        let total_capacity = configured_queue_capacity();
        let mut cur = self.queue.total_pending.0.load(Ordering::Acquire);
        loop {
            if cur >= total_capacity {
                self.metrics.drop_record(kind);
                return;
            }
            match self.queue.total_pending.0.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::SeqCst,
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
                self.queue.total_pending.0.fetch_sub(1, Ordering::Release);
                self.metrics.drop_record(kind);
                return;
            }
            q.push_back((path, line, kind));
            shard.pending.fetch_add(1, Ordering::SeqCst);
        }
        // Read-first SeqCst Dekker check: keeps `notified` in shared L1 cache under load
        // instead of bouncing exclusive ownership across worker cores on every log line.
        if !self.queue.notified.0.load(Ordering::SeqCst)
            && !self.queue.notified.0.swap(true, Ordering::SeqCst)
        {
            self.queue.wake();
        }
    }

    #[inline]
    pub fn access(&self, path: PathBuf, line: String) {
        self.write(path, line, Kind::Access);
    }

    pub fn shutdown(&self) {
        self.queue.open.store(false, Ordering::SeqCst);
        self.queue.notified.0.store(true, Ordering::SeqCst);
        self.queue.wake();
        if let Some((done, worker)) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if done.recv_timeout(configured_shutdown_timeout()).is_ok() {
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
                    let prune_now = |p: &PathBuf, keep: usize, warning: &mut Option<Instant>| {
                        if let Err(e) = rotation::prune(p, keep) {
                            report(&metrics, warning, "cleanup", p, &e);
                        }
                    };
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
                                Err(mpsc::TrySendError::Full(job)) => bg_overflow.push_back(job),
                                Err(mpsc::TrySendError::Disconnected((p, _, _, keep))) => {
                                    prune_now(&p, keep, warning);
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
                            prune_now(&path, current_policy.keep, warning);
                        }
                    } else {
                        prune_now(&path, current_policy.keep, warning);
                    }
                }
                Ok(None) => {}
                Err(e) => report(&metrics, warning, "rotate", &path, &e),
            }
            if let Err(e) = file.write(&line) {
                report(&metrics, warning, "write", &path, &e);
                metrics.drop_record(kind);
                files.remove(&path);
            } else if dirty.last() != Some(&path) && !dirty.contains(&path) {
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
        let mut drain_shard = |shard: &LogShard, current_policy: &Rotation| -> bool {
            drained.clear();
            {
                let mut q = shard.queue.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::swap(&mut *q, &mut drained);
            }
            let count = drained.len();
            if count == 0 {
                return false;
            }
            process_batch(
                &mut drained,
                &mut files,
                &mut dirty,
                &mut bg_overflow,
                &mut warning,
                current_policy,
            );
            shard.pending.fetch_sub(count, Ordering::Release);
            queue.total_pending.0.fetch_sub(count, Ordering::Release);
            true
        };
        let mut any = false;
        for shard in &queue.shards {
            if queue.reopen.load(Ordering::Acquire) {
                any = true;
                break;
            }
            if shard.pending.load(Ordering::Acquire) == 0 {
                continue;
            }
            let current_policy = policy.load();
            any |= drain_shard(shard, &current_policy);
        }
        if any {
            continue;
        }
        if !queue.open.load(Ordering::SeqCst) {
            // Final lock-synchronized drain across all shards so no in-flight producer
            // that observed `open == true` before shutdown can be lost.
            let current_policy = policy.load();
            for shard in &queue.shards {
                drain_shard(shard, &current_policy);
            }
            break;
        }
        queue.notified.0.store(false, Ordering::SeqCst);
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

    fn run_with_blocked_fifo(
        name: &str,
        metric_name: &str,
        body: impl FnOnce(&Arc<FileLogs>, &PathBuf, &IntCounter),
    ) {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join(name);
        let c_fifo = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        // Open O_RDWR so writer open() succeeds without blocking while pipe fills.
        let keepalive = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        let registry = Registry::new();
        let dropped = IntCounter::new(metric_name, "dropped").unwrap();
        let logs = FileLogs::start(&registry, dropped.clone()).unwrap();
        body(&logs, &fifo, &dropped);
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
        drop(keepalive);
        let _ = drainer.join();
    }

    #[test]
    fn sharded_file_logs_strictly_bounds_pending_when_writer_blocked() {
        run_with_blocked_fifo(
            "blocked.fifo",
            "test_fifo_dropped",
            |logs, fifo, dropped| {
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
            },
        );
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
        run_with_blocked_fifo(
            "shared.fifo",
            "test_shared_cap_dropped",
            |logs, fifo, dropped| {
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
            },
        );
    }

    #[test]
    fn prop_lru_files_matches_reference_oracle_and_handles_seq_wrap() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        #[derive(Clone, Debug)]
        enum LruOp {
            Insert(u8),
            Touch(u8),
            Remove(u8),
            GetNoTouch(u8),
            ForceWrap,
        }
        impl Shrink for LruOp {}

        #[derive(Clone, Debug)]
        struct LruCase {
            cap: usize,
            ops: Vec<LruOp>,
        }
        impl Shrink for LruCase {
            fn shrink(&self) -> Vec<Self> {
                if self.ops.len() > 1 {
                    vec![Self {
                        cap: self.cap,
                        ops: self.ops[..self.ops.len() / 2].to_vec(),
                    }]
                } else {
                    Vec::new()
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let policy = Rotation::default();
        let paths: Vec<PathBuf> = (0..8)
            .map(|i| dir.path().join(format!("f{i}.log")))
            .collect();

        forall(
            "lru_files_oracle_and_seq_wrap",
            cases(120),
            |rng: &mut Rng| {
                let cap = rng.range_usize(1, 5);
                let n = rng.range_usize(5, 36);
                let ops = (0..n)
                    .map(|_| match rng.next_usize(10) {
                        0..=3 => LruOp::Insert(rng.next_usize(8) as u8),
                        4..=6 => LruOp::Touch(rng.next_usize(8) as u8),
                        7 => LruOp::Remove(rng.next_usize(8) as u8),
                        8 => LruOp::GetNoTouch(rng.next_usize(8) as u8),
                        _ => LruOp::ForceWrap,
                    })
                    .collect();
                LruCase { cap, ops }
            },
            |case| {
                let mut cache = LruFiles::new(case.cap);
                // Reference LRU: front = oldest, back = newest.
                let mut oracle: Vec<PathBuf> = Vec::new();
                for op in &case.ops {
                    match *op {
                        LruOp::Insert(k) => {
                            let p = paths[k as usize].clone();
                            let sink = FileSink::open(&p, &policy).unwrap();
                            cache.insert(p.clone(), sink);
                            oracle.retain(|x| x != &p);
                            while oracle.len() >= case.cap {
                                oracle.remove(0);
                            }
                            oracle.push(p);
                        }
                        LruOp::Touch(k) => {
                            let p = &paths[k as usize];
                            let got = cache.touch_mut(p).is_some();
                            let pos = oracle.iter().position(|x| x == p);
                            if got != pos.is_some() {
                                return Err(format!("touch presence mismatch for {p:?}"));
                            }
                            if let Some(i) = pos {
                                let item = oracle.remove(i);
                                oracle.push(item);
                            }
                        }
                        LruOp::Remove(k) => {
                            let p = &paths[k as usize];
                            cache.remove(p);
                            oracle.retain(|x| x != p);
                        }
                        LruOp::GetNoTouch(k) => {
                            let p = &paths[k as usize];
                            let got = cache.get_mut_no_touch(p).is_some();
                            let want = oracle.contains(p);
                            if got != want {
                                return Err(format!("get_no_touch mismatch for {p:?}"));
                            }
                        }
                        LruOp::ForceWrap => {
                            // Push seq right up to u64::MAX so the next insert/touch triggers compaction.
                            cache.seq = u64::MAX;
                        }
                    }
                    if cache.len() > case.cap || cache.len() != cache.order.len() {
                        return Err(format!(
                            "cache invariant violated: len={} order={} cap={}",
                            cache.len(),
                            cache.order.len(),
                            case.cap
                        ));
                    }
                    let actual_order: Vec<PathBuf> = cache.order.values().cloned().collect();
                    if actual_order != oracle {
                        return Err(format!(
                            "LRU order mismatch: actual={actual_order:?} oracle={oracle:?}"
                        ));
                    }
                }
                Ok(())
            },
        );
    }

    #[test]
    fn prop_file_logs_shared_4096_bound_and_conservation_under_concurrent_stress() {
        let dir = tempfile::tempdir().unwrap();
        let path_a = dir.path().join("a.log");
        let path_b = dir.path().join("b.log");
        let registry = Registry::new();
        let dropped = IntCounter::new("test_cons_dropped", "dropped").unwrap();
        let logs = FileLogs::start(&registry, dropped.clone()).unwrap();
        let max_seen = AtomicUsize::new(0);
        let done_obs = AtomicBool::new(false);
        let total_submitted = 8 * 400usize;

        std::thread::scope(|s| {
            let observer_logs = logs.clone();
            let max_seen_ref = &max_seen;
            let done_ref = &done_obs;
            let obs = s.spawn(move || {
                while !done_ref.load(Ordering::Acquire) {
                    let cur = observer_logs.queue.total_pending();
                    max_seen_ref.fetch_max(cur, Ordering::Relaxed);
                    assert!(
                        cur <= TOTAL_CAPACITY,
                        "total_pending {cur} exceeded TOTAL_CAPACITY {TOTAL_CAPACITY}"
                    );
                    std::thread::yield_now();
                }
            });
            let mut workers = Vec::with_capacity(8);
            for w in 0..8usize {
                let logs = logs.clone();
                let pa = path_a.clone();
                let pb = path_b.clone();
                workers.push(s.spawn(move || {
                    crate::telemetry::sharded::register_worker(w);
                    for i in 0..400usize {
                        if i == 150 && w == 0 {
                            logs.reopen();
                        }
                        let target = if (i + w) % 3 == 0 {
                            pb.clone()
                        } else {
                            pa.clone()
                        };
                        logs.access(target, format!("w{w}-seq{i}"));
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
            done_ref.store(true, Ordering::Release);
            obs.join().unwrap();
        });
        logs.shutdown();
        assert_eq!(logs.queue.total_pending(), 0);
        assert!(max_seen.load(Ordering::Relaxed) <= TOTAL_CAPACITY);
        let lines_a = std::fs::read_to_string(&path_a)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        let lines_b = std::fs::read_to_string(&path_b)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        assert_eq!(
            lines_a + lines_b + dropped.get() as usize,
            total_submitted,
            "conservation violated: a={lines_a} b={lines_b} dropped={} submitted={total_submitted}",
            dropped.get()
        );
    }
}
