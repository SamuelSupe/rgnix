//! Hot request metrics use separate producer shards without adding public labels.
//! Scrapes merge the cumulative observations; writers never wait for a scrape.
use arc_swap::ArcSwap;
use prometheus::{
    DEFAULT_BUCKETS, HistogramOpts, Opts,
    core::{Collector, Desc},
    proto::{self, Metric, MetricFamily, MetricType},
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    hash::{BuildHasher, Hasher},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SHARD: Cell<usize> = Cell::new(NEXT_SHARD.fetch_add(1, Ordering::Relaxed));
}

/// Native runtimes register stable, disjoint writer slots before starting tasks.
/// Threads outside that host retain the automatic assignment.
pub(crate) fn register_worker(slot: usize) {
    SHARD.with(|shard| shard.set(slot));
}

pub(crate) fn unregister_worker() -> usize {
    SHARD.with(|shard| shard.replace(0))
}

#[inline]
pub(crate) fn worker_slot() -> usize {
    SHARD.with(|s| s.get())
}

/// Cache-line-isolated atomic counter slot; eliminates false sharing across workers.
#[repr(align(128))]
struct CounterShard(AtomicU64);

impl CounterShard {
    #[inline]
    fn new() -> Self {
        Self(AtomicU64::new(0))
    }
}

/// Identity hasher for pre-hashed 64-bit label keys (avoids re-hashing inside HashMap).
#[derive(Clone, Copy, Default)]
struct IdentityBuildHasher;

struct IdentityHasher(u64);

impl Hasher for IdentityHasher {
    #[inline]
    fn write(&mut self, _bytes: &[u8]) {
        unreachable!("IdentityHasher is only used with u64 keys")
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        IdentityHasher(0)
    }
}

/// Seeded direct label-slice hash (zero dynamic dispatch, zero allocation).
#[inline(always)]
fn hash_labels(seed: u64, labels: &[&str]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut h = seed ^ (labels.len() as u64).wrapping_mul(K);
    for &s in labels {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 8 <= bytes.len() {
            let word = u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap());
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
            i += 8;
        }
        let mut tail = 0u64;
        while i < bytes.len() {
            tail = (tail << 8) | u64::from(bytes[i]);
            i += 1;
        }
        h = (h.rotate_left(5) ^ tail ^ ((bytes.len() as u64) << 56)).wrapping_mul(K);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LabelKey {
    One(String),
    Two(String, String),
    Many(Box<[String]>),
}

impl LabelKey {
    fn from_slice(labels: &[&str]) -> Self {
        match labels {
            [a] => Self::One((*a).to_owned()),
            [a, b] => Self::Two((*a).to_owned(), (*b).to_owned()),
            _ => Self::Many(labels.iter().map(|&s| s.to_owned()).collect()),
        }
    }

    #[inline(always)]
    fn matches(&self, labels: &[&str]) -> bool {
        match (self, labels) {
            (Self::One(a), [x]) => a.as_str() == *x,
            (Self::Two(a, b), [x, y]) => a.as_str() == *x && b.as_str() == *y,
            (Self::Many(items), _) => {
                items.len() == labels.len()
                    && items
                        .iter()
                        .zip(labels.iter())
                        .all(|(a, b)| a.as_str() == *b)
            }
            _ => false,
        }
    }

    fn push_label_pairs(&self, names: &[String], pairs: &mut Vec<proto::LabelPair>) {
        match self {
            Self::One(a) => {
                if let Some(name) = names.first() {
                    let mut lp = proto::LabelPair::default();
                    lp.set_name(name.clone());
                    lp.set_value(a.clone());
                    pairs.push(lp);
                }
            }
            Self::Two(a, b) => {
                for (name, value) in names.iter().zip([a, b]) {
                    let mut lp = proto::LabelPair::default();
                    lp.set_name(name.clone());
                    lp.set_value(value.clone());
                    pairs.push(lp);
                }
            }
            Self::Many(items) => {
                for (name, value) in names.iter().zip(items.iter()) {
                    let mut lp = proto::LabelPair::default();
                    lp.set_name(name.clone());
                    lp.set_value(value.clone());
                    pairs.push(lp);
                }
            }
        }
    }
}

#[derive(Clone)]
enum Bucket<V> {
    Single(LabelKey, V),
    Collision(Vec<(LabelKey, V)>),
}

impl<V> Bucket<V> {
    #[inline(always)]
    fn find(&self, labels: &[&str]) -> Option<&V> {
        match self {
            Self::Single(k, v) => k.matches(labels).then_some(v),
            Self::Collision(list) => list.iter().find(|(k, _)| k.matches(labels)).map(|(_, v)| v),
        }
    }

    fn insert(&mut self, key: LabelKey, val: V) {
        match self {
            Self::Single(k, _) if *k == key => {}
            Self::Single(_, _) => {
                let placeholder = Self::Collision(Vec::new());
                let prev = std::mem::replace(self, placeholder);
                if let Self::Single(k, v) = prev {
                    *self = Self::Collision(vec![(k, v), (key, val)]);
                }
            }
            Self::Collision(list) => {
                if !list.iter().any(|(k, _)| *k == key) {
                    list.push((key, val));
                }
            }
        }
    }

    fn for_each<'a>(&'a self, mut f: impl FnMut(&'a LabelKey, &'a V)) {
        match self {
            Self::Single(k, v) => f(k, v),
            Self::Collision(list) => {
                for (k, v) in list {
                    f(k, v);
                }
            }
        }
    }
}

#[inline]
fn slot_for(worker: usize, count: usize) -> usize {
    if count <= 1 {
        0
    } else if count.is_power_of_two() {
        worker & (count - 1)
    } else {
        worker % count
    }
}

#[inline]
fn slot(count: usize) -> usize {
    if count <= 1 {
        0
    } else {
        SHARD.with(|s| slot_for(s.get(), count))
    }
}

#[derive(Clone)]
pub struct Counter {
    desc: Arc<Desc>,
    shards: Arc<[CounterShard]>,
}

impl Counter {
    pub fn new(name: &str, help: &str, count: usize) -> prometheus::Result<Self> {
        let proto_counter = prometheus::IntCounter::new(name, help)?;
        let desc = Arc::new(proto_counter.desc().into_iter().next().unwrap().clone());
        Ok(Self {
            desc,
            shards: (0..count.max(1))
                .map(|_| CounterShard::new())
                .collect::<Vec<_>>()
                .into(),
        })
    }

    #[inline]
    pub fn inc(&self) {
        self.inc_by(1);
    }

    #[inline]
    pub fn inc_at(&self, worker: usize) {
        self.inc_by_at(worker, 1);
    }

    #[inline]
    pub fn inc_by(&self, value: u64) {
        self.shards[slot(self.shards.len())]
            .0
            .fetch_add(value, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_by_at(&self, worker: usize, value: u64) {
        self.shards[slot_for(worker, self.shards.len())]
            .0
            .fetch_add(value, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.shards
            .iter()
            .fold(0u64, |acc, s| acc.wrapping_add(s.0.load(Ordering::Relaxed)))
    }
}

impl Collector for Counter {
    fn desc(&self) -> Vec<&Desc> {
        vec![self.desc.as_ref()]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::COUNTER);
        let total = self.get();
        let mut counter = proto::Counter::default();
        counter.set_value(total as f64);
        let mut metric = Metric::default();
        metric.set_label(self.desc.const_label_pairs.clone());
        metric.set_counter(counter);
        family.set_metric(vec![metric]);
        vec![family]
    }
}

type CounterMap = HashMap<u64, Bucket<Arc<[CounterShard]>>, IdentityBuildHasher>;

struct CounterVecInner {
    desc: Arc<Desc>,
    count: usize,
    seed: u64,
    entries: ArcSwap<CounterMap>,
    write_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct CounterVec {
    inner: Arc<CounterVecInner>,
}

impl CounterVec {
    pub fn new(opts: Opts, labels: &[&str], count: usize) -> prometheus::Result<Self> {
        let proto_vec = prometheus::IntCounterVec::new(opts, labels)?;
        let desc = Arc::new(proto_vec.desc().into_iter().next().unwrap().clone());
        Ok(Self {
            inner: Arc::new(CounterVecInner {
                desc,
                count: count.max(1),
                seed: rand::random::<u64>() | 1,
                entries: ArcSwap::from_pointee(HashMap::with_hasher(IdentityBuildHasher)),
                write_lock: Mutex::new(()),
            }),
        })
    }

    #[inline]
    fn get_or_insert(&self, labels: &[&str]) -> Arc<[CounterShard]> {
        debug_assert_eq!(
            labels.len(),
            self.inner.desc.variable_labels.len(),
            "inconsistent label cardinality"
        );
        let h = hash_labels(self.inner.seed, labels);
        if let Some(bucket) = self.inner.entries.load().get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            return shards.clone();
        }
        self.insert_slow(h, labels)
    }

    #[cold]
    fn insert_slow(&self, h: u64, labels: &[&str]) -> Arc<[CounterShard]> {
        assert_eq!(
            labels.len(),
            self.inner.desc.variable_labels.len(),
            "inconsistent label cardinality"
        );
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.inner.entries.load();
        if let Some(bucket) = current.get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            return shards.clone();
        }
        let shards: Arc<[CounterShard]> = (0..self.inner.count)
            .map(|_| CounterShard::new())
            .collect::<Vec<_>>()
            .into();
        let mut next = (**current).clone();
        let key = LabelKey::from_slice(labels);
        match next.get_mut(&h) {
            Some(bucket) => bucket.insert(key, shards.clone()),
            None => {
                next.insert(h, Bucket::Single(key, shards.clone()));
            }
        }
        self.inner.entries.store(Arc::new(next));
        shards
    }

    pub fn with_label_values(&self, labels: &[&str]) -> Counter {
        Counter {
            desc: self.inner.desc.clone(),
            shards: self.get_or_insert(labels),
        }
    }

    #[inline]
    pub fn inc_with_label_values(&self, labels: &[&str]) {
        let h = hash_labels(self.inner.seed, labels);
        let map = self.inner.entries.load();
        if let Some(bucket) = map.get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            shards[slot(self.inner.count)]
                .0
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        drop(map);
        let shards = self.insert_slow(h, labels);
        shards[slot(self.inner.count)]
            .0
            .fetch_add(1, Ordering::Relaxed);
    }
}

impl Collector for CounterVec {
    fn desc(&self) -> Vec<&Desc> {
        vec![self.inner.desc.as_ref()]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let entries = self.inner.entries.load();
        if entries.is_empty() {
            return Vec::new();
        }
        let mut sorted: BTreeMap<&LabelKey, &Arc<[CounterShard]>> = BTreeMap::new();
        for bucket in entries.values() {
            bucket.for_each(|k, v| {
                sorted.insert(k, v);
            });
        }
        let mut family = MetricFamily::default();
        family.set_name(self.inner.desc.fq_name.clone());
        family.set_help(self.inner.desc.help.clone());
        family.set_field_type(MetricType::COUNTER);
        let mut metrics = Vec::with_capacity(sorted.len());
        for (labels, shards) in sorted {
            let total: u64 = shards
                .iter()
                .fold(0u64, |acc, s| acc.wrapping_add(s.0.load(Ordering::Relaxed)));
            let mut pairs = self.inner.desc.const_label_pairs.clone();
            labels.push_label_pairs(&self.inner.desc.variable_labels, &mut pairs);
            let mut counter = proto::Counter::default();
            counter.set_value(total as f64);
            let mut metric = Metric::default();
            metric.set_label(pairs);
            metric.set_counter(counter);
            metrics.push(metric);
        }
        family.set_metric(metrics);
        vec![family]
    }
}

const INLINE_BUCKETS: usize = 16;

struct HistMeta {
    bounds: Box<[f64]>,
    bounds_ns: Box<[u64]>,
    first_bound_ns: u64,
    all_bounds_exact_ns: bool,
}

impl HistMeta {
    fn new(bounds: Vec<f64>) -> Arc<Self> {
        let first_bound_ns = bounds
            .first()
            .copied()
            .filter(|&b| b > 0.0 && b < 1_000_000.0)
            .map_or(0, |b| (b * 1_000_000_000.0).round() as u64);
        let mut bounds_ns = Vec::with_capacity(bounds.len());
        let mut all_bounds_exact_ns = !bounds.is_empty();
        for &b in &bounds {
            if b > 0.0 && b < 1_000_000.0 && b.is_finite() {
                let ns = (b * 1_000_000_000.0).round() as u64;
                if ns > 0 && ((ns as f64) * 1e-9 == b || (ns as f64) / 1e9 == b) {
                    bounds_ns.push(ns);
                } else {
                    all_bounds_exact_ns = false;
                    bounds_ns.push(ns);
                }
            } else {
                all_bounds_exact_ns = false;
                bounds_ns.push(0);
            }
        }
        Arc::new(Self {
            bounds: bounds.into_boxed_slice(),
            bounds_ns: bounds_ns.into_boxed_slice(),
            first_bound_ns,
            all_bounds_exact_ns,
        })
    }
}

enum HistBuckets {
    Inline([AtomicU64; INLINE_BUCKETS]),
    Heap(Box<[AtomicU64]>),
}

impl HistBuckets {
    fn new(len: usize) -> Self {
        if len <= INLINE_BUCKETS {
            Self::Inline(std::array::from_fn(|_| AtomicU64::new(0)))
        } else {
            Self::Heap(
                (0..len)
                    .map(|_| AtomicU64::new(0))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            )
        }
    }

    #[inline]
    fn as_slice(&self, len: usize) -> &[AtomicU64] {
        match self {
            Self::Inline(arr) => &arr[..len],
            Self::Heap(boxed) => boxed,
        }
    }
}

/// Cache-line-isolated per-shard histogram core with inline buckets for zero extra indirection.
#[repr(align(128))]
struct HistCore {
    meta: Arc<HistMeta>,
    buckets: HistBuckets,
    sum_ns: AtomicU64,
    sum_hi: AtomicU64,
    excess_sum: Mutex<f64>,
}

impl HistCore {
    fn new(meta: Arc<HistMeta>) -> Self {
        let len = meta.bounds.len() + 1;
        Self {
            meta,
            buckets: HistBuckets::new(len),
            sum_ns: AtomicU64::new(0),
            sum_hi: AtomicU64::new(0),
            excess_sum: Mutex::new(0.0),
        }
    }

    #[inline]
    fn add_sum_ns(&self, ns: u64) {
        let prev = self.sum_ns.fetch_add(ns, Ordering::Release);
        if prev.wrapping_add(ns) < prev {
            self.sum_hi.fetch_add(1, Ordering::Release);
        }
    }

    fn load_sum_ns(&self) -> u128 {
        for _ in 0..8 {
            let hi1 = self.sum_hi.load(Ordering::Acquire);
            let lo = self.sum_ns.load(Ordering::Acquire);
            let hi2 = self.sum_hi.load(Ordering::Acquire);
            if hi1 == hi2 {
                return (u128::from(hi1) << 64) | u128::from(lo);
            }
        }
        let hi = u128::from(self.sum_hi.load(Ordering::Acquire));
        let lo = u128::from(self.sum_ns.load(Ordering::Acquire));
        (hi << 64) | lo
    }

    #[inline]
    fn observe_duration(&self, elapsed: std::time::Duration) {
        let ns = elapsed.as_nanos();
        let meta = &self.meta;
        if ns <= u128::from(meta.first_bound_ns) && meta.first_bound_ns > 0 {
            let buckets = self.buckets.as_slice(meta.bounds.len() + 1);
            buckets[0].fetch_add(1, Ordering::Relaxed);
            if ns != 0 {
                self.add_sum_ns(ns as u64);
            }
            return;
        }
        // Integer-only branchless bucket classification for all durations < 1_000_000s (~11.5 days).
        if meta.all_bounds_exact_ns && ns < 1_000_000_000_000_000 {
            let ns64 = ns as u64;
            let idx = if meta.bounds_ns.len() <= INLINE_BUCKETS {
                let mut i = 0usize;
                for &b in meta.bounds_ns.iter() {
                    i += usize::from(ns64 > b);
                }
                i
            } else {
                meta.bounds_ns.partition_point(|&b| b < ns64)
            };
            let buckets = self.buckets.as_slice(meta.bounds.len() + 1);
            buckets[idx].fetch_add(1, Ordering::Relaxed);
            if ns64 != 0 {
                self.add_sum_ns(ns64);
            }
            return;
        }
        self.observe(elapsed.as_secs_f64());
    }

    #[inline]
    fn observe(&self, value: f64) {
        if value.is_nan() {
            return;
        }
        let bounds = &self.meta.bounds;
        let idx = if !bounds.is_empty() && value <= bounds[0] {
            0
        } else if bounds.len() <= INLINE_BUCKETS {
            let mut i = 0usize;
            for &b in bounds.iter() {
                i += usize::from(value > b);
            }
            i
        } else {
            bounds.partition_point(|b| *b < value)
        };
        let buckets = self.buckets.as_slice(bounds.len() + 1);
        buckets[idx].fetch_add(1, Ordering::Relaxed);
        if value > 0.0 && value < 1_000_000.0 {
            let ns = (value * 1_000_000_000.0).round() as u64;
            if ns != 0 {
                self.add_sum_ns(ns);
            }
        } else if value != 0.0 && value.is_finite() {
            *self.excess_sum.lock().unwrap_or_else(|e| e.into_inner()) += value;
        }
    }

    #[cfg(test)]
    fn get_sample_count(&self) -> u64 {
        self.buckets
            .as_slice(self.meta.bounds.len() + 1)
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .sum()
    }
}

fn build_proto_histogram(
    bounds: &[f64],
    counts: &[u64],
    sum_ns: u128,
    excess: f64,
) -> proto::Histogram {
    let mut hist = proto::Histogram::default();
    let mut cumulative = 0u64;
    let mut proto_buckets = Vec::with_capacity(bounds.len());
    for (i, &bound) in bounds.iter().enumerate() {
        cumulative = cumulative.wrapping_add(counts[i]);
        let mut b = proto::Bucket::default();
        b.set_upper_bound(bound);
        b.set_cumulative_count(cumulative);
        proto_buckets.push(b);
    }
    let total = cumulative.wrapping_add(counts[bounds.len()]);
    hist.set_bucket(proto_buckets);
    hist.set_sample_count(total);
    hist.set_sample_sum(sum_ns as f64 * 1e-9 + excess);
    hist
}

fn merge_hist_cores<'a>(
    bounds: &[f64],
    cores: impl Iterator<Item = &'a HistCore>,
) -> proto::Histogram {
    let len = bounds.len() + 1;
    let mut combined = vec![0u64; len];
    let mut sum_ns = 0u128;
    let mut excess = 0.0f64;
    for core in cores {
        for (dst, src) in combined.iter_mut().zip(core.buckets.as_slice(len).iter()) {
            *dst = dst.wrapping_add(src.load(Ordering::Relaxed));
        }
        sum_ns = sum_ns.saturating_add(core.load_sum_ns());
        excess += *core.excess_sum.lock().unwrap_or_else(|e| e.into_inner());
    }
    build_proto_histogram(bounds, &combined, sum_ns, excess)
}

fn normalize_buckets(opts: &HistogramOpts) -> Vec<f64> {
    if opts.buckets.is_empty() {
        DEFAULT_BUCKETS.to_vec()
    } else {
        let mut b = opts.buckets.clone();
        if b.last()
            .is_some_and(|v| v.is_sign_positive() && v.is_infinite())
        {
            b.pop();
        }
        b
    }
}

pub struct HistogramTimer {
    shards: Arc<[HistCore]>,
    started: std::time::Instant,
}

impl HistogramTimer {
    pub fn observe_duration(self) {
        // Drop records the elapsed duration once.
    }
}

impl Drop for HistogramTimer {
    #[inline]
    fn drop(&mut self) {
        self.shards[slot(self.shards.len())].observe_duration(self.started.elapsed());
    }
}

#[derive(Clone)]
pub struct Histogram {
    desc: Arc<Desc>,
    shards: Arc<[HistCore]>,
}

impl Histogram {
    pub fn with_opts(opts: HistogramOpts, count: usize) -> prometheus::Result<Self> {
        let proto_hist = prometheus::Histogram::with_opts(opts.clone())?;
        let desc = Arc::new(proto_hist.desc().into_iter().next().unwrap().clone());
        let meta = HistMeta::new(normalize_buckets(&opts));
        Ok(Self {
            desc,
            shards: (0..count.max(1))
                .map(|_| HistCore::new(meta.clone()))
                .collect::<Vec<_>>()
                .into(),
        })
    }

    #[inline]
    pub fn observe(&self, value: f64) {
        self.shards[slot(self.shards.len())].observe(value);
    }

    #[inline]
    pub fn observe_duration(&self, elapsed: std::time::Duration) {
        self.shards[slot(self.shards.len())].observe_duration(elapsed);
    }

    #[inline]
    pub fn observe_duration_at(&self, worker: usize, elapsed: std::time::Duration) {
        self.shards[slot_for(worker, self.shards.len())].observe_duration(elapsed);
    }

    #[inline]
    pub fn start_timer(&self) -> HistogramTimer {
        HistogramTimer {
            shards: self.shards.clone(),
            started: std::time::Instant::now(),
        }
    }
}

impl Collector for Histogram {
    fn desc(&self) -> Vec<&Desc> {
        vec![self.desc.as_ref()]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::HISTOGRAM);
        let hist = merge_hist_cores(&self.shards[0].meta.bounds, self.shards.iter());
        let mut metric = Metric::default();
        metric.set_label(self.desc.const_label_pairs.clone());
        metric.set_histogram(hist);
        family.set_metric(vec![metric]);
        vec![family]
    }
}

type HistogramMap = HashMap<u64, Bucket<Arc<[HistCore]>>, IdentityBuildHasher>;

struct HistogramVecInner {
    desc: Arc<Desc>,
    meta: Arc<HistMeta>,
    count: usize,
    seed: u64,
    entries: ArcSwap<HistogramMap>,
    write_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct HistogramVec {
    inner: Arc<HistogramVecInner>,
}

impl HistogramVec {
    pub fn new(opts: HistogramOpts, labels: &[&str], count: usize) -> prometheus::Result<Self> {
        let proto_vec = prometheus::HistogramVec::new(opts.clone(), labels)?;
        let desc = Arc::new(proto_vec.desc().into_iter().next().unwrap().clone());
        let meta = HistMeta::new(normalize_buckets(&opts));
        Ok(Self {
            inner: Arc::new(HistogramVecInner {
                desc,
                meta,
                count: count.max(1),
                seed: rand::random::<u64>() | 1,
                entries: ArcSwap::from_pointee(HashMap::with_hasher(IdentityBuildHasher)),
                write_lock: Mutex::new(()),
            }),
        })
    }

    #[inline]
    fn get_or_insert(&self, labels: &[&str]) -> Arc<[HistCore]> {
        debug_assert_eq!(
            labels.len(),
            self.inner.desc.variable_labels.len(),
            "inconsistent label cardinality"
        );
        let h = hash_labels(self.inner.seed, labels);
        if let Some(bucket) = self.inner.entries.load().get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            return shards.clone();
        }
        self.insert_slow(h, labels)
    }

    #[cold]
    fn insert_slow(&self, h: u64, labels: &[&str]) -> Arc<[HistCore]> {
        assert_eq!(
            labels.len(),
            self.inner.desc.variable_labels.len(),
            "inconsistent label cardinality"
        );
        let _guard = self
            .inner
            .write_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = self.inner.entries.load();
        if let Some(bucket) = current.get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            return shards.clone();
        }
        let shards: Arc<[HistCore]> = (0..self.inner.count)
            .map(|_| HistCore::new(self.inner.meta.clone()))
            .collect::<Vec<_>>()
            .into();
        let mut next = (**current).clone();
        let key = LabelKey::from_slice(labels);
        match next.get_mut(&h) {
            Some(bucket) => bucket.insert(key, shards.clone()),
            None => {
                next.insert(h, Bucket::Single(key, shards.clone()));
            }
        }
        self.inner.entries.store(Arc::new(next));
        shards
    }

    pub fn with_label_values(&self, labels: &[&str]) -> Histogram {
        Histogram {
            desc: self.inner.desc.clone(),
            shards: self.get_or_insert(labels),
        }
    }

    #[inline]
    pub fn observe_with_label_values(&self, labels: &[&str], value: f64) {
        let h = hash_labels(self.inner.seed, labels);
        let map = self.inner.entries.load();
        if let Some(bucket) = map.get(&h)
            && let Some(shards) = bucket.find(labels)
        {
            shards[slot(self.inner.count)].observe(value);
            return;
        }
        drop(map);
        let shards = self.insert_slow(h, labels);
        shards[slot(self.inner.count)].observe(value);
    }
}

impl Collector for HistogramVec {
    fn desc(&self) -> Vec<&Desc> {
        vec![self.inner.desc.as_ref()]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let entries = self.inner.entries.load();
        if entries.is_empty() {
            return Vec::new();
        }
        let mut sorted: BTreeMap<&LabelKey, &Arc<[HistCore]>> = BTreeMap::new();
        for bucket in entries.values() {
            bucket.for_each(|k, v| {
                sorted.insert(k, v);
            });
        }
        let mut family = MetricFamily::default();
        family.set_name(self.inner.desc.fq_name.clone());
        family.set_help(self.inner.desc.help.clone());
        family.set_field_type(MetricType::HISTOGRAM);
        let mut metrics = Vec::with_capacity(sorted.len());
        for (labels, cores) in sorted {
            let hist = merge_hist_cores(&self.inner.meta.bounds, cores.iter());
            let mut pairs = self.inner.desc.const_label_pairs.clone();
            labels.push_label_pairs(&self.inner.desc.variable_labels, &mut pairs);
            let mut metric = Metric::default();
            metric.set_label(pairs);
            metric.set_histogram(hist);
            metrics.push(metric);
        }
        family.set_metric(metrics);
        vec![family]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_producers_export_one_complete_labelled_distribution() {
        let count =
            CounterVec::new(Opts::new("requests_total", "requests"), &["status"], 9).unwrap();
        let duration = HistogramVec::new(
            HistogramOpts::new("duration_seconds", "duration").buckets(vec![0.01, 0.1]),
            &["route"],
            9,
        )
        .unwrap();
        std::thread::scope(|scope| {
            for slot in 0..9 {
                let count = count.with_label_values(&["200"]);
                let duration = duration.with_label_values(&["root"]);
                scope.spawn(move || {
                    register_worker(slot);
                    for _ in 0..1000 {
                        count.inc();
                        duration.observe(0.05);
                    }
                });
            }
            for _ in 0..20 {
                let _ = duration.collect();
                let _ = count.collect();
            }
        });
        std::thread::scope(|scope| {
            scope.spawn(|| {
                register_worker(7);
                count.with_label_values(&["200"]).inc_by(100);
                register_worker(3);
                count.with_label_values(&["200"]).inc_by(10);
            });
        });
        let c_shards = count.with_label_values(&["200"]).shards;
        for (slot, shard) in c_shards.iter().enumerate() {
            let extra = match slot {
                7 => 100,
                3 => 10,
                _ => 0,
            };
            assert_eq!(shard.0.load(Ordering::Relaxed), 1000 + extra);
        }
        let h_shards = duration.with_label_values(&["root"]).shards;
        for shard in h_shards.iter() {
            assert_eq!(shard.get_sample_count(), 1000);
        }
        let c = count.collect();
        let h = duration.collect();
        assert_eq!(c[0].get_metric().len(), 1);
        assert_eq!(
            c[0].get_metric()[0].counter.as_ref().unwrap().value(),
            9110.0
        );
        let m = &h[0].get_metric()[0];
        assert_eq!(m.get_label().len(), 1);
        assert_eq!(m.get_label()[0].name(), "route");
        assert_eq!(m.get_label()[0].value(), "root");
        let h = m.histogram.as_ref().unwrap();
        assert_eq!(h.get_sample_count(), 9000);
        assert!((h.get_sample_sum() - 450.0).abs() < 1e-8);
        assert_eq!(h.get_bucket()[0].cumulative_count(), 0);
        assert_eq!(h.get_bucket()[1].cumulative_count(), 9000);
    }

    #[test]
    fn integer_duration_observation_matches_float_buckets_and_preserves_sum() {
        let hist = Histogram::with_opts(
            HistogramOpts::new("req_dur", "dur").buckets(vec![0.005, 0.01, 0.05, 0.1, 1.0]),
            4,
        )
        .unwrap();
        for ms in [1u64, 5, 6, 10, 25, 50, 100, 500, 1000, 2500] {
            hist.observe_duration_at(0, std::time::Duration::from_millis(ms));
        }
        let mf = hist.collect();
        let h = mf[0].get_metric()[0].get_histogram();
        assert_eq!(h.get_sample_count(), 10);
        let counts: Vec<u64> = h
            .get_bucket()
            .iter()
            .map(|b| b.cumulative_count())
            .collect();
        assert_eq!(counts, vec![2, 4, 6, 7, 9]);
        let expected_sum = (1 + 5 + 6 + 10 + 25 + 50 + 100 + 500 + 1000 + 2500) as f64 / 1000.0;
        assert!((h.get_sample_sum() - expected_sum).abs() < 1e-9);
    }

    #[test]
    fn counter_and_histogram_shards_are_cache_line_isolated() {
        assert!(std::mem::align_of::<CounterShard>() >= 128);
        assert!(std::mem::size_of::<CounterShard>() >= 128);
        assert!(std::mem::align_of::<HistCore>() >= 128);
        assert_eq!(std::mem::size_of::<HistCore>() % 128, 0);
    }
}
