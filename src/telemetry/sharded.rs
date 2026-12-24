//! Hot request metrics use separate producer shards without adding public labels.
//! Scrapes merge the cumulative observations; writers never wait for a scrape.
use prometheus::{
    DEFAULT_BUCKETS, HistogramOpts, Opts,
    core::{Collector, Desc},
    proto::{self, Metric, MetricFamily, MetricType},
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex, RwLock,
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

#[repr(align(128))]
struct Padded<T>(T);

impl<T> std::ops::Deref for Padded<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Collector + Sync> Collector for Padded<T> {
    fn desc(&self) -> Vec<&Desc> {
        self.0.desc()
    }
    fn collect(&self) -> Vec<MetricFamily> {
        self.0.collect()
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
    shards: Arc<[Padded<prometheus::IntCounter>]>,
}
impl Counter {
    pub fn new(name: &str, help: &str, count: usize) -> prometheus::Result<Self> {
        Ok(Self {
            shards: (0..count.max(1))
                .map(|_| prometheus::IntCounter::new(name, help).map(Padded))
                .collect::<prometheus::Result<Vec<_>>>()?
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
        self.shards[slot(self.shards.len())].0.inc_by(value);
    }
    #[inline]
    pub fn inc_by_at(&self, worker: usize, value: u64) {
        self.shards[slot_for(worker, self.shards.len())]
            .0
            .inc_by(value);
    }
}

struct HistCore {
    bounds: Arc<[f64]>,
    first_bound_ns: u64,
    buckets: Box<[AtomicU64]>,
    sum_ns: AtomicU64,
    sum_hi: AtomicU64,
    excess_sum: Mutex<f64>,
}

impl HistCore {
    fn new(bounds: Arc<[f64]>) -> Self {
        let first_bound_ns = bounds
            .first()
            .copied()
            .filter(|&b| b > 0.0 && b < 1_000_000.0)
            .map_or(0, |b| (b * 1_000_000_000.0) as u64);
        let buckets = (0..bounds.len() + 1)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            bounds,
            first_bound_ns,
            buckets,
            sum_ns: AtomicU64::new(0),
            sum_hi: AtomicU64::new(0),
            excess_sum: Mutex::new(0.0),
        }
    }

    #[inline]
    fn add_sum_ns(&self, ns: u64) {
        let prev = self.sum_ns.fetch_add(ns, Ordering::Relaxed);
        if prev.wrapping_add(ns) < prev {
            self.sum_hi.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn observe_duration(&self, elapsed: std::time::Duration) {
        let ns = elapsed.as_nanos();
        if ns <= u128::from(self.first_bound_ns) && self.first_bound_ns > 0 {
            self.buckets[0].fetch_add(1, Ordering::Relaxed);
            if ns != 0 {
                self.add_sum_ns(ns as u64);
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
        let idx = if !self.bounds.is_empty() && value <= self.bounds[0] {
            0
        } else {
            self.bounds.partition_point(|b| *b < value)
        };
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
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
        self.buckets.iter().map(|b| b.load(Ordering::Relaxed)).sum()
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
    let mut combined = vec![0u64; bounds.len() + 1];
    let mut sum_ns = 0u128;
    let mut excess = 0.0f64;
    for core in cores {
        for (dst, src) in combined.iter_mut().zip(core.buckets.iter()) {
            *dst = dst.wrapping_add(src.load(Ordering::Relaxed));
        }
        let lo = u128::from(core.sum_ns.load(Ordering::Relaxed));
        let hi = u128::from(core.sum_hi.load(Ordering::Relaxed));
        sum_ns = sum_ns.saturating_add((hi << 64) | lo);
        excess += *core.excess_sum.lock().unwrap_or_else(|e| e.into_inner());
    }
    build_proto_histogram(bounds, &combined, sum_ns, excess)
}

#[derive(Clone)]
pub struct Histogram {
    desc: Desc,
    shards: Arc<[Padded<Arc<HistCore>>]>,
}
impl Histogram {
    pub fn with_opts(opts: HistogramOpts, count: usize) -> prometheus::Result<Self> {
        let proto_hist = prometheus::Histogram::with_opts(opts.clone())?;
        let desc = proto_hist.desc().into_iter().next().unwrap().clone();
        let bounds: Arc<[f64]> = if opts.buckets.is_empty() {
            DEFAULT_BUCKETS.to_vec().into()
        } else {
            let mut b = opts.buckets;
            if b.last()
                .is_some_and(|v| v.is_sign_positive() && v.is_infinite())
            {
                b.pop();
            }
            b.into()
        };
        Ok(Self {
            desc,
            shards: (0..count.max(1))
                .map(|_| Padded(Arc::new(HistCore::new(bounds.clone()))))
                .collect::<Vec<_>>()
                .into(),
        })
    }
    #[inline]
    pub fn observe(&self, value: f64) {
        self.shards[slot(self.shards.len())].0.observe(value);
    }
    #[inline]
    pub fn observe_duration(&self, elapsed: std::time::Duration) {
        self.shards[slot(self.shards.len())]
            .0
            .observe_duration(elapsed);
    }
    #[inline]
    pub fn observe_duration_at(&self, worker: usize, elapsed: std::time::Duration) {
        self.shards[slot_for(worker, self.shards.len())]
            .0
            .observe_duration(elapsed);
    }
}

impl Collector for Histogram {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }
    fn collect(&self) -> Vec<MetricFamily> {
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::HISTOGRAM);
        let hist = merge_hist_cores(
            &self.shards[0].0.bounds,
            self.shards.iter().map(|s| s.0.as_ref()),
        );
        let mut metric = Metric::default();
        metric.set_label(self.desc.const_label_pairs.clone());
        metric.set_histogram(hist);
        family.set_metric(vec![metric]);
        vec![family]
    }
}

#[derive(Clone)]
pub struct CounterVec {
    shards: Arc<[Padded<prometheus::IntCounterVec>]>,
}
impl CounterVec {
    pub fn new(opts: Opts, labels: &[&str], count: usize) -> prometheus::Result<Self> {
        Ok(Self {
            shards: (0..count.max(1))
                .map(|_| prometheus::IntCounterVec::new(opts.clone(), labels).map(Padded))
                .collect::<prometheus::Result<Vec<_>>>()?
                .into(),
        })
    }
    pub fn with_label_values(&self, labels: &[&str]) -> Counter {
        Counter {
            shards: self
                .shards
                .iter()
                .map(|s| Padded(s.0.with_label_values(labels)))
                .collect::<Vec<_>>()
                .into(),
        }
    }
    pub fn inc_with_label_values(&self, labels: &[&str]) {
        self.shards[slot(self.shards.len())]
            .0
            .with_label_values(labels)
            .inc();
    }
}

struct HistogramVecShard {
    bounds: Arc<[f64]>,
    entries: RwLock<HashMap<Box<[String]>, Arc<HistCore>>>,
}

impl HistogramVecShard {
    fn get_or_insert(&self, labels: &[&str]) -> Arc<HistCore> {
        let key: Box<[String]> = labels.iter().map(|&s| s.to_owned()).collect();
        if let Some(entry) = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return entry.clone();
        }
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .entry(key)
            .or_insert_with(|| Arc::new(HistCore::new(self.bounds.clone())))
            .clone()
    }

    #[cfg(test)]
    fn with_label_values(&self, labels: &[&str]) -> Arc<HistCore> {
        self.get_or_insert(labels)
    }
}

#[derive(Clone)]
pub struct HistogramVec {
    desc: Desc,
    shards: Arc<[Padded<HistogramVecShard>]>,
}
impl HistogramVec {
    pub fn new(opts: HistogramOpts, labels: &[&str], count: usize) -> prometheus::Result<Self> {
        let proto_vec = prometheus::HistogramVec::new(opts.clone(), labels)?;
        let desc = proto_vec.desc().into_iter().next().unwrap().clone();
        let bounds: Arc<[f64]> = if opts.buckets.is_empty() {
            DEFAULT_BUCKETS.to_vec().into()
        } else {
            let mut b = opts.buckets;
            if b.last()
                .is_some_and(|v| v.is_sign_positive() && v.is_infinite())
            {
                b.pop();
            }
            b.into()
        };
        Ok(Self {
            desc,
            shards: (0..count.max(1))
                .map(|_| {
                    Padded(HistogramVecShard {
                        bounds: bounds.clone(),
                        entries: RwLock::new(HashMap::new()),
                    })
                })
                .collect::<Vec<_>>()
                .into(),
        })
    }
    pub fn with_label_values(&self, labels: &[&str]) -> Histogram {
        Histogram {
            desc: self.desc.clone(),
            shards: self
                .shards
                .iter()
                .map(|s| Padded(s.0.get_or_insert(labels)))
                .collect::<Vec<_>>()
                .into(),
        }
    }
    pub fn observe_with_label_values(&self, labels: &[&str], value: f64) {
        self.shards[slot(self.shards.len())]
            .0
            .get_or_insert(labels)
            .observe(value);
    }
}

impl Collector for HistogramVec {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }
    fn collect(&self) -> Vec<MetricFamily> {
        let mut by_labels: BTreeMap<Box<[String]>, Vec<Arc<HistCore>>> = BTreeMap::new();
        for shard in self.shards.iter() {
            let entries = shard.0.entries.read().unwrap_or_else(|e| e.into_inner());
            for (k, v) in entries.iter() {
                by_labels.entry(k.clone()).or_default().push(v.clone());
            }
        }
        if by_labels.is_empty() {
            return Vec::new();
        }
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::HISTOGRAM);
        let mut metrics = Vec::with_capacity(by_labels.len());
        for (labels, cores) in by_labels {
            let hist = merge_hist_cores(&cores[0].bounds, cores.iter().map(Arc::as_ref));

            let mut pairs = self.desc.const_label_pairs.clone();
            for (name, value) in self.desc.variable_labels.iter().zip(labels.iter()) {
                let mut lp = proto::LabelPair::default();
                lp.set_name(name.clone());
                lp.set_value(value.clone());
                pairs.push(lp);
            }
            let mut metric = Metric::default();
            metric.set_label(pairs);
            metric.set_histogram(hist);
            metrics.push(metric);
        }
        family.set_metric(metrics);
        vec![family]
    }
}

fn merge(families: impl Iterator<Item = MetricFamily>) -> Vec<MetricFamily> {
    type Labels = Vec<(String, String)>;
    let mut merged: BTreeMap<String, (MetricFamily, BTreeMap<Labels, Metric>)> = BTreeMap::new();
    for mut family in families {
        let metrics = family.take_metric();
        let (_, output) = merged
            .entry(family.name().to_owned())
            .or_insert_with(|| (family, BTreeMap::new()));
        for metric in metrics {
            let key = metric
                .get_label()
                .iter()
                .map(|l| (l.name().to_owned(), l.value().to_owned()))
                .collect();
            match output.entry(key) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(metric);
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let total = e.get_mut();
                    if let Some(value) = metric.counter.as_ref() {
                        let value = total.counter.as_ref().unwrap().value() + value.value();
                        total.counter.as_mut().unwrap().set_value(value);
                    } else {
                        let value = metric.histogram.as_ref().unwrap();
                        let total = total.histogram.as_mut().unwrap();
                        total.set_sample_count(
                            total
                                .get_sample_count()
                                .wrapping_add(value.get_sample_count()),
                        );
                        total.set_sample_sum(total.get_sample_sum() + value.get_sample_sum());
                        for (a, b) in total.bucket.iter_mut().zip(value.get_bucket()) {
                            a.set_cumulative_count(
                                a.cumulative_count().wrapping_add(b.cumulative_count()),
                            );
                        }
                    }
                }
            }
        }
    }
    merged
        .into_values()
        .map(|(mut family, metrics)| {
            family.set_metric(metrics.into_values().collect());
            family
        })
        .collect()
}

macro_rules! collector {
    ($kind:ty) => {
        impl Collector for $kind {
            fn desc(&self) -> Vec<&Desc> {
                self.shards[0].desc()
            }
            fn collect(&self) -> Vec<MetricFamily> {
                merge(self.shards.iter().flat_map(Collector::collect))
            }
        }
    };
}
collector!(Counter);
collector!(CounterVec);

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
        for (slot, shard) in count.shards.iter().enumerate() {
            let extra = match slot {
                7 => 100,
                3 => 10,
                _ => 0,
            };
            assert_eq!(shard.with_label_values(&["200"]).get(), 1000 + extra);
        }
        for shard in duration.shards.iter() {
            assert_eq!(shard.with_label_values(&["root"]).get_sample_count(), 1000);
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
}
