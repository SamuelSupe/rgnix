//! Optional, bounded Gateway experiment metrics. Only a published configuration
//! can admit an experiment. In-flight requests own their original series, never
//! a key that could re-create it after a reload.
use super::sharded;
use crate::model::{Route, RuntimeSnapshot};
use anyhow::Result;
use arc_swap::ArcSwap;
use prometheus::{
    HistogramOpts, IntCounter, IntGauge, Opts, Registry,
    core::{Collector, Desc},
    proto::MetricFamily,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

pub(crate) const ENV: [&str; 7] = [
    "RGNIX_EXPERIMENT_METRICS",
    "RGNIX_EXPERIMENT_METRICS_INCLUDE_EXPERIMENT_ID",
    "RGNIX_EXPERIMENT_METRICS_INCLUDE_VARIANT",
    "RGNIX_EXPERIMENT_METRICS_INCLUDE_TRAFFIC_TYPE",
    "RGNIX_EXPERIMENT_METRICS_INCLUDE_WARMUP",
    "RGNIX_EXPERIMENT_METRICS_MAX_ACTIVE_EXPERIMENTS",
    "RGNIX_EXPERIMENT_METRICS_MAX_SERIES_GROUPS",
];

#[derive(Clone, Copy)]
pub(super) struct Config {
    pub(super) enabled: bool,
    id: bool,
    variant: bool,
    traffic: bool,
    warmup: bool,
    max_experiments: usize,
    max_groups: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            id: true,
            variant: true,
            traffic: true,
            warmup: true,
            max_experiments: 100,
            max_groups: 512,
        }
    }
}

impl Config {
    #[cfg(test)]
    pub(super) fn enabled_for_test() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    pub(super) fn from_env() -> Result<Self> {
        use anyhow::Context;
        let mut c = Self::default();
        let flag = |name, default| -> Result<bool> {
            match std::env::var(name) {
                Ok(v) => match v.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "on" => Ok(true),
                    "0" | "false" | "off" => Ok(false),
                    _ => anyhow::bail!("{name} must be true or false"),
                },
                Err(std::env::VarError::NotPresent) => Ok(default),
                Err(e) => Err(e).with_context(|| format!("invalid {name}")),
            }
        };
        c.enabled = flag(ENV[0], false)?;
        if c.enabled {
            c.id = flag(ENV[1], true)?;
            c.variant = flag(ENV[2], true)?;
            c.traffic = flag(ENV[3], true)?;
            c.warmup = flag(ENV[4], true)?;
            for (name, limit, max) in [
                (ENV[5], &mut c.max_experiments, 1024),
                (ENV[6], &mut c.max_groups, 4096),
            ] {
                if let Some(v) = std::env::var_os(name) {
                    *limit = v
                        .to_string_lossy()
                        .trim()
                        .parse()
                        .with_context(|| format!("invalid {name}"))?;
                    anyhow::ensure!((1..=max).contains(limit), "{name} must be in 1..={max}");
                }
            }
        }
        Ok(c)
    }

    fn labels(
        self,
        route: &str,
        variant: &str,
        traffic: &str,
        id: &str,
        warmup: bool,
    ) -> HashMap<String, String> {
        let mut labels = self.route_labels(route, id);
        if self.variant {
            labels.insert("variant".into(), variant.into());
        }
        if self.traffic {
            labels.insert("traffic_type".into(), traffic.into());
        }
        if self.warmup {
            labels.insert("warmup".into(), warmup.to_string());
        }
        labels
    }

    fn route_labels(self, route: &str, id: &str) -> HashMap<String, String> {
        let mut labels = HashMap::from([("route".into(), route.into())]);
        if self.id {
            labels.insert("experiment_id".into(), id.into());
        }
        labels
    }
}

const REQUESTS: (&str, &str) = (
    "rgnix_experiment_requests_total",
    "Stained Gateway requests by route, variant, traffic type and status class",
);
const DURATION: (&str, &str) = (
    "rgnix_experiment_request_duration_seconds",
    "Upstream dispatch to final headers or failure, including retries",
);
const BYTES: (&str, &str) = (
    "rgnix_experiment_request_bytes_total",
    "Request body bytes for experiment upstream requests",
);
const INFLIGHT: (&str, &str) = (
    "rgnix_experiment_inflight",
    "Experiment requests awaiting upstream headers",
);
const DROPS: (&str, &str) = (
    "rgnix_experiment_mirror_dropped_total",
    "Selected shadow targets skipped, by reason",
);
const ACTIVE: (&str, &str) = (
    "rgnix_experiment_active",
    "Whether this published experiment is active",
);

struct Group {
    requests: sharded::CounterVec,
    duration: sharded::Histogram,
    bytes: IntCounter,
    inflight: IntGauge,
    dropped: sharded::CounterVec,
}

impl Group {
    fn new(labels: HashMap<String, String>, workers: usize) -> Result<Self> {
        let opts = |(name, help)| Opts::new(name, help).const_labels(labels.clone());
        let requests = sharded::CounterVec::new(opts(REQUESTS), &["status_class"], workers)?;
        // A zero baseline lets rate() see the first failure of a healthy target.
        for class in ["5xx", "error", "timeout"] {
            requests.with_label_values(&[class]);
        }
        Ok(Self {
            requests,
            duration: sharded::Histogram::with_opts(
                HistogramOpts::new(DURATION.0, DURATION.1)
                    .buckets(vec![
                        0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1,
                        0.25, 0.5, 1., 2.5, 5., 10.,
                    ])
                    .const_labels(labels.clone()),
                workers,
            )?,
            bytes: IntCounter::with_opts(opts(BYTES))?,
            inflight: IntGauge::with_opts(opts(INFLIGHT))?,
            dropped: sharded::CounterVec::new(opts(DROPS), &["reason"], workers)?,
        })
    }
}

pub(crate) struct Observation {
    group: Arc<Group>,
    shadow: bool,
    started: Instant,
}

#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Http(u16),
    Error,
    Timeout,
    Cancelled,
}

fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

impl Observation {
    pub(crate) fn finish(mut self, outcome: Outcome, body_bytes: u64) {
        let class = match outcome {
            Outcome::Cancelled => "cancelled",
            Outcome::Error => "error",
            Outcome::Timeout => "timeout",
            Outcome::Http(status) => status_class(status),
        };
        self.group.requests.inc_with_label_values(&[class]);
        self.group.duration.observe_duration(self.started.elapsed());
        self.group.bytes.inc_by(body_bytes);
        self.shadow = false;
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        self.group.inflight.dec();
        if self.shadow {
            self.group.dropped.inc_with_label_values(&["cancelled"]);
        }
    }
}

// Two warmup states for each of primary, canary and shadow. Disabled dimensions
// share a slot. Lookups on established groups borrow the variant string.
type Variants = HashMap<Arc<str>, [Option<Arc<Group>>; 6]>;
struct Assignment {
    id: String,
    route: Weak<Route>,
    active: IntGauge,
    allowed: HashSet<String>,
    variants: ArcSwap<Variants>,
}

#[derive(Default)]
struct Published {
    routes: HashMap<String, Assignment>,
    groups: AtomicUsize,
}

struct Inner {
    config: Config,
    workers: usize,
    published: ArcSwap<Published>,
    write: Mutex<()>,
    overflow: sharded::CounterVec,
    descriptors: Vec<Desc>,
}

#[derive(Clone)]
pub(crate) struct Experiments {
    pub(super) legacy: sharded::CounterVec,
    inner: Option<Arc<Inner>>,
}

impl Experiments {
    pub(super) fn register(r: &Registry, workers: usize, c: Config) -> Result<Self> {
        let mut names = vec!["route"];
        if c.variant {
            names.push("variant");
        }
        if c.traffic {
            names.push("traffic_type");
        }
        if c.enabled && c.id {
            names.push("experiment_id");
        }
        if c.enabled && c.warmup {
            names.push("warmup");
        }
        let mut descriptors = Vec::new();
        if c.enabled {
            for field in [DURATION, BYTES, INFLIGHT, DROPS, ACTIVE] {
                let mut labels = names.clone();
                if field == DROPS {
                    labels.push("reason");
                }
                if field == ACTIVE {
                    labels.retain(|k| matches!(*k, "route" | "experiment_id"));
                }
                descriptors.push(Desc::new(
                    field.0.into(),
                    field.1.into(),
                    labels.into_iter().map(String::from).collect(),
                    HashMap::new(),
                )?);
            }
        }
        names.push("status_class");
        let legacy = sharded::CounterVec::new(Opts::new(REQUESTS.0, REQUESTS.1), &names, workers)?;
        let inner = if c.enabled {
            let shard_count = crate::runtime::env_parse_opt_clamped::<usize>(
                "RGNIX_EXPERIMENT_METRICS_SHARDS",
                1,
                128,
            )
            .unwrap_or_else(|| workers.clamp(1, 64));
            Some(Arc::new(Inner {
                config: c,
                workers: shard_count,
                published: ArcSwap::from_pointee(Published::default()),
                write: Mutex::new(()),
                overflow: sharded::CounterVec::register(
                    r,
                    "rgnix_experiment_metrics_overflow_total",
                    "Experiment metric admissions rejected by configured limits",
                    &["reason"],
                    workers,
                )?,
                descriptors,
            }))
        } else {
            None
        };
        let metrics = Self { legacy, inner };
        r.register(Box::new(metrics.clone()))?;
        Ok(metrics)
    }

    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub(crate) fn publish(&self, snapshot: &RuntimeSnapshot) {
        let Some(inner) = &self.inner else { return };
        let c = inner.config;
        let _guard = inner.write.lock().unwrap_or_else(|e| e.into_inner());
        let previous = inner.published.load();
        let mut next = Published::default();
        let mut ids = HashSet::new();
        let mut count = 0;
        for route in snapshot.hosts.iter().flat_map(|h| &h.routes) {
            // Only Gateway routes stamp upstream requests with experiment tags.
            let Some(gateway) = &route.settings.gateway else {
                continue;
            };
            let Some(id) = route.experiment_id() else {
                continue;
            };
            if route.experiment_bypassed() || next.routes.contains_key(&route.id) {
                continue;
            }
            if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
                inner.overflow.inc_with_label_values(&["invalid_id"]);
                continue;
            }
            if !ids.contains(id) && ids.len() >= c.max_experiments {
                inner.overflow.inc_with_label_values(&["experiments"]);
                continue;
            }
            if next.routes.len() >= c.max_groups {
                inner.overflow.inc_with_label_values(&["routes"]);
                continue;
            }
            ids.insert(id);
            // A Service can remain in the snapshot for unrelated routes. Keeping
            // only this route's targets both frees slots and rejects late mirrors.
            let mut allowed = HashSet::new();
            if c.variant {
                let keys = gateway
                    .backends
                    .iter()
                    .filter_map(|(key, _)| key.as_ref())
                    .chain(
                        gateway
                            .mirrors
                            .iter()
                            .chain(&gateway.mirror)
                            .filter_map(|m| m.backend.as_ref()),
                    )
                    .chain(route.allowed_backends.values())
                    .chain(route.rollout.iter().flat_map(|r| r.backends.values()));
                for key in keys {
                    let name = snapshot.backends.get(key).map_or(key.as_str(), |b| {
                        b.tags.variant.as_deref().unwrap_or(&b.hostname)
                    });
                    allowed.insert(name.to_owned());
                }
            }
            let mut variants = Variants::new();
            if let Some(old) = previous.routes.get(&route.id).filter(|a| a.id == id) {
                for (name, slots) in old.variants.load().iter() {
                    if !c.variant || allowed.contains(name.as_ref()) {
                        count += slots.iter().flatten().count();
                        variants.insert(name.clone(), slots.clone());
                    }
                }
            }
            let active = IntGauge::with_opts(
                Opts::new(ACTIVE.0, ACTIVE.1).const_labels(c.route_labels(&route.id, id)),
            )
            .expect("valid experiment metric");
            next.routes.insert(
                route.id.clone(),
                Assignment {
                    id: id.into(),
                    route: Arc::downgrade(route),
                    active,
                    allowed,
                    variants: ArcSwap::from_pointee(variants),
                },
            );
        }
        next.groups = AtomicUsize::new(count);
        inner.published.store(Arc::new(next));
    }

    fn group(
        &self,
        route: &str,
        variant: &str,
        traffic: &'static str,
        id: Option<&str>,
        warmup: bool,
    ) -> Option<Arc<Group>> {
        let inner = self.inner.as_ref()?;
        let id = id?;
        let c = inner.config;
        let variant = if c.variant { variant } else { "" };
        let kind = match traffic {
            "primary" => 0,
            "canary" => 1,
            "shadow" => 2,
            _ => return None,
        };
        let slot = if c.traffic { kind * 2 } else { 0 } + usize::from(c.warmup && warmup);
        let current = inner.published.load();
        let assignment = current.routes.get(route).filter(|a| a.id == id)?;
        // Read before the lookup so that a concurrent first insertion which
        // fills the last slot cannot hide an already published group.
        let full = current.groups.load(Ordering::Acquire) >= c.max_groups;
        if let Some(group) = assignment
            .variants
            .load()
            .get(variant)
            .and_then(|g| g[slot].clone())
        {
            return Some(group);
        }
        if c.variant && !assignment.allowed.contains(variant) {
            return None;
        }
        if full {
            inner.overflow.inc_with_label_values(&["groups"]);
            return None;
        }
        let _guard = inner.write.lock().unwrap_or_else(|e| e.into_inner());
        let current = inner.published.load();
        let assignment = current.routes.get(route).filter(|a| a.id == id)?;
        if c.variant && !assignment.allowed.contains(variant) {
            return None;
        }
        let groups = assignment.variants.load();
        if let Some(group) = groups.get(variant).and_then(|g| g[slot].clone()) {
            return Some(group);
        }
        if current.groups.load(Ordering::Relaxed) >= c.max_groups {
            inner.overflow.inc_with_label_values(&["groups"]);
            return None;
        }
        let group = Arc::new(
            Group::new(c.labels(route, variant, traffic, id, warmup), inner.workers)
                .expect("valid experiment metrics"),
        );
        let mut next = (**groups).clone();
        next.entry(Arc::from(variant)).or_default()[slot] = Some(group.clone());
        assignment.variants.store(Arc::new(next));
        current.groups.fetch_add(1, Ordering::Release);
        Some(group)
    }

    #[inline]
    pub(crate) fn start(
        &self,
        route: &str,
        variant: &str,
        traffic: &'static str,
        id: Option<&str>,
        warmup: bool,
    ) -> Option<Observation> {
        let group = self.group(route, variant, traffic, id, warmup)?;
        group.inflight.inc();
        Some(Observation {
            group,
            shadow: traffic == "shadow",
            started: Instant::now(),
        })
    }

    pub(crate) fn dropped(
        &self,
        route: &str,
        variant: &str,
        id: Option<&str>,
        warmup: bool,
        reason: &'static str,
    ) {
        if let Some(group) = self.group(route, variant, "shadow", id, warmup) {
            group.dropped.inc_with_label_values(&[reason]);
        }
    }

    pub(super) fn prune_legacy(
        &self,
        keep_route: impl Fn(&str) -> bool,
        keep_variant: impl Fn(&str) -> bool,
    ) {
        let variant = self.inner.as_ref().is_none_or(|i| i.config.variant);
        self.legacy
            .retain(|ls| keep_route(ls[0]) && (!variant || keep_variant(ls[1])));
    }

    pub(crate) fn record_legacy(&self, route: &str, variant: &str, traffic: &str, status: u16) {
        let class = status_class(status);
        let Some(inner) = &self.inner else {
            return self
                .legacy
                .inc_with_label_values(&[route, variant, traffic, class]);
        };
        let c = inner.config;
        if !c.id {
            return;
        }
        let mut labels = [route, "", "", "", "", ""];
        let mut n = 1;
        for (use_label, value) in [
            (c.variant, variant),
            (c.traffic, traffic),
            (true, ""),
            (c.warmup, "false"),
            (true, class),
        ] {
            if use_label {
                labels[n] = value;
                n += 1;
            }
        }
        self.legacy.inc_with_label_values(&labels[..n]);
    }
}

impl Collector for Experiments {
    fn desc(&self) -> Vec<&Desc> {
        let mut desc = self.legacy.desc();
        if let Some(inner) = &self.inner {
            desc.extend(&inner.descriptors);
        }
        desc
    }
    fn collect(&self) -> Vec<MetricFamily> {
        let mut result = self.legacy.collect();
        let Some(inner) = &self.inner else {
            return result;
        };
        let current = inner.published.load();
        for a in current.routes.values() {
            let active = a
                .route
                .upgrade()
                .is_some_and(|route| !route.experiment_bypassed());
            a.active.set(i64::from(active));
            result.extend(a.active.collect());
            for g in a.variants.load().values().flatten().flatten() {
                result.extend(g.requests.collect());
                result.extend(g.duration.collect());
                result.extend(g.bytes.collect());
                result.extend(g.inflight.collect());
                result.extend(g.dropped.collect());
            }
        }
        result
    }
}

#[cfg(test)]
mod tests;
