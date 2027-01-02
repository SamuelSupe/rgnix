pub mod metrics;
mod progress;
use anyhow::{Result, ensure};
pub(crate) use progress::Samples;
pub use progress::{Progress, Step};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub service: String,
    pub weight: u32,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mirror {
    pub service: String,
    pub percent: u32,
    pub max_body_bytes: usize,
    pub timeout_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    pub fallback: String,
    pub min_requests: usize,
    #[serde(default)]
    pub error_percent: u32,
    /// Optional sub-percent error-rate threshold in basis points (`1..=10000`, where `50` = `0.5%`, `10` = `0.1%`).
    /// When set, takes precedence over `error_percent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_basis_points: Option<u32>,
    pub window_seconds: u64,
    pub max_p95_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_percentile: Option<u8>,
}

impl Rollback {
    #[inline]
    pub fn effective_error_basis_points(&self) -> u32 {
        self.error_basis_points
            .unwrap_or_else(|| self.error_percent.saturating_mul(100))
    }

    #[inline]
    pub fn effective_latency_percentile(&self) -> u8 {
        self.latency_percentile.unwrap_or(95)
    }

    #[inline]
    pub(crate) fn exceeds_latency_slo(&self, samples: Samples) -> bool {
        if self.max_p95_ms.is_none() || samples.count == 0 {
            return false;
        }
        let pct = u128::from(self.effective_latency_percentile().clamp(50, 99));
        let allowed_slow = (u128::from(samples.count) * (100 - pct)) / 100;
        u128::from(samples.slow) > allowed_slow
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortHash {
    Mod10000,
    Full64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: String,
    pub backends: Vec<Target>,
    pub mirror: Option<Mirror>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<Mirror>,
    pub rollback: Option<Rollback>,
    #[serde(default)]
    pub steps: Vec<Step>,
    pub cohort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_hash: Option<CohortHash>,
    #[serde(default)]
    pub metric_gates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_rollback: Option<metrics::Rollback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub force_trace_sample: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experiment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_task_id: Option<String>,
}
impl Policy {
    pub fn parse(value: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(value)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.revision.is_empty() && self.revision.len() <= 64,
            "traffic revision requires 1..64 bytes"
        );
        ensure!(
            (1..=32).contains(&self.backends.len())
                && self.backends.iter().all(|b| b.weight <= 10000)
                && self.backends.iter().map(|b| b.weight).sum::<u32>() > 0,
            "traffic requires 1..32 backends and positive total weight"
        );
        let mut unique = std::collections::BTreeSet::new();
        for backend in &self.backends {
            ensure!(unique.insert(&backend.service), "duplicate traffic backend");
        }
        ensure!(
            self.mirrors.len() <= 16,
            "at most 16 traffic mirror targets are supported"
        );
        let max_mirror_body = crate::proxy::mirror::max_mirror_body_bytes();
        let mut mirror_services = std::collections::BTreeSet::new();
        for m in self.all_mirrors() {
            ensure!(
                mirror_services.insert(&m.service),
                "duplicate traffic mirror service {}",
                m.service
            );
            ensure!(
                m.percent <= 100
                    && m.max_body_bytes <= max_mirror_body
                    && (1..=crate::proxy::mirror::MAX_MIRROR_TIMEOUT_MS).contains(&m.timeout_ms),
                "invalid mirror percentage/body/timeout"
            );
        }
        if let Some(exp) = &self.expires_at {
            crate::model::parse_rfc3339_unix(exp)?;
        }
        for (label, value) in [
            ("experiment_id", &self.experiment_id),
            ("agent_task_id", &self.agent_task_id),
        ] {
            if let Some(id) = value {
                ensure!(
                    !id.is_empty()
                        && id.len() <= 128
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
                    "invalid {label}"
                );
            }
        }
        if let Some(r) = &self.rollback {
            let err_threshold_ok = match r.error_basis_points {
                Some(bps) => (1..=10_000).contains(&bps) && r.error_percent <= 100,
                None => (1..=100).contains(&r.error_percent),
            };
            ensure!(
                unique.contains(&r.fallback)
                    && (1..=100_000).contains(&r.min_requests)
                    && err_threshold_ok
                    && (1..=86_400).contains(&r.window_seconds)
                    && r.max_p95_ms.is_none_or(|v| (1..=3_600_000).contains(&v))
                    && r.latency_percentile.is_none_or(|p| (50..=99).contains(&p)),
                "invalid rollback thresholds or fallback"
            );
        }
        if let Some(key) = &self.cohort {
            let key = crate::traffic::Key::parse(key)?;
            ensure!(
                !matches!(key, crate::traffic::Key::Route),
                "cohort requires a client-specific key"
            );
        } else {
            ensure!(self.cohort_hash.is_none(), "cohort_hash requires cohort");
        }
        ensure!(
            self.steps.len() <= 32 && self.metric_gates.len() <= 16,
            "at most 32 rollout stages and 16 metric gates"
        );
        ensure!(
            self.metric_gates.is_empty()
                || !self.steps.is_empty()
                || self.metric_rollback.is_some(),
            "metric gates require rollout steps or metric rollback"
        );
        if let Some(rule) = &self.metric_rollback {
            ensure!(
                self.rollback.is_some() && !self.metric_gates.is_empty(),
                "metric rollback requires metric gates and a rollback fallback"
            );
            rule.validate()?;
        }
        for step in &self.steps {
            ensure!(
                self.rollback.is_some(),
                "staged rollouts require rollback thresholds and fallback"
            );
            ensure!(
                step.duration_seconds <= 7 * 86_400 && step.min_requests <= 100_000,
                "invalid stage duration or sample budget"
            );
            ensure!(
                step.weights.len() == unique.len()
                    && step
                        .weights
                        .iter()
                        .all(|(k, v)| unique.contains(k) && *v <= 10000)
                    && step.weights.values().sum::<u32>() > 0,
                "stage weights must cover every declared target with positive total weight"
            );
        }
        if self.cohort_hash == Some(CohortHash::Mod10000) {
            ensure!(
                self.all_stages_reachable_in_mod10000(),
                "mod10000 cohort_hash cannot represent all positive weights; use full64"
            );
        }
        Ok(())
    }
    fn stage_entries(&self, stage: usize) -> Vec<(String, u32)> {
        if let Some(step) = self.steps.get(stage) {
            self.backends
                .iter()
                .map(|b| {
                    (
                        b.service.clone(),
                        step.weights.get(&b.service).copied().unwrap_or(0),
                    )
                })
                .collect()
        } else {
            self.backends
                .iter()
                .map(|b| (b.service.clone(), b.weight))
                .collect()
        }
    }
    fn all_stages_reachable_in_mod10000(&self) -> bool {
        let default_entries: Vec<_> = self
            .backends
            .iter()
            .map(|b| (b.service.clone(), b.weight))
            .collect();
        if !mod10000_reaches_all_weights(&default_entries) {
            return false;
        }
        (0..self.steps.len()).all(|stage| mod10000_reaches_all_weights(&self.stage_entries(stage)))
    }
    #[cfg(test)]
    pub(crate) fn effective_cohort_hash_for_stage(&self, stage: usize) -> CohortHash {
        effective_cohort_hash_for_weights(self.cohort_hash, &self.stage_entries(stage))
    }
    #[cfg(test)]
    pub(crate) fn effective_cohort_hash(&self) -> CohortHash {
        self.effective_cohort_hash_for_stage(0)
    }
    pub fn services(&self) -> impl Iterator<Item = &str> {
        self.backends
            .iter()
            .map(|b| b.service.as_str())
            .chain(self.mirror.iter().map(|m| m.service.as_str()))
            .chain(self.mirrors.iter().map(|m| m.service.as_str()))
    }
    pub fn all_mirrors(&self) -> Vec<&Mirror> {
        self.mirror.iter().chain(self.mirrors.iter()).collect()
    }
    pub fn has_mirrors(&self) -> bool {
        self.mirror.is_some() || !self.mirrors.is_empty()
    }
}
#[derive(Default)]
pub struct Rollouts {
    states: Mutex<BTreeMap<String, Arc<State>>>,
}
fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn mod10000_reaches_all_weights(entries: &[(String, u32)]) -> bool {
    let total: u128 = entries.iter().map(|(_, w)| u128::from(*w)).sum();
    if total == 0 {
        return true;
    }
    let mut prefix = 0u128;
    for &(_, weight) in entries {
        let w = u128::from(weight);
        if w > 0 {
            let r_min = (prefix * 10_000).div_ceil(total);
            if r_min >= 10_000 || (r_min * total) / 10_000 >= prefix + w {
                return false;
            }
            prefix += w;
        }
    }
    true
}

fn effective_cohort_hash_for_weights(
    explicit: Option<CohortHash>,
    entries: &[(String, u32)],
) -> CohortHash {
    if let Some(explicit) = explicit {
        return explicit;
    }
    // Preserve exact v1.0.0 (mod10000) cohort assignments across rolling upgrades
    // for every stage whose positive weights are all reachable in 10000 buckets,
    // without letting future stages alter the active stage's assignments.
    if mod10000_reaches_all_weights(entries) {
        CohortHash::Mod10000
    } else {
        CohortHash::Full64
    }
}

pub(crate) fn cohort_bucket(raw_hash: u64, total: u64, algorithm: CohortHash) -> u64 {
    match algorithm {
        CohortHash::Mod10000 => {
            ((u128::from(raw_hash % 10_000) * u128::from(total)) / 10_000) as u64
        }
        CohortHash::Full64 => ((u128::from(raw_hash) * u128::from(total)) >> 64) as u64,
    }
}

enum SmoothSchedule {
    Precomputed(Box<[u8]>),
    Dynamic {
        effective: Vec<i128>,
        total: i128,
        current: Mutex<Vec<i128>>,
    },
}

struct StageTable {
    entries: Vec<(String, u32)>,
    total: u64,
    cohort_hash: CohortHash,
    smooth: SmoothSchedule,
}

impl StageTable {
    fn new(entries: Vec<(String, u32)>, explicit_cohort_hash: Option<CohortHash>) -> Self {
        let cohort_hash = effective_cohort_hash_for_weights(explicit_cohort_hash, &entries);
        let total: u64 = entries.iter().map(|(_, w)| u64::from(*w)).sum();
        let mut g = 0u64;
        for &(_, w) in &entries {
            if w > 0 {
                g = if g == 0 {
                    u64::from(w)
                } else {
                    gcd_u64(g, u64::from(w))
                };
            }
        }
        let divisor = g.max(1);
        let effective: Vec<i128> = entries
            .iter()
            .map(|(_, w)| i128::from(u64::from(*w) / divisor))
            .collect();
        let reduced_total: i128 = effective.iter().copied().sum();
        let smooth = if reduced_total > 0 && reduced_total <= 100_000 && entries.len() <= 256 {
            let mut current = vec![0i128; entries.len()];
            let mut schedule = Vec::with_capacity(reduced_total as usize);
            for _ in 0..reduced_total {
                let mut best_idx = 0usize;
                let mut best_weight = i128::MIN;
                for (idx, (&eff, cur)) in effective.iter().zip(current.iter_mut()).enumerate() {
                    if eff == 0 {
                        continue;
                    }
                    *cur += eff;
                    if *cur > best_weight {
                        best_weight = *cur;
                        best_idx = idx;
                    }
                }
                current[best_idx] -= reduced_total;
                schedule.push(best_idx as u8);
            }
            SmoothSchedule::Precomputed(schedule.into_boxed_slice())
        } else {
            SmoothSchedule::Dynamic {
                current: Mutex::new(vec![0i128; entries.len()]),
                effective,
                total: reduced_total,
            }
        };
        Self {
            entries,
            total,
            cohort_hash,
            smooth,
        }
    }
}

pub struct State {
    pub policy: Policy,
    pub kind: String,
    pub owner: String,
    pub uid: String,
    pub backends: BTreeMap<String, String>,
    cohort_key: Option<crate::traffic::Key>,
    fallback_backend: Option<String>,
    expires_at_unix: Option<i64>,
    default_table: StageTable,
    step_tables: Vec<StageTable>,
    min_window_cap: usize,
    rolled_back_flag: AtomicBool,
    current_stage: AtomicUsize,
    window_epoch: AtomicU64,
    cursor: AtomicU64,
    window: Mutex<Window>,
    progress: Mutex<Progress>,
    metric_failures: Mutex<metrics::Failures>,
}
#[derive(Default)]
struct Window {
    samples: VecDeque<(Instant, bool, bool)>,
    totals: Samples,
    rolled_back: bool,
    reason: String,
}
fn rollout_max_samples() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ROLLOUT_MAX_SAMPLES", 10_000usize, 100, 1_000_000)
    })
}

impl Window {
    fn prune(&mut self, now: Instant, rule: &Rollback, min_window_cap: usize) {
        // Ensure the in-memory sample cap is at least the largest configured `min_requests`
        // (across rollback rule and rollout steps) so thresholds above `RGNIX_ROLLOUT_MAX_SAMPLES`
        // are never silently unreachable.
        let max_samples = rollout_max_samples()
            .max(rule.min_requests)
            .max(min_window_cap);
        while self
            .samples
            .front()
            .is_some_and(|s| now.duration_since(s.0) > Duration::from_secs(rule.window_seconds))
            || self.samples.len() > max_samples
        {
            let (_, failed, slow) = self.samples.pop_front().unwrap();
            self.totals.count -= 1;
            self.totals.errors -= u64::from(failed);
            self.totals.slow -= u64::from(slow);
        }
    }
}
impl Rollouts {
    pub fn retain_live(&self) {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, v| Arc::strong_count(v) > 1);
    }
    pub fn active(&self) -> Vec<Arc<State>> {
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        states.retain(|_, v| Arc::strong_count(v) > 1);
        states.values().cloned().collect()
    }
    /// Returns the rollback reason if any live rollout for `(kind, owner)` has auto-rolled back.
    pub fn rollback_status_for(&self, kind: &str, owner: &str) -> Option<String> {
        let states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        for state in states.values() {
            if Arc::strong_count(state) > 1
                && state.kind == kind
                && state.owner == owner
                && let Some(reason) = state.rollback_reason()
            {
                return Some(reason);
            }
        }
        None
    }
    pub fn get(
        &self,
        owner: &str,
        uid: &str,
        policy: Policy,
        backends: BTreeMap<String, String>,
    ) -> Arc<State> {
        self.get_for("Ingress", owner, uid, policy, backends)
    }
    pub fn get_for(
        &self,
        kind: &str,
        owner: &str,
        uid: &str,
        policy: Policy,
        backends: BTreeMap<String, String>,
    ) -> Arc<State> {
        use sha2::{Digest, Sha256};
        let key = format!(
            "{kind}:{owner}:{uid}:{:x}",
            Sha256::digest(serde_json::to_vec(&(&policy, &backends)).unwrap())
        );
        let mut states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        states.retain(|k, v| k == &key || Arc::strong_count(v) > 1);
        states
            .entry(key)
            .or_insert_with(|| {
                let cohort_key = policy
                    .cohort
                    .as_deref()
                    .and_then(|k| crate::traffic::Key::parse(k).ok());
                let fallback_backend = policy
                    .rollback
                    .as_ref()
                    .and_then(|r| backends.get(&r.fallback).cloned())
                    .or_else(|| {
                        policy
                            .backends
                            .iter()
                            .max_by_key(|b| b.weight)
                            .and_then(|b| backends.get(&b.service).cloned())
                    });
                let expires_at_unix = policy
                    .expires_at
                    .as_deref()
                    .and_then(|ts| crate::model::parse_rfc3339_unix(ts).ok());
                let default_entries: Vec<(String, u32)> = policy
                    .backends
                    .iter()
                    .filter_map(|t| backends.get(&t.service).map(|b| (b.clone(), t.weight)))
                    .collect();
                let default_table = StageTable::new(default_entries, policy.cohort_hash);
                let step_tables = policy
                    .steps
                    .iter()
                    .map(|step| {
                        let entries: Vec<(String, u32)> = policy
                            .backends
                            .iter()
                            .filter_map(|t| {
                                let backend = backends.get(&t.service)?;
                                let weight = *step.weights.get(&t.service)?;
                                Some((backend.clone(), weight))
                            })
                            .collect();
                        StageTable::new(entries, policy.cohort_hash)
                    })
                    .collect();
                let min_window_cap = policy
                    .steps
                    .iter()
                    .map(|s| s.min_requests)
                    .max()
                    .unwrap_or(0)
                    .max(policy.rollback.as_ref().map_or(0, |r| r.min_requests));
                Arc::new(State {
                    kind: kind.into(),
                    owner: owner.into(),
                    uid: uid.into(),
                    policy,
                    backends,
                    cohort_key,
                    fallback_backend,
                    expires_at_unix,
                    default_table,
                    step_tables,
                    min_window_cap,
                    rolled_back_flag: AtomicBool::new(false),
                    current_stage: AtomicUsize::new(0),
                    window_epoch: AtomicU64::new(0),
                    cursor: AtomicU64::new(0),
                    window: Mutex::new(Window::default()),
                    progress: Mutex::new(Progress::default()),
                    metric_failures: Mutex::new(Default::default()),
                })
            })
            .clone()
    }
}
impl State {
    pub(crate) fn rolled_back(&self) -> bool {
        self.rolled_back_flag.load(Ordering::Acquire)
    }
    pub(crate) fn rollback_reason(&self) -> Option<String> {
        if !self.rolled_back_flag.load(Ordering::Acquire) {
            return None;
        }
        let reason = self
            .window
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reason
            .clone();
        Some(if reason.is_empty() {
            "automatic rollback triggered".into()
        } else {
            reason
        })
    }
    pub fn is_expired(&self) -> bool {
        let Some(exp) = self.expires_at_unix else {
            return false;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        now >= exp
    }
    pub fn fallback_backend(&self) -> Option<&str> {
        self.fallback_backend.as_deref()
    }
    pub fn enforce(&self, backend: String) -> String {
        if (self.rolled_back_flag.load(Ordering::Acquire) || self.is_expired())
            && let Some(fallback) = &self.fallback_backend
        {
            return fallback.clone();
        }
        backend
    }
    pub fn force_rollback(&self) {
        if self.policy.rollback.is_some() {
            let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
            window.rolled_back = true;
            window.reason = "persisted rollback".into();
            self.rolled_back_flag.store(true, Ordering::Release);
        }
    }
    pub fn select(&self, request: &crate::script::RequestData) -> String {
        self.select_at(request, self.cursor.fetch_add(1, Ordering::Relaxed))
    }
    pub fn select_at(&self, request: &crate::script::RequestData, cursor: u64) -> String {
        // P21a: Lock-free, zero-parse rollout selection using atomic rollback/stage
        // flags, pre-parsed cohort Key, and pre-resolved stage weight tables.
        if (self.rolled_back_flag.load(Ordering::Acquire) || self.is_expired())
            && let Some(fallback) = &self.fallback_backend
        {
            return fallback.clone();
        }
        let stage = self.current_stage.load(Ordering::Acquire);
        let table = self.step_tables.get(stage).unwrap_or(&self.default_table);
        if table.total == 0 {
            return table
                .entries
                .last()
                .map(|(b, _)| b.clone())
                .unwrap_or_default();
        }
        if let Some(key) = &self.cohort_key {
            use sha2::{Digest, Sha256};
            let value = key.value(request, &request.claims);
            let value = if value.is_empty() {
                &request.remote_addr
            } else {
                &value
            };
            let mut digest = Sha256::new();
            digest.update(self.policy.revision.as_bytes());
            digest.update([0]);
            digest.update(value.as_bytes());
            let hash: [u8; 32] = digest.finalize().into();
            let raw = u64::from_be_bytes(hash[..8].try_into().unwrap());
            let mut n = cohort_bucket(raw, table.total, table.cohort_hash);
            for (backend, weight) in &table.entries {
                if n < u64::from(*weight) {
                    return backend.clone();
                }
                n -= u64::from(*weight);
            }
            return table
                .entries
                .last()
                .map(|(b, _)| b.clone())
                .unwrap_or_default();
        }
        match &table.smooth {
            SmoothSchedule::Precomputed(schedule) => {
                let idx = schedule[(cursor % schedule.len() as u64) as usize] as usize;
                table.entries[idx].0.clone()
            }
            SmoothSchedule::Dynamic {
                effective,
                total,
                current,
            } => {
                let mut current = current.lock().unwrap_or_else(|e| e.into_inner());
                let mut best_idx = 0usize;
                let mut best_weight = i128::MIN;
                for (idx, (&eff, cur)) in effective.iter().zip(current.iter_mut()).enumerate() {
                    if eff == 0 {
                        continue;
                    }
                    *cur += eff;
                    if *cur > best_weight {
                        best_weight = *cur;
                        best_idx = idx;
                    }
                }
                current[best_idx] -= *total;
                table.entries[best_idx].0.clone()
            }
        }
    }
    pub fn completed(&self, backend: &str, failed: bool, elapsed: Duration, stage: usize) -> bool {
        self.completed_in_window(backend, failed, elapsed, stage, self.window_epoch())
    }
    pub fn completed_in_window(
        &self,
        backend: &str,
        failed: bool,
        elapsed: Duration,
        stage: usize,
        window_epoch: u64,
    ) -> bool {
        // P31: Lock-free early exit for stable/fallback traffic, rolled-back states,
        // and stale windows (avoids self.progress.lock() on ~90-99% of completions).
        let Some(rule) = &self.policy.rollback else {
            return false;
        };
        if self.rolled_back_flag.load(Ordering::Acquire)
            || self.backends.get(&rule.fallback).map(String::as_str) == Some(backend)
            || stage != self.current_stage.load(Ordering::Acquire)
            || window_epoch != self.window_epoch.load(Ordering::Acquire)
            || !self.policy.backends.iter().any(|target| {
                self.backends.get(&target.service).map(String::as_str) == Some(backend)
            })
        {
            return false;
        }
        let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if stage != progress.stage || window_epoch != self.window_epoch.load(Ordering::Acquire) {
            return false;
        }
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if window.rolled_back {
            return false;
        }
        let now = Instant::now();
        let slow = rule
            .max_p95_ms
            .is_some_and(|limit| elapsed > Duration::from_millis(limit));
        window.samples.push_back((now, failed, slow));
        window.totals.count += 1;
        window.totals.errors += u64::from(failed);
        window.totals.slow += u64::from(slow);
        window.prune(now, rule, self.min_window_cap);
        let samples = window.totals;
        if samples.count < rule.min_requests as u64 {
            return false;
        }
        let error_limit = u128::from(samples.errors) * 10_000
            >= u128::from(samples.count) * u128::from(rule.effective_error_basis_points());
        let latency_limit = rule.exceeds_latency_slo(samples);
        if error_limit || latency_limit {
            window.rolled_back = true;
            self.rolled_back_flag.store(true, Ordering::Release);
            window.reason = if error_limit {
                "error threshold".into()
            } else {
                format!("p{} threshold", rule.effective_latency_percentile())
            };
            return true;
        }
        false
    }
    fn current_window(&self) -> std::sync::MutexGuard<'_, Window> {
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rule) = &self.policy.rollback {
            window.prune(Instant::now(), rule, self.min_window_cap);
        }
        window
    }
    pub fn diagnostic(&self) -> serde_json::Value {
        let (progress, rolled_back, reason, samples) = {
            let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            let w = self.current_window();
            (
                progress.clone(),
                w.rolled_back,
                w.reason.clone(),
                w.totals.count,
            )
        };
        serde_json::json!({
            "kind": self.kind,
            "policy": self.policy,
            "rolled_back": rolled_back,
            "reason": reason,
            "samples": samples,
            "release": self.progress_diagnostic_at(&progress),
        })
    }
}

#[cfg(test)]
mod tests;
