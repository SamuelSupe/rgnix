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
    pub error_percent: u32,
    pub window_seconds: u64,
    pub max_p95_ms: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub revision: String,
    pub backends: Vec<Target>,
    pub mirror: Option<Mirror>,
    pub rollback: Option<Rollback>,
    #[serde(default)]
    pub steps: Vec<Step>,
    pub cohort: Option<String>,
    #[serde(default)]
    pub metric_gates: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric_rollback: Option<metrics::Rollback>,
}
impl Policy {
    pub fn parse(value: &str) -> Result<Self> {
        let policy: Self = serde_json::from_str(value)?;
        ensure!(
            !policy.revision.is_empty() && policy.revision.len() <= 64,
            "traffic revision requires 1..64 bytes"
        );
        ensure!(
            (1..=8).contains(&policy.backends.len())
                && policy.backends.iter().all(|b| b.weight <= 10000)
                && policy.backends.iter().map(|b| b.weight).sum::<u32>() > 0,
            "traffic requires 1..8 backends and positive total weight"
        );
        let mut unique = std::collections::BTreeSet::new();
        for backend in &policy.backends {
            ensure!(unique.insert(&backend.service), "duplicate traffic backend");
        }
        if let Some(m) = &policy.mirror {
            ensure!(
                m.percent <= 100
                    && m.max_body_bytes <= 1024 * 1024
                    && (1..=10000).contains(&m.timeout_ms),
                "invalid mirror percentage/body/timeout"
            );
        }
        if let Some(r) = &policy.rollback {
            ensure!(
                unique.contains(&r.fallback)
                    && (1..=10000).contains(&r.min_requests)
                    && (1..=100).contains(&r.error_percent)
                    && (1..=3600).contains(&r.window_seconds)
                    && r.max_p95_ms.is_none_or(|v| (1..=3600000).contains(&v)),
                "invalid rollback thresholds or fallback"
            );
        }
        if let Some(key) = &policy.cohort {
            let key = crate::traffic::Key::parse(key)?;
            ensure!(
                !matches!(key, crate::traffic::Key::Route),
                "cohort requires a client-specific key"
            );
        }
        ensure!(
            policy.steps.len() <= 16 && policy.metric_gates.len() <= 8,
            "at most 16 rollout stages and 8 metric gates"
        );
        ensure!(
            policy.metric_gates.is_empty()
                || !policy.steps.is_empty()
                || policy.metric_rollback.is_some(),
            "metric gates require rollout steps or metric rollback"
        );
        if let Some(rule) = &policy.metric_rollback {
            ensure!(
                policy.rollback.is_some() && !policy.metric_gates.is_empty(),
                "metric rollback requires metric gates and a rollback fallback"
            );
            rule.validate()?;
        }
        for step in &policy.steps {
            ensure!(
                policy.rollback.is_some(),
                "staged rollouts require rollback thresholds and fallback"
            );
            ensure!(
                step.duration_seconds <= 86400 && step.min_requests <= 10000,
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
        Ok(policy)
    }
    pub fn services(&self) -> impl Iterator<Item = &str> {
        self.backends
            .iter()
            .map(|b| b.service.as_str())
            .chain(self.mirror.iter().map(|m| m.service.as_str()))
    }
}
#[derive(Default)]
pub struct Rollouts {
    states: Mutex<BTreeMap<String, Arc<State>>>,
}
pub struct State {
    pub policy: Policy,
    pub kind: String,
    pub owner: String,
    pub uid: String,
    pub backends: BTreeMap<String, String>,
    cohort_key: Option<crate::traffic::Key>,
    fallback_backend: Option<String>,
    default_table: (Vec<(String, u32)>, u64),
    step_tables: Vec<(Vec<(String, u32)>, u64)>,
    rolled_back_flag: AtomicBool,
    current_stage: AtomicUsize,
    cursor: AtomicU64,
    window: Mutex<Window>,
    progress: Mutex<Progress>,
    metric_failures: Mutex<metrics::Failures>,
}
#[derive(Default)]
struct Window {
    samples: VecDeque<(Instant, bool, u64)>,
    totals: Samples,
    rolled_back: bool,
    reason: String,
}
impl Window {
    fn prune(&mut self, now: Instant, rule: &Rollback) {
        while self
            .samples
            .front()
            .is_some_and(|s| now.duration_since(s.0).as_secs() > rule.window_seconds)
            || self.samples.len() > 10000
        {
            let (_, failed, elapsed) = self.samples.pop_front().unwrap();
            self.totals.count -= 1;
            self.totals.errors -= u64::from(failed);
            self.totals.slow -= u64::from(rule.max_p95_ms.is_some_and(|limit| elapsed > limit));
        }
    }
}
impl Rollouts {
    pub fn active(&self) -> Vec<Arc<State>> {
        self.states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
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
                    .and_then(|r| backends.get(&r.fallback).cloned());
                let default_entries: Vec<(String, u32)> = policy
                    .backends
                    .iter()
                    .map(|t| (backends[&t.service].clone(), t.weight))
                    .collect();
                let default_total = default_entries.iter().map(|(_, w)| u64::from(*w)).sum();
                let step_tables = policy
                    .steps
                    .iter()
                    .map(|step| {
                        let entries: Vec<(String, u32)> = policy
                            .backends
                            .iter()
                            .map(|t| (backends[&t.service].clone(), step.weights[&t.service]))
                            .collect();
                        let total = entries.iter().map(|(_, w)| u64::from(*w)).sum();
                        (entries, total)
                    })
                    .collect();
                Arc::new(State {
                    kind: kind.into(),
                    owner: owner.into(),
                    uid: uid.into(),
                    policy,
                    backends,
                    cohort_key,
                    fallback_backend,
                    default_table: (default_entries, default_total),
                    step_tables,
                    rolled_back_flag: AtomicBool::new(false),
                    current_stage: AtomicUsize::new(0),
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
    pub fn enforce(&self, backend: String) -> String {
        if self.rolled_back_flag.load(Ordering::Acquire)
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
        if self.rolled_back_flag.load(Ordering::Acquire)
            && let Some(fallback) = &self.fallback_backend
        {
            return fallback.clone();
        }
        let stage = self.current_stage.load(Ordering::Acquire);
        let (table, total) = self.step_tables.get(stage).unwrap_or(&self.default_table);
        let mut n = if let Some(key) = &self.cohort_key {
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
            u64::from_be_bytes(hash[..8].try_into().unwrap()) % 10000 * *total / 10000
        } else {
            cursor % *total
        };
        for (backend, weight) in table {
            if n < u64::from(*weight) {
                return backend.clone();
            }
            n -= u64::from(*weight);
        }
        table.last().map(|(b, _)| b.clone()).unwrap_or_default()
    }
    pub fn completed(&self, backend: &str, failed: bool, elapsed: Duration, stage: usize) -> bool {
        let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        if stage != progress.stage {
            return false;
        }
        let Some(rule) = &self.policy.rollback else {
            return false;
        };
        if self.backends[&rule.fallback] == backend
            || !self
                .policy
                .backends
                .iter()
                .any(|target| self.backends[&target.service] == backend)
        {
            return false;
        }
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        if window.rolled_back {
            return false;
        }
        let now = Instant::now();
        let elapsed = elapsed.as_millis().min(u64::MAX as u128) as u64;
        window.samples.push_back((now, failed, elapsed));
        window.totals.count += 1;
        window.totals.errors += u64::from(failed);
        window.totals.slow += u64::from(rule.max_p95_ms.is_some_and(|limit| elapsed > limit));
        window.prune(now, rule);
        let samples = window.totals;
        if samples.count < rule.min_requests as u64 {
            return false;
        }
        let error_limit = samples.errors * 100 >= samples.count * u64::from(rule.error_percent);
        // Nearest-rank p95 exceeds the limit exactly when more than floor(n/20)
        // samples exceed it; retaining their count avoids sorting every request.
        let latency_limit = rule.max_p95_ms.is_some() && samples.slow > samples.count / 20;
        if error_limit || latency_limit {
            window.rolled_back = true;
            self.rolled_back_flag.store(true, Ordering::Release);
            window.reason = if error_limit {
                "error threshold"
            } else {
                "p95 threshold"
            }
            .into();
            return true;
        }
        false
    }
    pub fn diagnostic(&self) -> serde_json::Value {
        let w = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let mut result = serde_json::json!({"kind":self.kind,"policy":self.policy,"rolled_back":w.rolled_back,"reason":w.reason,"samples":w.samples.len()});
        drop(w);
        result["release"] = self.progress_diagnostic();
        result
    }
}

#[cfg(test)]
mod tests;
