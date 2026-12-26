use super::*;
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub weights: BTreeMap<String, u32>,
    pub duration_seconds: u64,
    #[serde(default = "minimum")]
    pub min_requests: usize,
    #[serde(default)]
    pub approval: bool,
}
fn minimum() -> usize {
    20
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) struct Samples {
    pub count: u64,
    pub errors: u64,
    pub slow: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub revision: String,
    pub policy_hash: String,
    pub stage: usize,
    pub started_at: i64,
    pub paused: bool,
    pub approved_stage: Option<usize>,
    pub promoted: bool,
}
impl State {
    #[cfg(test)]
    pub(crate) fn sample_key(&self) -> String {
        self.sample_key_at(&self.progress())
    }
    pub(crate) fn sample_key_at(&self, progress: &Progress) -> String {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(
                    &self.kind,
                    &self.owner,
                    &self.uid,
                    self.policy_hash(),
                    progress.stage,
                    progress.started_at
                ))
                .unwrap()
            )
        )
    }
    #[cfg(test)]
    pub(crate) fn sample_report(&self) -> (String, Samples) {
        let (key, samples, _) = self.sample_report_with_progress();
        (key, samples)
    }
    pub(crate) fn sample_report_with_progress(&self) -> (String, Samples, Progress) {
        // Keep the same lock order as sync_progress so a stage transition cannot
        // associate the next window's totals with the previous stage's key.
        let (progress, samples) = {
            let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            let samples = self.current_window().totals;
            (progress.clone(), samples)
        };
        (self.sample_key_at(&progress), samples, progress)
    }
    pub fn policy_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&self.policy).unwrap())
        )
    }
    pub fn progress(&self) -> Progress {
        self.progress
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn stage(&self) -> usize {
        self.current_stage.load(Ordering::Acquire)
    }
    pub fn window_epoch(&self) -> u64 {
        self.window_epoch.load(Ordering::Acquire)
    }
    pub fn observation_window(&self) -> (usize, u64) {
        let progress = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        (progress.stage, self.window_epoch.load(Ordering::Acquire))
    }
    pub(crate) fn parse_progress(&self, value: Option<&str>) -> Result<Option<Progress>> {
        let progress = if let Some(value) = value {
            let progress: Progress = serde_json::from_str(value)?;
            if progress.revision != self.policy.revision
                || progress.policy_hash != self.policy_hash()
            {
                return Ok(None);
            }
            ensure!(
                progress.stage < self.policy.steps.len().max(1)
                    && progress.started_at >= 0
                    && progress
                        .approved_stage
                        .is_none_or(|stage| stage < self.policy.steps.len().max(1)),
                "invalid rollout progress"
            );
            progress
        } else {
            Progress::default()
        };
        Ok(Some(progress))
    }
    pub fn sync_progress(&self, value: Option<&str>) -> Result<()> {
        let Some(progress) = self.parse_progress(value)? else {
            return Ok(());
        };
        let mut current = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        let changed = current.stage != progress.stage
            || current.started_at != progress.started_at
            || (current.paused && !progress.paused);
        self.current_stage.store(progress.stage, Ordering::Release);
        *current = progress;
        if changed {
            self.window_epoch.fetch_add(1, Ordering::AcqRel);
            let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
            window.samples.clear();
            window.totals = Samples::default();
        }
        Ok(())
    }
    pub fn stage_weights(&self) -> Vec<Target> {
        self.stage_weights_at(self.stage())
    }
    fn stage_weights_at(&self, stage: usize) -> Vec<Target> {
        let weights = self.policy.steps.get(stage).map(|step| &step.weights);
        self.policy
            .backends
            .iter()
            .map(|target| Target {
                service: target.service.clone(),
                weight: weights.map_or(target.weight, |w| w[&target.service]),
            })
            .collect()
    }
    pub(crate) fn next_progress(
        &self,
        mut progress: Progress,
        now: i64,
        gates_pass: bool,
        samples: Option<Samples>,
    ) -> Option<Progress> {
        if self.policy.steps.is_empty() {
            return None;
        }
        if progress.started_at == 0 {
            return Some(Progress {
                revision: self.policy.revision.clone(),
                policy_hash: self.policy_hash(),
                started_at: now,
                ..Default::default()
            });
        }
        if progress.revision != self.policy.revision || progress.policy_hash != self.policy_hash() {
            return None;
        }
        let step = self.policy.steps.get(progress.stage)?;
        if progress.paused
            || progress.promoted
            || !gates_pass
            || i128::from(now) - i128::from(progress.started_at) < i128::from(step.duration_seconds)
            || (step.approval && progress.approved_stage != Some(progress.stage))
        {
            return None;
        }
        if self.rolled_back() {
            return None;
        }
        let samples = samples?;
        if samples.count < step.min_requests as u64 {
            return None;
        }
        if samples.count > 0
            && let Some(rule) = &self.policy.rollback
        {
            if u128::from(samples.errors) * 100
                >= u128::from(samples.count) * u128::from(rule.error_percent)
            {
                return None;
            }
            if rule.max_p95_ms.is_some() && samples.slow > samples.count / 20 {
                return None;
            }
        }
        if progress.stage + 1 == self.policy.steps.len() {
            progress.promoted = true;
        } else {
            progress.stage += 1;
            progress.started_at = now;
            progress.approved_stage = None;
        }
        Some(progress)
    }
    pub fn progress_diagnostic(&self) -> Value {
        self.progress_diagnostic_at(&self.progress())
    }
    pub(super) fn progress_diagnostic_at(&self, progress: &Progress) -> Value {
        serde_json::json!({"progress":progress,"weights":self.stage_weights_at(progress.stage),"metric_gates":self.policy.metric_gates})
    }
}
