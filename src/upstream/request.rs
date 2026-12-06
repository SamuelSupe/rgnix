use serde::Serialize;
use std::{collections::BTreeSet, path::PathBuf, time::Duration};

/// Upload storage and retry policy for the Hyper proxy. Tries includes the first attempt.
#[derive(Clone, Debug, Serialize)]
pub struct RequestPolicy {
    pub configured: bool,
    pub buffering: bool,
    pub buffer_size: usize,
    pub temp_path: PathBuf,
    pub next: BTreeSet<String>,
    pub tries: usize,
    pub timeout: Duration,
    pub backoff: Duration,
}
impl Default for RequestPolicy {
    fn default() -> Self {
        Self {
            configured: false,
            buffering: true,
            buffer_size: 16 * 1024,
            temp_path: std::env::temp_dir(),
            next: ["error".into(), "timeout".into()].into(),
            tries: 0,
            timeout: Duration::ZERO,
            backoff: Duration::ZERO,
        }
    }
}
impl RequestPolicy {
    pub(crate) fn failed_status(&self, status: u16) -> bool {
        matches!(status, 500 | 502 | 503 | 504 | 429)
            && self.next.contains(&format!("http_{status}"))
    }
    pub fn retries(&self) -> bool {
        self.tries != 1 && !self.next.is_empty()
    }
}
