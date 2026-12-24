use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

pub(crate) mod storage;
#[cfg(test)]
pub(crate) use storage::metadata;
pub(crate) use storage::{
    FillToken, Hit, MemoryHit, ReaderLease, Writer, Zone, digest, initial_age,
    metadata_with_policy_headers, now,
};

/// A process-owned disk cache zone. Its files are private to rgnix, not NGINX's cache format.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct ZoneConfig {
    pub name: String,
    pub path: PathBuf,
    pub keys_size: u64,
    pub max_size: u64,
    pub inactive: Duration,
    pub levels: Vec<usize>,
}

/// Inherited proxy response buffering and cache policy, disabled for caching until a zone is selected.
#[derive(Clone, Debug, Serialize)]
pub struct Policy {
    pub configured: bool,
    pub buffering: bool,
    pub buffers: usize,
    pub buffer_size: usize,
    pub max_temp_file_size: u64,
    pub temp_path: PathBuf,
    pub cache: Option<String>,
    pub zone: Option<ZoneConfig>,
    pub key: String,
    pub valid: BTreeMap<u16, Duration>,
    pub bypass: Vec<String>,
    pub no_cache: Vec<String>,
    pub lock: bool,
    pub lock_timeout: Duration,
    pub stale: Vec<String>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            configured: false,
            buffering: true,
            buffers: 8,
            buffer_size: 4096,
            max_temp_file_size: 1024 * 1024 * 1024,
            temp_path: std::env::temp_dir(),
            cache: None,
            zone: None,
            key: "$scheme$proxy_host$request_uri".into(),
            valid: BTreeMap::new(),
            bypass: vec![],
            no_cache: vec![],
            lock: false,
            lock_timeout: Duration::from_secs(5),
            stale: vec![],
        }
    }
}
