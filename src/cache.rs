use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

pub(crate) mod storage;
#[cfg(test)]
pub(crate) use storage::metadata;
pub(crate) use storage::{
    FillToken, Hit, MemoryHit, ReaderLease, Writer, Zone, digest, initial_age,
    metadata_with_policy_headers, now,
};

pub const DEFAULT_CACHE_KEY: &str = "$scheme$proxy_host$request_uri";
pub(crate) const MAX_CACHE_KEY_LEN: usize = 8192;

pub(crate) fn max_cache_key_len() -> usize {
    crate::proxy::max_uri_bytes().max(MAX_CACHE_KEY_LEN)
}

pub(crate) fn cache_touch_bucket_ms() -> u64 {
    static MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *MS.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_PLAIN_CACHE_TOUCH_INTERVAL_MS",
            5000u64,
            100,
            60_000,
        )
    })
}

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
            key: DEFAULT_CACHE_KEY.into(),
            valid: BTreeMap::new(),
            bypass: vec![],
            no_cache: vec![],
            lock: false,
            lock_timeout: Duration::from_secs(5),
            stale: vec![],
        }
    }
}
