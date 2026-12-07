use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
};

pub const MAX_PLUGIN_CONFIG_BYTES: usize = 256 * 1024;
pub const MAX_ALLOWED_METRICS: usize = 16;
pub const MAX_V2_FUEL: u64 = 1_000_000;

#[derive(Clone, Debug)]
pub struct PluginConfig {
    pub json: Arc<[u8]>,
    pub lookup: Arc<HashMap<Box<str>, Box<str>>>,
    pub digest: [u8; 32],
    pub allowed_metrics: Arc<BTreeSet<Box<str>>>,
    pub fuel: Option<u64>,
}

impl Default for PluginConfig {
    fn default() -> Self {
        Self {
            json: Arc::from(*b"{}"),
            lookup: Arc::new(HashMap::new()),
            digest: Sha256::digest(b"{}").into(),
            allowed_metrics: Arc::new(BTreeSet::new()),
            fuel: None,
        }
    }
}

impl PluginConfig {
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() <= MAX_PLUGIN_CONFIG_BYTES,
            "plugin_config exceeds 256 KiB"
        );
        let value: serde_json::Value =
            serde_json::from_slice(bytes).context("plugin_config must be valid JSON")?;
        Self::from_value(&value, None)
    }

    pub fn from_value(
        value: &serde_json::Value,
        lookup_override: Option<&serde_json::Value>,
    ) -> Result<Self> {
        let canonical = serde_json::to_vec(value)?;
        ensure!(
            canonical.len() <= MAX_PLUGIN_CONFIG_BYTES,
            "plugin_config exceeds 256 KiB"
        );
        let mut table = HashMap::new();
        let lookup_source = lookup_override.unwrap_or(value);
        if let Some(obj) = lookup_source.as_object() {
            for (k, v) in obj {
                if let Some(scalar) = json_scalar(v) {
                    table.insert(Box::from(k.as_str()), Box::from(scalar.as_str()));
                }
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(&canonical);
        if let Some(extra) = lookup_override {
            let extra_bytes = serde_json::to_vec(extra)?;
            ensure!(
                canonical.len().saturating_add(extra_bytes.len()) <= 2 * MAX_PLUGIN_CONFIG_BYTES,
                "plugin_config and configRef exceed 512 KiB"
            );
            hasher.update(b"\x00");
            hasher.update(&extra_bytes);
        }
        Ok(Self {
            json: Arc::from(canonical),
            lookup: Arc::new(table),
            digest: hasher.finalize().into(),
            allowed_metrics: Arc::new(BTreeSet::new()),
            fuel: None,
        })
    }

    pub fn with_policy(mut self, metrics: &[String], fuel: Option<u64>) -> Result<Self> {
        ensure!(
            metrics.len() <= MAX_ALLOWED_METRICS,
            "at most {MAX_ALLOWED_METRICS} plugin metrics may be declared"
        );
        let mut set: BTreeSet<Box<str>> = BTreeSet::new();
        for name in metrics {
            ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(
                        |b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
                    ),
                "invalid plugin metric name {name}"
            );
            set.insert(Box::from(name.as_str()));
        }
        if let Some(f) = fuel {
            ensure!(
                (10_000..=MAX_V2_FUEL).contains(&f),
                "plugin fuel budget must be 10000..={MAX_V2_FUEL}"
            );
        }
        let mut hasher = Sha256::new();
        hasher.update(self.digest);
        for name in &set {
            hasher.update(name.as_bytes());
            hasher.update([0]);
        }
        if let Some(f) = fuel {
            hasher.update(f.to_le_bytes());
        }
        self.allowed_metrics = Arc::new(set);
        self.fuel = fuel;
        self.digest = hasher.finalize().into();
        Ok(self)
    }

    #[inline]
    pub fn lookup(&self, key: &str) -> Option<&str> {
        self.lookup.get(key).map(|v| &**v)
    }
}

fn json_scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
