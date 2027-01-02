//! Fast-plan-only script engine used when `rgnix` is built without the `wasm-jit` feature.
//!
//! Declarative `params.json` experiments and `FastRequestPlan`-eligible RGL routing scripts run
//! natively with zero Wasmtime/Cranelift code generation; raw `.wasm` binaries and scripts that
//! require the Wasmtime JIT return a clear diagnostic error.

use super::{
    PluginAbi, PluginConfig, PluginFormat, RequestData, RequestOutcome, ResponseOutcome, fast,
    has_wasm_magic,
};
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    io::Read,
    path::Path,
    sync::{Arc, Mutex, Weak},
};

pub struct Compiler {
    pub(crate) changed: tokio::sync::Notify,
    pub(crate) generation: std::sync::atomic::AtomicU64,
    cache: Mutex<HashMap<[u8; 32], Weak<CompiledScript>>>,
}

pub struct CompiledScript {
    pub digest: String,
    pub abi: PluginAbi,
    pub has_response_hook: bool,
    pub uses_backend_health: bool,
    pub(crate) fast_request: Option<Arc<fast::FastRequestPlan>>,
}

pub struct Execution;

impl Drop for Execution {
    fn drop(&mut self) {}
}

impl Compiler {
    pub fn new() -> Result<Self> {
        Ok(Self {
            changed: tokio::sync::Notify::new(),
            generation: std::sync::atomic::AtomicU64::new(0),
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn for_runtime(max_plugin_instances: usize) -> Result<Self> {
        ensure!(
            (1..=1_000_000).contains(&max_plugin_instances),
            "max-plugin-instances must be 1..1000000"
        );
        Self::new()
    }

    pub fn load(&self, path: &Path) -> Result<Arc<CompiledScript>> {
        let max_bytes = super::artifact::max_artifact_bytes();
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .with_context(|| path.display().to_string())?
            .take(max_bytes as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= max_bytes,
            "plugin input exceeds {max_bytes} bytes"
        );
        self.from_bytes(&bytes, path.extension().is_some_and(|s| s == "wasm"))
            .with_context(|| path.display().to_string())
    }

    pub fn from_bytes(&self, bytes: &[u8], wasm: bool) -> Result<Arc<CompiledScript>> {
        let max_bytes = super::artifact::max_artifact_bytes();
        ensure!(
            bytes.len() <= max_bytes,
            "plugin input exceeds {max_bytes} bytes"
        );
        if wasm || has_wasm_magic(bytes) {
            bail!("Wasm plugins require building rgnix with `--features wasm-jit`");
        }
        let mut digest = Sha256::new();
        digest.update([0u8]);
        digest.update(bytes);
        let key: [u8; 32] = digest.finalize().into();
        if let Some(existing) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .and_then(Weak::upgrade)
        {
            return Ok(existing);
        }
        let source = std::str::from_utf8(bytes)?;
        let Some(fast_plan) = fast::FastRequestPlan::compile(source) else {
            bail!(
                "RGL script requires Wasmtime JIT execution; rebuild with `--features wasm-jit` or use declarative params.json / fast-plan RGL"
            );
        };
        let compiled = Arc::new(CompiledScript {
            digest: hex_digest(&key),
            abi: PluginAbi::V1,
            has_response_hook: false,
            uses_backend_health: source.contains("backend.healthy"),
            fast_request: Some(fast_plan),
        });
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, v| v.strong_count() > 0);
        cache.insert(key, Arc::downgrade(&compiled));
        Ok(compiled)
    }

    #[allow(dead_code)]
    pub(crate) fn cached(&self, key: &[u8; 32]) -> Result<Option<Result<Arc<CompiledScript>>>> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("compiler cache poisoned"))?;
        Ok(cache.get(key).and_then(Weak::upgrade).map(Ok))
    }

    #[allow(dead_code)]
    pub(crate) fn for_tenant(
        self: &Arc<Self>,
        _namespace: &str,
        bytes: &[u8],
        format: PluginFormat,
        _per_minute: u32,
        _wait: bool,
    ) -> Result<Arc<CompiledScript>> {
        self.from_bytes(bytes, format.is_wasm())
    }
}

impl CompiledScript {
    #[allow(dead_code)]
    pub(crate) fn has_reuse_template(&self) -> bool {
        false
    }

    pub fn request(
        &self,
        request: impl Into<Arc<RequestData>>,
    ) -> Result<(Execution, RequestOutcome)> {
        self.request_with_config(request.into(), None)
    }

    pub fn request_with_config(
        &self,
        request: Arc<RequestData>,
        config: Option<Arc<PluginConfig>>,
    ) -> Result<(Execution, RequestOutcome)> {
        let outcome = self.eval_request_fast(request, config)?;
        Ok((Execution, outcome))
    }

    pub fn eval_request_fast(
        &self,
        request: Arc<RequestData>,
        config: Option<Arc<PluginConfig>>,
    ) -> Result<RequestOutcome> {
        let Some(plan) = &self.fast_request else {
            bail!("script requires `--features wasm-jit`");
        };
        let health = |alias: &str| request.backend_health.get(alias).copied().unwrap_or(false);
        plan.eval_request_with_config(&request, config.as_deref(), Some(&health))
    }

    pub fn response_stateless(
        &self,
        _status: u16,
        _headers: &http::HeaderMap,
        _phase_ctx: Option<&[u8]>,
        _config: Option<Arc<PluginConfig>>,
    ) -> Result<ResponseOutcome> {
        Ok(ResponseOutcome::default())
    }
}

impl Execution {
    pub fn response(
        &mut self,
        _status: u16,
        _headers: BTreeMap<String, String>,
    ) -> Result<ResponseOutcome> {
        Ok(ResponseOutcome::default())
    }

    pub fn response_headers(
        &mut self,
        _status: u16,
        _headers: &http::HeaderMap,
    ) -> Result<ResponseOutcome> {
        Ok(ResponseOutcome::default())
    }
}

pub fn read_source(path: &Path) -> Result<String> {
    let mut source = String::new();
    std::fs::File::open(path)?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut source)?;
    ensure!(source.len() <= 1024 * 1024, "script exceeds 1 MiB");
    Ok(source)
}

fn hex_digest(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
