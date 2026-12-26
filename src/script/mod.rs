pub mod agent;
#[cfg(test)]
mod agent_tests;
pub mod artifact;
pub(crate) mod budget;
mod codegen;
pub mod config;
pub use config::PluginConfig;
pub(crate) mod fast;
mod headers;
pub use headers::RequestHeaders;
pub(crate) mod json;
mod queue;
pub(crate) mod rcu;
pub(crate) mod syntax;
pub mod tools;
pub(crate) mod v2;
use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io::Read,
    path::Path,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Instant,
};
use wasmtime::{
    Caller, Config, Engine, Instance, InstanceAllocationStrategy, InstancePre, Linker, Module,
    PoolingAllocationConfig, Store, StoreLimits, StoreLimitsBuilder, Strategy,
};

pub use codegen::{
    CompileDiagnostic, CompileError, CompileOptions, compile, compile_with_options,
    extract_diagnostic,
};
const HOST_LIMIT: usize = 1024 * 1024;
pub const FUEL: u64 = 100_000;
pub const FUEL_V2: u64 = 200_000;
const MEMORY_LIMIT: usize = 8 * 1024 * 1024;
const EPOCH_TICK_MS: u64 = 5;
const EPOCH_DEADLINE_TICKS: u64 = 10; // ~50ms hard wall-clock ceiling per hook call
const FAST_RESET_MEMORY_LIMIT: usize = 256 * 1024;
const REUSE_SHARDS: usize = 16;
const REUSE_PER_SHARD: usize = 2;
pub const MAX_HOST_BYTES_V2: usize = HOST_LIMIT;
pub const WASM_MAGIC: &[u8; 4] = b"\0asm";

pub(crate) const FORBIDDEN_TRANSPORT_HEADERS: &[&str] = &[
    "connection",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "trailer",
    "te",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "http2-settings",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PluginAbi {
    #[default]
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginFormat {
    #[default]
    Rgl,
    Wasm,
}

impl PluginFormat {
    pub fn is_wasm(self) -> bool {
        matches!(self, Self::Wasm)
    }
}

pub fn has_wasm_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(WASM_MAGIC)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
}

pub fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    let trimmed: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    ensure!(!trimmed.is_empty(), "empty base64 payload");
    Ok(openssl::base64::decode_block(&trimmed)?)
}

#[derive(Debug)]
pub(crate) struct PendingCompilation(pub &'static str);
impl std::fmt::Display for PendingCompilation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for PendingCompilation {}

static EPOCH_ENGINES: OnceLock<Arc<Mutex<Vec<Weak<Engine>>>>> = OnceLock::new();

fn register_epoch_engine(engine: &Arc<Engine>) {
    let list = EPOCH_ENGINES.get_or_init(|| {
        let engines = Arc::new(Mutex::new(Vec::<Weak<Engine>>::new()));
        let bg = engines.clone();
        let _ = std::thread::Builder::new()
            .name("rgnix-wasm-epoch".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(EPOCH_TICK_MS));
                    let mut guard = bg.lock().unwrap_or_else(|e| e.into_inner());
                    guard.retain(|weak| {
                        if let Some(eng) = weak.upgrade() {
                            eng.increment_epoch();
                            true
                        } else {
                            false
                        }
                    });
                }
            });
        engines
    });
    let mut guard = list.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|w| w.strong_count() > 0);
    guard.push(Arc::downgrade(engine));
}

pub struct Compiler {
    pub(crate) changed: tokio::sync::Notify,
    pub(crate) generation: std::sync::atomic::AtomicU64,
    engine: Arc<Engine>,
    cache: Mutex<HashMap<[u8; 32], Cached>>,
    build_lock: Mutex<()>,
    queue: OnceLock<Arc<queue::Queue>>,
    warm: Mutex<VecDeque<(Instant, Arc<CompiledScript>)>>,
    reusable: Arc<Mutex<Vec<Weak<CompiledScript>>>>,
}
enum Cached {
    Ready(Weak<CompiledScript>),
    Rejected(String),
}
struct ReuseTemplate {
    initial_pages: u64,
    initial_len: usize,
    /// Prefix of initial linear memory up to the last non-zero byte; tail is all zeros.
    initial_nonzero_prefix: Box<[u8]>,
    mutable_globals: Vec<(String, wasmtime::Val)>,
}
pub struct CompiledScript {
    pub digest: String,
    pub abi: PluginAbi,
    pub has_response_hook: bool,
    pub uses_backend_health: bool,
    pub(crate) fast_request: Option<Arc<fast::FastRequestPlan>>,
    engine: Arc<Engine>,
    instance_pre: InstancePre<Host>,
    constants: Arc<str>,
    requires_memory: bool,
    reuse_template: Option<ReuseTemplate>,
    reuse_shards: Vec<Mutex<Vec<Execution>>>,
    reusable_registry: Arc<Mutex<Vec<Weak<CompiledScript>>>>,
}
static EMPTY_CLAIMS: BTreeMap<String, String> = BTreeMap::new();

/// Zero-copy shared JWT claims map for a request.
///
/// Empty claims remain `None` (avoiding heap allocation and cross-core atomic
/// refcount traffic on non-JWT requests), while verified JWT claims store the
/// shared `Arc<BTreeMap<String, String>>` returned by `Jwt::verify_arc` with
/// zero deep clones on cache hits.
#[derive(Clone, Debug, Default, Eq)]
pub struct RequestClaims(Option<Arc<BTreeMap<String, String>>>);

impl RequestClaims {
    #[inline]
    pub const fn new() -> Self {
        Self(None)
    }

    #[inline]
    pub fn from_arc(claims: Arc<BTreeMap<String, String>>) -> Self {
        if claims.is_empty() {
            Self(None)
        } else {
            Self(Some(claims))
        }
    }

    #[inline]
    pub fn as_map(&self) -> &BTreeMap<String, String> {
        self.0.as_deref().unwrap_or(&EMPTY_CLAIMS)
    }

    #[inline]
    pub fn as_arc(&self) -> Option<&Arc<BTreeMap<String, String>>> {
        self.0.as_ref()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0 = None;
    }
}

impl PartialEq for RequestClaims {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => true,
            _ => self.as_map() == other.as_map(),
        }
    }
}

impl std::ops::Deref for RequestClaims {
    type Target = BTreeMap<String, String>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_map()
    }
}

impl From<Arc<BTreeMap<String, String>>> for RequestClaims {
    #[inline]
    fn from(claims: Arc<BTreeMap<String, String>>) -> Self {
        Self::from_arc(claims)
    }
}

impl From<BTreeMap<String, String>> for RequestClaims {
    #[inline]
    fn from(claims: BTreeMap<String, String>) -> Self {
        if claims.is_empty() {
            Self(None)
        } else {
            Self(Some(Arc::new(claims)))
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RequestData {
    pub claims: RequestClaims,
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub now_ms: u64,
    pub headers: RequestHeaders,
    pub body: Option<crate::body::BodyView>,
    pub backend_health: BTreeMap<String, bool>,
    pub defense: crate::defense::DefenseContext,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum HeaderOp {
    Set(String, String),
    Append(String, String),
    Remove(String),
}
impl HeaderOp {
    pub fn name(&self) -> &str {
        match self {
            Self::Set(name, _) | Self::Append(name, _) | Self::Remove(name) => name,
        }
    }
}
/// Applies validated plugin header edits to an `http::HeaderMap`.
pub(crate) fn apply_header_ops(headers: &mut http::HeaderMap, ops: &[HeaderOp]) {
    for op in ops {
        match op {
            HeaderOp::Set(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    headers.insert(hn, hv);
                }
            }
            HeaderOp::Append(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    if hn == http::header::HOST {
                        headers.insert(hn, hv);
                    } else {
                        headers.append(hn, hv);
                    }
                }
            }
            HeaderOp::Remove(name) => {
                if let Ok(hn) = http::header::HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(hn);
                }
            }
        }
    }
}

/// Deterministic unbiased cohort bucket matching RGL `cohort.bucket(key, salt, buckets)`
/// bit-for-bit across Wasmtime, FastRequestPlan, and declarative `params.json`.
pub(crate) fn cohort_bucket_u32(key: &str, salt: &str, buckets: u32) -> u32 {
    if buckets == 0 {
        return 0;
    }
    let mut digest = Sha256::new();
    digest.update(salt.as_bytes());
    digest.update([0]);
    digest.update(key.as_bytes());
    let hash: [u8; 32] = digest.finalize().into();
    let raw = u64::from_be_bytes(hash[..8].try_into().unwrap());
    crate::rollout::cohort_bucket(raw, u64::from(buckets), crate::rollout::CohortHash::Full64)
        as u32
}

/// Extracts a JSON string at RFC 6901 `pointer` using streaming single-pass validation.
pub(crate) fn json_string_at(bytes: &[u8], pointer: &str) -> Option<String> {
    let raw = json::value_at(bytes, pointer)?;
    serde_json::from_str::<String>(raw.get()).ok()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Edits {
    pub path: Option<String>,
    pub query: Option<String>,
    pub headers: Vec<HeaderOp>,
}
impl Edits {
    pub fn set_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers.push(HeaderOp::Set(name.into(), value.into()));
    }
    pub fn append_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers
            .push(HeaderOp::Append(name.into(), value.into()));
    }
    pub fn remove_header(&mut self, name: impl Into<String>) {
        self.headers.push(HeaderOp::Remove(name.into()));
    }
    pub fn get_last(&self, name: &str) -> Option<Option<&str>> {
        let mut seen = None;
        for op in &self.headers {
            match op {
                HeaderOp::Set(k, v) | HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                    seen = Some(Some(v.as_str()));
                }
                HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                    seen = Some(None);
                }
                _ => {}
            }
        }
        seen
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplySpec {
    pub status: u16,
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
    pub reason: Option<String>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    #[default]
    Pass,
    Proxy(String),
    Reply {
        status: u16,
        headers: Vec<(String, String, bool)>,
        body: Vec<u8>,
        reason: Option<String>,
    },
}
impl Decision {
    pub fn reply(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::Reply {
            status,
            headers: Vec::new(),
            body: body.into(),
            reason: None,
        }
    }
}
#[derive(Clone, Debug, Default)]
pub struct RequestOutcome {
    pub edits: Edits,
    pub decision: Decision,
    pub mirrors: Vec<String>,
    pub fuel_used: u64,
    pub phase_ctx: Option<Box<[u8]>>,
    pub logs: Vec<(u8, String)>,
    pub dropped_logs: u64,
    pub trace_attrs: Vec<(String, String)>,
    pub metrics: Vec<(String, u64)>,
}
#[derive(Clone, Debug, Default)]
pub struct ResponseOutcome {
    pub edits: Vec<HeaderOp>,
    pub logs: Vec<(u8, String)>,
    pub dropped_logs: u64,
    pub trace_attrs: Vec<(String, String)>,
    pub metrics: Vec<(String, u64)>,
}
enum HookFn {
    V1(wasmtime::TypedFunc<(), i64>),
    V2(wasmtime::TypedFunc<(), i32>),
}

impl HookFn {
    #[inline]
    fn resolve(
        instance: &Instance,
        store: &mut Store<Host>,
        abi: PluginAbi,
        name: &str,
    ) -> Result<Self> {
        match abi {
            PluginAbi::V1 => Ok(Self::V1(
                instance.get_typed_func::<(), i64>(&mut *store, name)?,
            )),
            PluginAbi::V2 => Ok(Self::V2(
                instance.get_typed_func::<(), i32>(&mut *store, name)?,
            )),
        }
    }

    #[inline]
    fn call(&self, store: &mut Store<Host>) -> Result<i64> {
        match self {
            Self::V1(func) => func.call(store, ()),
            Self::V2(func) => Ok(i64::from(func.call(store, ())?)),
        }
    }
}

pub struct Execution {
    abi: PluginAbi,
    store: Store<Host>,
    cached_memory: Option<wasmtime::Memory>,
    cached_globals: Vec<wasmtime::Global>,
    on_request: HookFn,
    on_response: Option<HookFn>,
}
pub struct Host {
    constants: Arc<str>,
    plugin_config: Option<Arc<PluginConfig>>,
    request: Arc<RequestData>,
    guest_memory: Option<wasmtime::Memory>,
    outcome: RequestOutcome,
    decision_set: bool,
    reply_in_progress: Option<ReplySpec>,
    response: bool,
    status: u16,
    response_headers: BTreeMap<String, String>,
    response_header_map: Option<http::HeaderMap>,
    response_edits: Vec<HeaderOp>,
    phase_ctx: Option<Box<[u8]>>,
    logs: Vec<(u8, String)>,
    dropped_logs: u64,
    strings: Vec<String>,
    allocated: usize,
    limits: StoreLimits,
}

impl Compiler {
    pub fn new() -> Result<Self> {
        Self::with_pool(None)
    }
    /// Size the Wasm resource pool to the HTTP admission budget. Stores, host
    /// data and guest state remain private to each execution.
    pub fn for_runtime(max_plugin_instances: usize) -> Result<Self> {
        ensure!(
            (1..=1_000_000).contains(&max_plugin_instances),
            "max-plugin-instances must be 1..1000000"
        );
        // Two simulator permits and one serialized compilation check may run
        // while every HTTP plugin permit is occupied.
        Self::with_pool(Some(max_plugin_instances as u32 + 3))
    }
    fn with_pool(capacity: Option<u32>) -> Result<Self> {
        let mut config = Config::new();
        config
            .strategy(Strategy::Cranelift)
            .consume_fuel(true)
            .epoch_interruption(true)
            .max_wasm_stack(256 * 1024);
        if let Some(capacity) = capacity {
            let mut pool = PoolingAllocationConfig::new();
            pool.total_core_instances(capacity)
                .total_memories(capacity)
                .max_memories_per_module(1)
                .max_memory_size(MEMORY_LIMIT)
                .total_tables(capacity)
                .max_tables_per_module(1)
                .table_elements(budget::V2_MAX_TABLE_ELEMENTS as usize)
                .max_unused_warm_slots(0)
                .linear_memory_keep_resident(64 * 1024);
            config
                .memory_reservation(MEMORY_LIMIT as u64)
                .memory_guard_size(64 * 1024)
                .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
        }
        let engine = Arc::new(Engine::new(&config)?);
        register_epoch_engine(&engine);
        Ok(Self {
            changed: tokio::sync::Notify::new(),
            generation: std::sync::atomic::AtomicU64::new(0),
            engine,
            cache: Mutex::new(HashMap::new()),
            build_lock: Mutex::new(()),
            queue: OnceLock::new(),
            warm: Mutex::new(VecDeque::new()),
            reusable: Arc::new(Mutex::new(Vec::new())),
        })
    }
    pub fn load(&self, path: &Path) -> Result<Arc<CompiledScript>> {
        let bytes = read_input(path, 2 * 1024 * 1024)?;
        self.from_bytes(&bytes, path.extension().is_some_and(|s| s == "wasm"))
            .with_context(|| path.display().to_string())
    }
    pub fn from_bytes(&self, bytes: &[u8], wasm: bool) -> Result<Arc<CompiledScript>> {
        ensure!(bytes.len() <= 2 * 1024 * 1024, "plugin input exceeds 2 MiB");
        let mut digest = Sha256::new();
        digest.update([u8::from(wasm)]);
        digest.update(bytes);
        let key = digest.finalize().into();
        if let Some(result) = self.cached(&key)? {
            return result;
        }
        let _build = self
            .build_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("compiler lock poisoned"))?;
        if let Some(result) = self.cached(&key)? {
            return result;
        }
        let result = self.build(bytes, wasm);
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("compiler lock poisoned"))?;
        if let Some(Cached::Rejected(message)) = cache.get(&key) {
            bail!("{message}");
        }
        if let Some(script) = cache.get(&key).and_then(|entry| match entry {
            Cached::Ready(script) => script.upgrade(),
            Cached::Rejected(_) => None,
        }) {
            return Ok(script);
        }
        if cache
            .values()
            .filter(|entry| matches!(entry, Cached::Rejected(_)))
            .count()
            >= 128
        {
            cache.retain(
                |_, entry| matches!(entry, Cached::Ready(script) if script.strong_count() > 0),
            );
        }
        match result {
            Ok(script) => {
                cache.retain(|_, entry| match entry {
                    Cached::Ready(script) => script.strong_count() > 0,
                    Cached::Rejected(_) => true,
                });
                cache.insert(key, Cached::Ready(Arc::downgrade(&script)));
                Ok(script)
            }
            Err(error) => {
                // Never poison the negative cache with transient pooling-allocator exhaustion
                // caused by other scripts' idle reusable instances or concurrent live traffic.
                let msg = format!("{error:#}");
                let transient = msg.contains("maximum concurrent instances")
                    || msg.contains("allocation limit")
                    || msg.contains("pool") && msg.contains("exhausted");
                if !transient {
                    // Endpoint changes must not repeatedly JIT the same rejected tenant plugin.
                    cache.insert(key, Cached::Rejected(msg.chars().take(1024).collect()));
                }
                Err(error)
            }
        }
    }
    fn cached(&self, key: &[u8; 32]) -> Result<Option<Result<Arc<CompiledScript>>>> {
        let cache = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("compiler cache poisoned"))?;
        Ok(match cache.get(key) {
            Some(Cached::Ready(script)) => script.upgrade().map(Ok),
            Some(Cached::Rejected(message)) => Some(Err(anyhow::anyhow!("{message}"))),
            None => None,
        })
    }
    pub(crate) fn for_tenant(
        self: &Arc<Self>,
        namespace: &str,
        bytes: &[u8],
        format: PluginFormat,
        per_minute: u32,
        wait: bool,
    ) -> Result<Arc<CompiledScript>> {
        let wasm = format.is_wasm();
        let max_bytes = if wasm { 2 * 1024 * 1024 } else { 1024 * 1024 };
        ensure!(bytes.len() <= max_bytes, "tenant script exceeds limit");
        if wasm {
            ensure!(
                has_wasm_magic(bytes),
                "invalid Wasm plugin: missing \\0asm magic header"
            );
        } else {
            ensure!(
                !has_wasm_magic(bytes),
                "RGL plugin unexpectedly starts with Wasm magic header"
            );
        }
        let mut digest = Sha256::new();
        digest.update([u8::from(wasm)]);
        digest.update(bytes);
        let key = digest.finalize().into();
        if let Some(result) = self.cached(&key)? {
            return result;
        }
        let queue = self
            .queue
            .get_or_init(|| queue::Queue::start(Arc::downgrade(self)));
        queue.submit(key, namespace, bytes, wasm, per_minute)?;
        if wait {
            return queue.wait(self, &key);
        }
        bail!(PendingCompilation(
            "compilation pending; retaining accepted configuration while other updates proceed"
        ))
    }
    fn build(&self, bytes: &[u8], wasm: bool) -> Result<Arc<CompiledScript>> {
        let (binary, fast_request) = if wasm {
            ensure!(
                has_wasm_magic(bytes),
                "invalid Wasm binary: missing \\0asm magic header"
            );
            (bytes.to_vec(), None)
        } else {
            ensure!(
                !has_wasm_magic(bytes),
                "RGL source cannot start with \\0asm magic header"
            );
            let source = std::str::from_utf8(bytes)?;
            let binary = compile(source)?;
            let fast_request = fast::FastRequestPlan::compile(source);
            (binary, fast_request)
        };
        let mut constants = None;
        let mut declared_abi: Option<PluginAbi> = None;
        let mut saw_v1_import = false;
        let mut saw_v2_import = false;
        for payload in wasmparser::Parser::new(0).parse_all(&binary) {
            match payload? {
                wasmparser::Payload::ImportSection(imports) => {
                    for import in imports {
                        let import = import?;
                        match import.module {
                            "rgnix_v1" => saw_v1_import = true,
                            v2::MODULE => saw_v2_import = true,
                            other => {
                                anyhow::bail!("unapproved Wasm import {}::{}", other, import.name)
                            }
                        }
                    }
                }
                wasmparser::Payload::CustomSection(section) => {
                    if section.name() == "rgnix.constants" {
                        ensure!(constants.is_none(), "duplicate constant pool");
                        ensure!(
                            section.data().len() <= MEMORY_LIMIT,
                            "constant pool exceeds 8 MiB"
                        );
                        constants = Some(Arc::<str>::from(
                            std::str::from_utf8(section.data())
                                .context("constant pool is not UTF-8")?,
                        ));
                    } else if section.name() == "rgnix.abi" {
                        ensure!(declared_abi.is_none(), "duplicate rgnix.abi custom section");
                        declared_abi = Some(match section.data() {
                            b"1" | [1] => PluginAbi::V1,
                            b"2" | [2] => PluginAbi::V2,
                            _ => anyhow::bail!("unsupported rgnix.abi custom section value"),
                        });
                    }
                }
                _ => {}
            }
        }
        ensure!(
            !(saw_v1_import && saw_v2_import),
            "cannot mix rgnix_v1 and rgnix_v2 imports in one module"
        );
        let abi = match (declared_abi, saw_v1_import, saw_v2_import) {
            (Some(PluginAbi::V1), _, true) => {
                anyhow::bail!("module declares rgnix.abi=1 but imports rgnix_v2")
            }
            (Some(PluginAbi::V2), true, _) => {
                anyhow::bail!("module declares rgnix.abi=2 but imports rgnix_v1")
            }
            (Some(a), _, _) => a,
            (None, _, true) => PluginAbi::V2,
            (None, _, false) => PluginAbi::V1,
        };
        let raw_digest = format!("{:x}", Sha256::digest(&binary));
        let inspection = budget::validate(&binary, abi)?;
        let (compiled_binary, mut global_export_names) = if abi == PluginAbi::V2
            && !inspection.has_table_mutation
            && inspection.initial_memory_pages <= (FAST_RESET_MEMORY_LIMIT / 65536) as u64
        {
            if inspection.unexported_mutable_globals.is_empty() {
                (
                    std::borrow::Cow::Borrowed(binary.as_slice()),
                    inspection.exported_mutable_globals.clone(),
                )
            } else if let Ok((patched, extra_names)) =
                export_mutable_globals(&binary, &inspection.unexported_mutable_globals)
            {
                let mut names = inspection.exported_mutable_globals.clone();
                names.extend(extra_names);
                (std::borrow::Cow::Owned(patched), names)
            } else {
                (std::borrow::Cow::Borrowed(binary.as_slice()), Vec::new())
            }
        } else {
            (std::borrow::Cow::Borrowed(binary.as_slice()), Vec::new())
        };
        let can_try_reuse = match abi {
            PluginAbi::V2 => {
                !inspection.has_table_mutation
                    && inspection.initial_memory_pages <= (FAST_RESET_MEMORY_LIMIT / 65536) as u64
                    && (inspection.unexported_mutable_globals.is_empty()
                        || !global_export_names.is_empty())
            }
            PluginAbi::V1 => {
                !inspection.has_table_mutation
                    && inspection.memories == 0
                    && inspection.unexported_mutable_globals.is_empty()
                    && inspection.exported_mutable_globals.is_empty()
            }
        };
        let module = Module::from_binary(&self.engine, &compiled_binary)?;
        for import in module.imports() {
            match abi {
                PluginAbi::V1 => {
                    ensure!(
                        import.module() == "rgnix_v1"
                            && codegen::BUILTINS.iter().any(|b| b.name == import.name()),
                        "unapproved Wasm import {}::{}",
                        import.module(),
                        import.name()
                    );
                }
                PluginAbi::V2 => {
                    ensure!(
                        import.module() == v2::MODULE
                            && v2::APPROVED_IMPORTS.contains(&import.name()),
                        "unapproved Wasm import {}::{}",
                        import.module(),
                        import.name()
                    );
                }
            }
        }
        let requires_memory = match abi {
            PluginAbi::V1 => module
                .imports()
                .any(|import| matches!(import.name(), "literal" | "str.read")),
            PluginAbi::V2 => module.imports().len() > 0,
        };
        let linker = match abi {
            PluginAbi::V1 => make_linker(&self.engine)?,
            PluginAbi::V2 => v2::make_linker(&self.engine)?,
        };
        let instance_pre = linker.instantiate_pre(&module)?;
        let reuse_template = if can_try_reuse {
            let dummy_host = Host::new_empty(constants.clone().unwrap_or_default(), abi);
            let mut probe_store = Store::new(&self.engine, dummy_host);
            probe_store.limiter(|h| &mut h.limits);
            probe_store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
            probe_store.set_fuel(match abi {
                PluginAbi::V1 => FUEL,
                PluginAbi::V2 => FUEL_V2,
            })?;
            let probe_inst = match instance_pre.instantiate(&mut probe_store) {
                Ok(inst) => Some(inst),
                Err(_) => {
                    if evict_reusable_registry(&self.reusable) > 0 {
                        instance_pre.instantiate(&mut probe_store).ok()
                    } else {
                        None
                    }
                }
            };
            if let Some(probe_inst) = probe_inst {
                let mem_ok = if let Some(mem) = probe_inst.get_memory(&mut probe_store, "memory") {
                    let sz = mem.data_size(&probe_store);
                    (sz <= FAST_RESET_MEMORY_LIMIT).then(|| {
                        let raw = mem.data(&probe_store);
                        let nz_end = raw.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
                        (
                            mem.size(&probe_store),
                            raw.len(),
                            Box::<[u8]>::from(&raw[..nz_end]),
                        )
                    })
                } else if inspection.memories == 0 {
                    Some((0, 0, Box::from([])))
                } else {
                    // Private unexported linear memory cannot be zeroed or restored across requests.
                    None
                };
                if let Some((initial_pages, initial_len, initial_nonzero_prefix)) = mem_ok {
                    let mut snap_globals = Vec::with_capacity(global_export_names.len());
                    let mut globals_ok = true;
                    for gname in global_export_names.drain(..) {
                        if let Some(g) = probe_inst.get_global(&mut probe_store, &gname) {
                            let val = g.get(&mut probe_store);
                            if matches!(
                                val,
                                wasmtime::Val::I32(_)
                                    | wasmtime::Val::I64(_)
                                    | wasmtime::Val::F32(_)
                                    | wasmtime::Val::F64(_)
                            ) {
                                snap_globals.push((gname, val));
                            } else {
                                globals_ok = false;
                                break;
                            }
                        } else {
                            globals_ok = false;
                            break;
                        }
                    }
                    if globals_ok {
                        Some(ReuseTemplate {
                            initial_pages,
                            initial_len,
                            initial_nonzero_prefix,
                            mutable_globals: snap_globals,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let reuse_shards = (0..REUSE_SHARDS).map(|_| Mutex::new(Vec::new())).collect();
        let has_response_hook = module.get_export("on_response").is_some();
        let uses_backend_health = abi == PluginAbi::V1
            && module
                .imports()
                .any(|import| import.name() == "backend.healthy");
        let fast_request = (!has_response_hook).then_some(fast_request).flatten();
        let script = Arc::new(CompiledScript {
            digest: raw_digest,
            abi,
            has_response_hook,
            uses_backend_health,
            fast_request,
            engine: self.engine.clone(),
            instance_pre,
            constants: constants.unwrap_or_default(),
            requires_memory,
            reuse_template,
            reuse_shards,
            reusable_registry: self.reusable.clone(),
        });
        if script.reuse_template.is_some() {
            let mut reg = self.reusable.lock().unwrap_or_else(|e| e.into_inner());
            reg.retain(|w| w.strong_count() > 0);
            reg.push(Arc::downgrade(&script));
        }
        let _execution = script.instantiate(Arc::default(), None, None)?;
        Ok(script)
    }
}

fn read_input(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![];
    std::fs::File::open(path)
        .with_context(|| format!("read plugin {}", path.display()))?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds plugin input limit",
        path.display()
    );
    Ok(bytes)
}

pub fn read_source(path: &Path) -> Result<String> {
    Ok(String::from_utf8(read_input(path, 256 * 1024)?)?)
}

fn make_linker(engine: &Engine) -> Result<Linker<Host>> {
    let mut linker = Linker::new(engine);
    for builtin in codegen::BUILTINS {
        let name = builtin.name;
        // All v1 values cross the ABI as i64. Typed trampolines avoid boxing
        // arguments and allocating an argument vector on every host call.
        match builtin.args.len() {
            0 => linker.func_wrap("rgnix_v1", name, move |mut caller: Caller<'_, Host>| {
                host_call(&mut caller, name, &[])
            })?,
            1 => linker.func_wrap(
                "rgnix_v1",
                name,
                move |mut caller: Caller<'_, Host>, a: i64| host_call(&mut caller, name, &[a]),
            )?,
            2 => linker.func_wrap(
                "rgnix_v1",
                name,
                move |mut caller: Caller<'_, Host>, a: i64, b: i64| {
                    host_call(&mut caller, name, &[a, b])
                },
            )?,
            3 => linker.func_wrap(
                "rgnix_v1",
                name,
                move |mut caller: Caller<'_, Host>, a: i64, b: i64, c: i64| {
                    host_call(&mut caller, name, &[a, b, c])
                },
            )?,
            count => bail!("unsupported host ABI arity: {name}/{count}"),
        };
    }
    Ok(linker)
}

impl CompiledScript {
    #[cfg(test)]
    pub(crate) fn has_reuse_template(&self) -> bool {
        self.reuse_template.is_some()
    }

    fn fuel_for(&self, config: Option<&Arc<PluginConfig>>) -> u64 {
        config.and_then(|c| c.fuel).unwrap_or(match self.abi {
            PluginAbi::V1 => FUEL,
            PluginAbi::V2 => FUEL_V2,
        })
    }

    fn instantiate(
        &self,
        request: Arc<RequestData>,
        plugin_config: Option<Arc<PluginConfig>>,
        phase_ctx: Option<Box<[u8]>>,
    ) -> Result<Execution> {
        let initial = Self::request_host_bytes(&request)?;
        let fuel = self.fuel_for(plugin_config.as_ref());
        let mut host = Host::new_empty(self.constants.clone(), self.abi);
        host.plugin_config = plugin_config;
        host.request = request;
        host.phase_ctx = phase_ctx;
        host.allocated = initial;
        let mut store = Store::new(&self.engine, host);
        store.limiter(|host| &mut host.limits);
        store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
        store.set_fuel(fuel)?;
        let instance = {
            let mut last_err = None;
            let mut created = None;
            for _ in 0..4 {
                match self.instance_pre.instantiate(&mut store) {
                    Ok(instance) => {
                        created = Some(instance);
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        if self.evict_idle_reusable() == 0 {
                            break;
                        }
                    }
                }
            }
            match created {
                Some(instance) => instance,
                None => return Err(last_err.unwrap()),
            }
        };
        let cached_memory = instance.get_memory(&mut store, "memory");
        ensure!(
            !self.requires_memory || cached_memory.is_some(),
            "plugin import requires an exported memory"
        );
        let on_request = HookFn::resolve(&instance, &mut store, self.abi, "on_request")
            .with_context(|| match self.abi {
                PluginAbi::V1 => "rgnix_v1 plugin must export on_request() -> i64",
                PluginAbi::V2 => "rgnix_v2 plugin must export on_request() -> i32",
            })?;
        let on_response = if instance.get_export(&mut store, "on_response").is_some() {
            Some(HookFn::resolve(
                &instance,
                &mut store,
                self.abi,
                "on_response",
            )?)
        } else {
            None
        };
        let mut cached_globals = Vec::new();
        if let Some(tmpl) = &self.reuse_template {
            cached_globals.reserve_exact(tmpl.mutable_globals.len());
            for (name, _) in &tmpl.mutable_globals {
                if let Some(g) = instance.get_global(&mut store, name) {
                    cached_globals.push(g);
                }
            }
        }
        // Instantiation may execute a start function. No start-time edits survive into a request.
        let host = store.data_mut();
        host.guest_memory = cached_memory;
        host.clear_request_state();
        Ok(Execution {
            abi: self.abi,
            store,
            cached_memory,
            cached_globals,
            on_request,
            on_response,
        })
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
        let mut execution = self.instantiate(request, config, None)?;
        let outcome = execution.run_request_hook(false)?;
        Ok((execution, outcome))
    }

    fn evict_idle_reusable(&self) -> usize {
        evict_reusable_registry(&self.reusable_registry)
    }

    fn request_host_bytes(request: &RequestData) -> Result<usize> {
        let initial = request.method.len()
            + request.path.len()
            + request.query.len()
            + request.host.len()
            + request.remote_addr.len()
            + request.body.as_ref().map_or(0, |body| body.bytes.len())
            + request
                .claims
                .iter()
                .map(|(k, v)| k.len() + v.len() + 64)
                .sum::<usize>()
            + request.headers.host_bytes();
        ensure!(
            initial <= HOST_LIMIT,
            "request metadata exceeds plugin host limit"
        );
        Ok(initial)
    }

    fn borrow_fast(
        &self,
        request: Arc<RequestData>,
        config: Option<Arc<PluginConfig>>,
        phase_ctx: Option<Box<[u8]>>,
    ) -> Result<Execution> {
        if self.reuse_template.is_some() {
            let shard = crate::telemetry::sharded::worker_slot() % REUSE_SHARDS;
            let mut popped = self.reuse_shards[shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop();
            if popped.is_none() {
                for offset in 1..REUSE_SHARDS {
                    if let Ok(mut guard) =
                        self.reuse_shards[(shard + offset) % REUSE_SHARDS].try_lock()
                        && let Some(exec) = guard.pop()
                    {
                        popped = Some(exec);
                        break;
                    }
                }
            }
            if let Some(mut exec) = popped {
                let initial = Self::request_host_bytes(&request)?;
                let fuel = self.fuel_for(config.as_ref());
                let host = exec.store.data_mut();
                host.plugin_config = config;
                host.request = request;
                host.phase_ctx = phase_ctx;
                host.allocated = initial;
                exec.store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
                exec.store.set_fuel(fuel)?;
                return Ok(exec);
            }
        }
        self.instantiate(request, config, phase_ctx)
    }

    fn return_fast(&self, mut exec: Execution) {
        let Some(tmpl) = &self.reuse_template else {
            return;
        };
        if let Some(mem) = exec.cached_memory {
            let size = mem.size(&exec.store);
            let data = mem.data_mut(&mut exec.store);
            if size != tmpl.initial_pages
                || data.len() > FAST_RESET_MEMORY_LIMIT
                || data.len() != tmpl.initial_len
            {
                return;
            }
            let prefix_len = tmpl.initial_nonzero_prefix.len();
            if prefix_len > 0 {
                data[..prefix_len].copy_from_slice(&tmpl.initial_nonzero_prefix);
            }
            // Hardware-accelerated memset(0) on the zero-initialized tail avoids reading
            // 64..256 KiB of mostly-zero template memory on every Wasm v2 request.
            data[prefix_len..].fill(0);
        }
        if exec.cached_globals.len() != tmpl.mutable_globals.len() {
            return;
        }
        for (g, (_, val)) in exec.cached_globals.iter().zip(&tmpl.mutable_globals) {
            if g.set(&mut exec.store, *val).is_err() {
                return;
            }
        }
        let host = exec.store.data_mut();
        host.plugin_config = None;
        host.request = Arc::default();
        host.phase_ctx = None;
        host.allocated = 0;
        host.clear_request_state();

        let shard = crate::telemetry::sharded::worker_slot() % REUSE_SHARDS;
        let mut bucket = self.reuse_shards[shard]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if bucket.len() < REUSE_PER_SHARD {
            bucket.push(exec);
        }
    }

    pub fn eval_request_fast(
        &self,
        request: Arc<RequestData>,
        config: Option<Arc<PluginConfig>>,
    ) -> Result<RequestOutcome> {
        let mut execution = self.borrow_fast(request, config, None)?;
        let outcome = execution.run_request_hook(true)?;
        self.return_fast(execution);
        Ok(outcome)
    }

    pub fn response_stateless(
        &self,
        status: u16,
        headers: &http::HeaderMap,
        phase_ctx: Option<&[u8]>,
        config: Option<Arc<PluginConfig>>,
    ) -> Result<ResponseOutcome> {
        if !self.has_response_hook {
            return Ok(ResponseOutcome::default());
        }
        let mut execution =
            self.borrow_fast(Arc::default(), config, phase_ctx.map(Box::<[u8]>::from))?;
        let outcome = execution.response_headers(status, headers)?;
        self.return_fast(execution);
        Ok(outcome)
    }
}

fn evict_reusable_registry(registry: &Mutex<Vec<Weak<CompiledScript>>>) -> usize {
    let mut drained = 0usize;
    let scripts: Vec<Arc<CompiledScript>> = {
        let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
        reg.retain(|w| w.strong_count() > 0);
        reg.iter().filter_map(Weak::upgrade).collect()
    };
    for script in scripts {
        for shard in &script.reuse_shards {
            let mut vec = shard.lock().unwrap_or_else(|e| e.into_inner());
            drained += vec.len();
            vec.clear();
        }
    }
    drained
}

fn export_mutable_globals(binary: &[u8], unexported: &[u32]) -> Result<(Vec<u8>, Vec<String>)> {
    let mut existing_exports = Vec::new();
    let mut existing_names = std::collections::HashSet::new();
    let mut sections: Vec<(u8, std::ops::Range<usize>)> = Vec::new();

    for payload in wasmparser::Parser::new(0).parse_all(binary) {
        match payload? {
            wasmparser::Payload::Version { .. } | wasmparser::Payload::End(_) => {}
            wasmparser::Payload::CustomSection(s) => sections.push((0, s.range())),
            wasmparser::Payload::TypeSection(s) => sections.push((1, s.range())),
            wasmparser::Payload::ImportSection(s) => sections.push((2, s.range())),
            wasmparser::Payload::FunctionSection(s) => sections.push((3, s.range())),
            wasmparser::Payload::TableSection(s) => sections.push((4, s.range())),
            wasmparser::Payload::MemorySection(s) => sections.push((5, s.range())),
            wasmparser::Payload::GlobalSection(s) => sections.push((6, s.range())),
            wasmparser::Payload::ExportSection(s) => {
                sections.push((7, s.range()));
                for exp in s {
                    let exp = exp?;
                    let kind = match exp.kind {
                        wasmparser::ExternalKind::Func => wasm_encoder::ExportKind::Func,
                        wasmparser::ExternalKind::Table => wasm_encoder::ExportKind::Table,
                        wasmparser::ExternalKind::Memory => wasm_encoder::ExportKind::Memory,
                        wasmparser::ExternalKind::Global => wasm_encoder::ExportKind::Global,
                        wasmparser::ExternalKind::Tag => wasm_encoder::ExportKind::Tag,
                    };
                    existing_names.insert(exp.name.to_owned());
                    existing_exports.push((exp.name.to_owned(), kind, exp.index));
                }
            }
            wasmparser::Payload::StartSection { range, .. } => sections.push((8, range)),
            wasmparser::Payload::ElementSection(s) => sections.push((9, s.range())),
            wasmparser::Payload::CodeSectionStart { range, .. } => sections.push((10, range)),
            wasmparser::Payload::CodeSectionEntry(_) => {}
            wasmparser::Payload::DataSection(s) => sections.push((11, s.range())),
            wasmparser::Payload::DataCountSection { range, .. } => sections.push((12, range)),
            _ => anyhow::bail!("unsupported Wasm section for global reset rewrite"),
        }
    }

    let mut module = wasm_encoder::Module::new();
    let mut added_names = Vec::with_capacity(unexported.len());
    let mut emitted_exports = false;
    for (id, range) in sections {
        if id == 7 {
            emitted_exports = true;
            let mut exports = wasm_encoder::ExportSection::new();
            for (name, kind, index) in &existing_exports {
                exports.export(name, *kind, *index);
            }
            for &idx in unexported {
                let mut name = format!("__rgnix_mg_{idx}");
                while existing_names.contains(&name) {
                    name.push('_');
                }
                existing_names.insert(name.clone());
                exports.export(&name, wasm_encoder::ExportKind::Global, idx);
                added_names.push(name);
            }
            module.section(&exports);
        } else {
            module.section(&wasm_encoder::RawSection {
                id,
                data: &binary[range],
            });
        }
    }
    ensure!(emitted_exports, "missing Wasm export section");
    Ok((module.finish(), added_names))
}

impl Execution {
    #[inline]
    fn run_request_hook(&mut self, consume_outcome: bool) -> Result<RequestOutcome> {
        let initial_fuel = self.store.get_fuel().unwrap_or(0);
        let action = self.on_request.call(&mut self.store)?;
        let remaining_fuel = self.store.get_fuel().unwrap_or(0);
        let fuel_used = initial_fuel.saturating_sub(remaining_fuel);
        ensure!((0..=2).contains(&action), "invalid route action");
        let abi = self.abi;
        let host = self.store.data_mut();
        if action == 2
            && abi == PluginAbi::V2
            && let Some(reply) = host.reply_in_progress.take()
        {
            host.outcome.decision = Decision::Reply {
                status: reply.status,
                headers: reply.headers,
                body: reply.body,
                reason: reply.reason,
            };
        }
        let expected = if host.reply_in_progress.is_some() {
            2
        } else {
            match host.outcome.decision {
                Decision::Pass => 0,
                Decision::Proxy(_) => 1,
                Decision::Reply { .. } => 2,
            }
        };
        ensure!(
            action == expected,
            "returned route action does not match staged decision"
        );
        let mut outcome = if consume_outcome {
            let mut moved = std::mem::take(&mut host.outcome);
            // Move only phase_ctx/logs/dropped_logs; no on_response hook follows eval_request_fast.
            moved.phase_ctx = host.phase_ctx.take();
            moved
        } else {
            let mut cloned = host.outcome.clone();
            cloned.phase_ctx = host.phase_ctx.clone();
            cloned
        };
        outcome.fuel_used = fuel_used;
        outcome.logs = std::mem::take(&mut host.logs);
        outcome.dropped_logs = std::mem::take(&mut host.dropped_logs);
        Ok(outcome)
    }

    pub fn response(
        &mut self,
        status: u16,
        headers: BTreeMap<String, String>,
    ) -> Result<ResponseOutcome> {
        let mut hmap = http::HeaderMap::new();
        for (k, v) in &headers {
            if let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                http::HeaderValue::from_str(v),
            ) {
                hmap.insert(hn, hv);
            }
        }
        self.response_inner(status, headers, Some(hmap))
    }

    pub fn response_headers(
        &mut self,
        status: u16,
        headers: &http::HeaderMap,
    ) -> Result<ResponseOutcome> {
        // `response_header_map` is authoritative for both V1 and V2 response lookups;
        // skip allocating an unused legacy BTreeMap copy of all response headers.
        self.response_inner(status, BTreeMap::new(), Some(headers.clone()))
    }

    fn response_inner(
        &mut self,
        status: u16,
        headers: BTreeMap<String, String>,
        header_map: Option<http::HeaderMap>,
    ) -> Result<ResponseOutcome> {
        let Some(on_response) = &self.on_response else {
            return Ok(ResponseOutcome::default());
        };
        let extra = match &header_map {
            Some(map) => map
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 64)
                .sum(),
            None => headers.iter().map(|(k, v)| k.len() + v.len() + 64).sum(),
        };
        self.store.data_mut().charge(extra)?;
        let fuel = self
            .store
            .data()
            .plugin_config
            .as_ref()
            .and_then(|c| c.fuel)
            .unwrap_or(match self.abi {
                PluginAbi::V1 => FUEL,
                PluginAbi::V2 => FUEL_V2,
            });
        let host = self.store.data_mut();
        host.response = true;
        host.status = status;
        host.response_headers = headers;
        host.response_header_map = header_map;
        host.response_edits.clear();
        host.outcome.trace_attrs.clear();
        host.outcome.metrics.clear();
        host.logs.clear();
        host.dropped_logs = 0;
        self.store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);
        self.store.set_fuel(fuel)?;
        on_response.call(&mut self.store)?;
        let host = self.store.data_mut();
        Ok(ResponseOutcome {
            edits: std::mem::take(&mut host.response_edits),
            logs: std::mem::take(&mut host.logs),
            dropped_logs: std::mem::take(&mut host.dropped_logs),
            trace_attrs: std::mem::take(&mut host.outcome.trace_attrs),
            metrics: std::mem::take(&mut host.outcome.metrics),
        })
    }
}

#[inline]
fn overlay_tail<'a>(ops: &'a [HeaderOp], name: &str) -> (bool, Option<&'a str>, &'a [HeaderOp]) {
    for (idx, op) in ops.iter().enumerate().rev() {
        match op {
            HeaderOp::Set(k, v) if k.eq_ignore_ascii_case(name) => {
                return (false, Some(v.as_str()), &ops[idx + 1..]);
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                return (false, None, &ops[idx + 1..]);
            }
            _ => {}
        }
    }
    (true, None, ops)
}

#[inline]
fn overlay_count(base_count: usize, ops: &[HeaderOp], name: &str) -> usize {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let appends = tail
        .iter()
        .filter(|op| matches!(op, HeaderOp::Append(k, _) if k.eq_ignore_ascii_case(name)))
        .count();
    usize::from(use_base) * base_count + usize::from(set_val.is_some()) + appends
}

#[inline]
fn overlay_nth<'a>(
    base_count: usize,
    base_nth: impl FnOnce(usize) -> Option<&'a str>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a str> {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let head_len = if use_base {
        if idx < base_count {
            return base_nth(idx);
        }
        base_count
    } else if let Some(val) = set_val {
        if idx == 0 {
            return Some(val);
        }
        1
    } else {
        0
    };
    let tail_idx = idx - head_len;
    tail.iter()
        .filter_map(|op| match op {
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => Some(v.as_str()),
            _ => None,
        })
        .nth(tail_idx)
}

#[inline]
fn overlay_nth_bytes<'a>(
    base_count: usize,
    base_nth: impl FnOnce(usize) -> Option<&'a [u8]>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a [u8]> {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let head_len = if use_base {
        if idx < base_count {
            return base_nth(idx);
        }
        base_count
    } else if let Some(val) = set_val {
        if idx == 0 {
            return Some(val.as_bytes());
        }
        1
    } else {
        0
    };
    let tail_idx = idx - head_len;
    tail.iter()
        .filter_map(|op| match op {
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => Some(v.as_bytes()),
            _ => None,
        })
        .nth(tail_idx)
}

#[inline]
pub(crate) fn effective_header_count(base: &RequestHeaders, ops: &[HeaderOp], name: &str) -> usize {
    let base_count = if overlay_tail(ops, name).0 {
        base.count_raw_all(name)
    } else {
        0
    };
    overlay_count(base_count, ops, name)
}

#[inline]
pub(crate) fn effective_header_nth_bytes<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a [u8]> {
    let (use_base, _, _) = overlay_tail(ops, name);
    let base_count = if use_base {
        base.count_raw_all(name)
    } else {
        0
    };
    overlay_nth_bytes(base_count, |i| base.nth_raw_bytes(name, i), ops, name, idx)
}

#[inline]
#[allow(dead_code)]
pub(crate) fn effective_header_nth<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a str> {
    let (use_base, _, _) = overlay_tail(ops, name);
    let base_count = if use_base { base.count_all(name) } else { 0 };
    overlay_nth(base_count, |i| base.nth_all(name, i), ops, name, idx)
}

#[inline]
pub(crate) fn effective_header_byte_len(
    base: &RequestHeaders,
    ops: &[HeaderOp],
    name: &str,
) -> usize {
    let (use_base, set_val, tail) = overlay_tail(ops, name);
    let base_len: usize = if use_base {
        base.iter_all(name).map(str::len).sum()
    } else {
        0
    };
    let set_len = set_val.map_or(0, str::len);
    let tail_len: usize = tail
        .iter()
        .filter_map(|op| match op {
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => Some(v.len()),
            _ => None,
        })
        .sum();
    base_len + set_len + tail_len
}

#[inline]
pub(crate) fn effective_cookie_find<'a>(
    base: &'a RequestHeaders,
    ops: &'a [HeaderOp],
    cookie_name: &str,
) -> Option<&'a str> {
    fn find_in_header<'a>(header: &'a str, cookie_name: &str) -> Option<&'a str> {
        header
            .split(';')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| *k == cookie_name)
            .map(|(_, v)| v)
    }
    let (use_base, set_val, tail) = overlay_tail(ops, "cookie");
    if use_base {
        if let Some(v) = base.cookie(cookie_name) {
            return Some(v);
        }
    } else if let Some(v) = set_val.and_then(|h| find_in_header(h, cookie_name)) {
        return Some(v);
    }
    tail.iter().find_map(|op| match op {
        HeaderOp::Append(k, v) if k.eq_ignore_ascii_case("cookie") => {
            find_in_header(v, cookie_name)
        }
        _ => None,
    })
}

#[inline]
pub(crate) fn effective_resp_header_count(
    map: Option<&http::HeaderMap>,
    legacy: &BTreeMap<String, String>,
    ops: &[HeaderOp],
    name: &str,
) -> usize {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m.get_all(name).iter().count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_count(base_count, ops, name)
}

#[inline]
pub(crate) fn effective_resp_header_nth_bytes<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a [u8]> {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m.get_all(name).iter().count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_nth_bytes(
        base_count,
        |i| match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .nth(i)
                .map(http::HeaderValue::as_bytes),
            None => (i == 0)
                .then(|| legacy.get(name).map(String::as_bytes))
                .flatten(),
        },
        ops,
        name,
        idx,
    )
}

#[inline]
#[allow(dead_code)]
pub(crate) fn effective_resp_header_nth<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
    idx: usize,
) -> Option<&'a str> {
    let base_count = if overlay_tail(ops, name).0 {
        match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .filter(|v| v.to_str().is_ok())
                .count(),
            None => usize::from(legacy.contains_key(name)),
        }
    } else {
        0
    };
    overlay_nth(
        base_count,
        |i| match map {
            Some(m) => m
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .nth(i),
            None => (i == 0)
                .then(|| legacy.get(name).map(String::as_str))
                .flatten(),
        },
        ops,
        name,
        idx,
    )
}

#[inline]
pub(crate) fn effective_resp_header_last<'a>(
    map: Option<&'a http::HeaderMap>,
    legacy: &'a BTreeMap<String, String>,
    ops: &'a [HeaderOp],
    name: &str,
) -> Option<&'a str> {
    for op in ops.iter().rev() {
        match op {
            HeaderOp::Set(k, v) | HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                return Some(v.as_str());
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => return None,
            _ => {}
        }
    }
    match map {
        Some(m) => m
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .next_back(),
        None => legacy.get(name).map(String::as_str),
    }
}

#[cfg(test)]
pub(crate) fn effective_header_values(
    base: &RequestHeaders,
    ops: &[HeaderOp],
    name: &str,
) -> Vec<String> {
    let mut vals: Vec<String> = base.get_all(name).into_iter().map(str::to_owned).collect();
    for op in ops {
        match op {
            HeaderOp::Set(k, v) if k.eq_ignore_ascii_case(name) => {
                vals.clear();
                vals.push(v.clone());
            }
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                vals.push(v.clone());
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                vals.clear();
            }
            _ => {}
        }
    }
    vals
}

#[cfg(test)]
pub(crate) fn effective_resp_header_values(
    map: Option<&http::HeaderMap>,
    legacy: &BTreeMap<String, String>,
    ops: &[HeaderOp],
    name: &str,
) -> Vec<String> {
    let mut vals: Vec<String> = if let Some(map) = map {
        map.get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    } else {
        legacy.get(name).cloned().into_iter().collect()
    };
    for op in ops {
        match op {
            HeaderOp::Set(k, v) if k.eq_ignore_ascii_case(name) => {
                vals.clear();
                vals.push(v.clone());
            }
            HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                vals.push(v.clone());
            }
            HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                vals.clear();
            }
            _ => {}
        }
    }
    vals
}

pub(crate) fn validate_rewrite_uri(value: &str, is_path: bool) -> Result<()> {
    ensure!(
        value.len() <= 8192 && !value.contains(['\r', '\n', '#', '\0']),
        "invalid rewritten URI"
    );
    if is_path {
        ensure!(
            value.starts_with('/') && !value.contains('?'),
            "set_path requires an absolute path without query"
        );
        crate::proxy::normalized_decoded_path(value)?;
    } else {
        ensure!(
            value.bytes().all(|b| (0x21..=0x7e).contains(&b)
                && !matches!(
                    b,
                    b'<' | b'>' | b'"' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
                )),
            "set_query requires valid RFC 3986 ASCII URI query characters"
        );
    }
    Ok(())
}

pub(crate) fn validate_header_edit(
    name: &str,
    value: Option<String>,
) -> Result<(String, Option<String>)> {
    validate_header_edit_inner(name, value, false, false)
}

pub(crate) fn validate_header_edit_for(
    name: &str,
    value: Option<String>,
    is_response: bool,
) -> Result<(String, Option<String>)> {
    validate_header_edit_inner(name, value, is_response, true)
}

fn validate_header_edit_inner(
    name: &str,
    value: Option<String>,
    is_response: bool,
    check_host_value: bool,
) -> Result<(String, Option<String>)> {
    let key = name.to_ascii_lowercase();
    http::header::HeaderName::from_bytes(key.as_bytes())?;
    ensure!(
        !FORBIDDEN_TRANSPORT_HEADERS.contains(&key.as_str()),
        "plugin cannot modify transport header {key}"
    );
    if key == "host" {
        ensure!(!is_response, "plugin cannot modify transport header host");
        ensure!(value.is_some(), "plugin cannot remove Host header");
        if check_host_value && let Some(val) = &value {
            let auth = val
                .parse::<http::uri::Authority>()
                .map_err(|_| anyhow::anyhow!("invalid Host header authority"))?;
            ensure!(
                !auth.host().is_empty() && !val.contains('@'),
                "invalid Host header authority"
            );
        }
    }
    if let Some(val) = &value {
        ensure!(val.len() <= 8192, "header value exceeds 8 KiB");
        http::HeaderValue::from_str(val)?;
    }
    Ok((key, value))
}

impl Host {
    fn new_empty(constants: Arc<str>, abi: PluginAbi) -> Self {
        Self {
            constants,
            plugin_config: None,
            request: Arc::default(),
            guest_memory: None,
            outcome: RequestOutcome::default(),
            decision_set: false,
            reply_in_progress: None,
            response: false,
            status: 0,
            response_headers: BTreeMap::new(),
            response_header_map: None,
            response_edits: Vec::new(),
            phase_ctx: None,
            logs: Vec::new(),
            dropped_logs: 0,
            strings: Vec::new(),
            allocated: 0,
            limits: StoreLimitsBuilder::new()
                .memory_size(MEMORY_LIMIT)
                .memories(1)
                .tables(if abi == PluginAbi::V2 { 1 } else { 0 })
                .table_elements(4096)
                .instances(1)
                .trap_on_grow_failure(true)
                .build(),
        }
    }

    #[inline]
    fn clear_request_state(&mut self) {
        self.outcome.decision = Decision::Pass;
        self.outcome.mirrors.clear();
        self.outcome.fuel_used = 0;
        self.outcome.edits.path = None;
        self.outcome.edits.query = None;
        self.outcome.edits.headers.clear();
        if self.outcome.edits.headers.capacity() > 256 {
            self.outcome.edits.headers.shrink_to(64);
        }
        self.outcome.phase_ctx = None;
        self.outcome.logs.clear();
        self.outcome.dropped_logs = 0;
        self.outcome.trace_attrs.clear();
        self.outcome.metrics.clear();
        self.decision_set = false;
        self.reply_in_progress = None;
        self.response = false;
        self.status = 0;
        self.response_headers.clear();
        self.response_header_map = None;
        self.response_edits.clear();
        if self.response_edits.capacity() > 256 {
            self.response_edits.shrink_to(64);
        }
        self.logs.clear();
        self.dropped_logs = 0;
        self.strings.clear();
        if self.strings.capacity() > 256 {
            self.strings.shrink_to(64);
        }
    }
    fn decide(&mut self, decision: Decision) -> Result<i64> {
        self.request_phase()?;
        // ABI v1 returns action kinds, so it cannot identify a superseded action value.
        ensure!(
            !self.decision_set,
            "only one routing decision is allowed per request hook"
        );
        let action = match &decision {
            Decision::Pass => 0,
            Decision::Proxy(_) => 1,
            Decision::Reply { .. } => 2,
        };
        self.outcome.decision = decision;
        self.decision_set = true;
        Ok(action)
    }
    fn decide_v2(&mut self, decision: Decision) -> Result<()> {
        self.request_phase()?;
        ensure!(
            !self.decision_set,
            "only one routing decision is allowed per request hook"
        );
        self.outcome.decision = decision;
        self.decision_set = true;
        Ok(())
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        self.charge_limit(n, HOST_LIMIT)
    }
    fn charge_limit(&mut self, n: usize, limit: usize) -> Result<()> {
        self.allocated = self
            .allocated
            .checked_add(n)
            .context("host allocation overflow")?;
        ensure!(
            self.allocated <= limit,
            "plugin host allocation limit exceeded"
        );
        Ok(())
    }
    fn string(&self, handle: i64) -> Result<&str> {
        ensure!(handle != 0, "nil string");
        if handle < 0 {
            let offset = ((handle as u64 >> 32) & 0x7fff_ffff) as usize;
            let length = (handle as u64 & 0xffff_ffff) as usize;
            ensure!(length <= 65536, "constant exceeds 64 KiB");
            let end = offset
                .checked_add(length)
                .context("invalid constant range")?;
            return self
                .constants
                .get(offset..end)
                .context("invalid constant bounds or UTF-8 boundary");
        }
        self.strings
            .get((handle - 1) as usize)
            .map(String::as_str)
            .context("invalid string handle")
    }
    fn put(&mut self, string: String) -> Result<i64> {
        self.charge(string.len() + 32)?;
        self.strings.push(string);
        Ok(self.strings.len() as i64)
    }
    fn request_phase(&self) -> Result<()> {
        ensure!(
            !self.response,
            "request mutation is unavailable in on_response"
        );
        Ok(())
    }
    fn response_phase(&self) -> Result<()> {
        ensure!(
            self.response,
            "response headers are only available in on_response"
        );
        Ok(())
    }
}

fn host_call(caller: &mut Caller<'_, Host>, name: &str, args: &[i64]) -> Result<i64> {
    // Wasm instruction fuel does not account for host calls; charge every crossing as well.
    let fuel = caller.get_fuel()?;
    ensure!(fuel >= 100, "plugin host-call fuel exhausted");
    caller.set_fuel(fuel - 100)?;
    if name == "constant" {
        let offset = u32::try_from(args[0])?;
        let length = u32::try_from(args[1])?;
        ensure!(
            offset <= i32::MAX as u32 && length <= 65536,
            "invalid constant range"
        );
        // Negative handles name immutable module bytes, positive handles name
        // request-owned strings. Neither can address another request's data.
        let handle = (i64::MIN as u64 | (u64::from(offset) << 32) | u64::from(length)) as i64;
        caller.data().string(handle)?;
        caller.data_mut().charge(length as usize + 32)?;
        return Ok(handle);
    }
    if name == "literal" {
        let ptr = usize::try_from(args[0])?;
        let len = usize::try_from(args[1])?;
        ensure!(len <= 65536, "literal exceeds 64 KiB");
        let end = ptr.checked_add(len).context("invalid literal range")?;
        let memory = caller
            .data()
            .guest_memory
            .or_else(|| caller.get_export("memory").and_then(|e| e.into_memory()))
            .context("missing memory")?;
        let text = std::str::from_utf8(
            memory
                .data(&*caller)
                .get(ptr..end)
                .context("literal out of bounds")?,
        )?
        .to_owned();
        return caller.data_mut().put(text);
    }
    if name == "str.read" {
        let text = caller.data().string(args[0])?.to_owned();
        let ptr = usize::try_from(args[1])?;
        let cap = usize::try_from(args[2])?;
        ensure!(cap <= 65536, "str.read capacity exceeds 64 KiB");
        let n = text.len().min(cap);
        let end = ptr.checked_add(n).context("invalid str.read destination")?;
        let memory = caller
            .data()
            .guest_memory
            .or_else(|| caller.get_export("memory").and_then(|e| e.into_memory()))
            .context("missing memory")?;
        let slice = memory
            .data_mut(&mut *caller)
            .get_mut(ptr..end)
            .context("str.read out of bounds")?;
        slice.copy_from_slice(&text.as_bytes()[..n]);
        return Ok(n as i64);
    }
    if matches!(
        name,
        "str.hash"
            | "cohort.bucket"
            | "str.contains"
            | "str.regex_match"
            | "str.regex_replace"
            | "req.arg"
            | "req.arg_or"
            | "req.cookie"
    ) {
        let bytes = match name {
            "str.hash" | "str.contains" => caller.data().string(args[0])?.len(),
            "cohort.bucket" => {
                caller.data().string(args[0])?.len() + caller.data().string(args[1])?.len()
            }
            "str.regex_match" | "str.regex_replace" => {
                caller.data().string(args[0])?.len()
                    + caller.data().string(args[1])?.len().saturating_mul(4)
            }
            "req.arg" | "req.arg_or" => caller
                .data()
                .outcome
                .edits
                .query
                .as_ref()
                .unwrap_or(&caller.data().request.query)
                .len(),
            _ => effective_header_byte_len(
                &caller.data().request.headers,
                &caller.data().outcome.edits.headers,
                "cookie",
            ),
        };
        let base = if matches!(name, "str.regex_match" | "str.regex_replace") {
            500u64
        } else {
            0u64
        };
        let cost = base.saturating_add((bytes / 32) as u64);
        let fuel = caller.get_fuel()?;
        ensure!(fuel >= cost, "plugin parsing/hash fuel exhausted");
        caller.set_fuel(fuel - cost)?;
    }
    if name == "str.regex_match" {
        let (compiled_fresh, matched) = {
            let host = caller.data();
            let text = host.string(args[0])?;
            let pattern = host.string(args[1])?;
            let (re, fresh) = crate::regex_util::cached_arc_with_status(pattern, false)?;
            (fresh, re.is_match(text))
        };
        if compiled_fresh {
            let fuel = caller.get_fuel()?;
            ensure!(fuel >= 10_000, "plugin regex compilation fuel exhausted");
            caller.set_fuel(fuel - 10_000)?;
        }
        return Ok(i64::from(matched));
    }
    if name == "str.regex_replace" {
        let (compiled_fresh, replaced) = {
            let host = caller.data();
            let text = host.string(args[0])?;
            let pattern = host.string(args[1])?;
            let replacement = host.string(args[2])?;
            let (re, fresh) = crate::regex_util::cached_arc_with_status(pattern, false)?;
            (fresh, re.replace_all(text, replacement, 65536)?)
        };
        if compiled_fresh {
            let fuel = caller.get_fuel()?;
            ensure!(fuel >= 10_000, "plugin regex compilation fuel exhausted");
            caller.set_fuel(fuel - 10_000)?;
        }
        return caller.data_mut().put(replaced);
    }
    if matches!(
        name,
        "req.body"
            | "req.body_contains"
            | "req.json_string"
            | "req.json_string_or"
            | "req.json_int"
            | "req.json_bool"
    ) {
        let bytes = caller
            .data()
            .request
            .body
            .as_ref()
            .map_or(0, |body| body.bytes.len());
        if name.starts_with("req.json_") {
            let pointer = caller.data().string(args[0])?;
            ensure!(
                pointer.len() <= 1024 && pointer.bytes().filter(|b| *b == b'/').count() <= 32,
                "JSON pointer exceeds 1024 bytes or 32 components"
            );
        }
        // `json::value_at` performs a single zero-DOM streaming pass over the buffered bytes.
        let cost = (bytes / 32) as u64;
        let fuel = caller.get_fuel()?;
        ensure!(fuel >= cost, "plugin body inspection fuel exhausted");
        caller.set_fuel(fuel - cost)?;
    }
    let host = caller.data_mut();
    match name {
        "req.body" => {
            let value = host
                .request
                .body
                .as_ref()
                .and_then(|b| std::str::from_utf8(&b.bytes).ok())
                .map(str::to_owned);
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.body_len" => Ok(host.request.body.as_ref().map_or(0, |b| b.bytes.len()) as i64),
        "req.body_complete" => Ok(i64::from(
            host.request.body.as_ref().is_some_and(|b| b.complete),
        )),
        "req.body_truncated" => Ok(i64::from(
            host.request.body.as_ref().is_some_and(|b| !b.complete),
        )),
        "req.body_contains" => {
            let needle = host.string(args[0])?;
            ensure!(needle.len() <= 8192, "body search pattern exceeds 8 KiB");
            Ok(i64::from(host.request.body.as_ref().is_some_and(|b| {
                memchr::memmem::find(&b.bytes, needle.as_bytes()).is_some()
            })))
        }
        "req.json_string" | "req.json_string_or" | "req.json_int" | "req.json_bool" => {
            let fallback = args.get(1).copied().unwrap_or(0);
            if name == "req.json_string_or" {
                // Validate fallback handle is a valid non-nil string even on hit.
                let _ = host.string(fallback)?;
            }
            let Some(body) = &host.request.body else {
                return Ok(fallback);
            };
            if !body.complete {
                return Ok(fallback);
            }
            let bytes = body.bytes.clone();
            // `body.bytes` is already charged in `request_host_bytes`, `Bytes::clone` is zero-copy,
            // and `json::value_at` streams without building a DOM; charge only streaming scratch
            // here (`host.put` charges actual extracted string output bytes below).
            host.charge(1024)?;
            let Some(value) = json::value_at(&bytes, host.string(args[0])?) else {
                return Ok(fallback);
            };
            match name {
                "req.json_int" => Ok(serde_json::from_str::<i64>(value.get()).unwrap_or(fallback)),
                "req.json_bool" => Ok(serde_json::from_str::<bool>(value.get())
                    .map(i64::from)
                    .unwrap_or(fallback)),
                "req.json_string_or" => serde_json::from_str::<String>(value.get())
                    .ok()
                    .map_or(Ok(fallback), |v| host.put(v)),
                _ => serde_json::from_str::<String>(value.get())
                    .ok()
                    .map_or(Ok(0), |v| host.put(v)),
            }
        }
        "req.arg" | "req.arg_or" | "req.cookie" => {
            let key = host.string(args[0])?;
            ensure!(
                key.len() <= 256,
                "argument or cookie name exceeds 256 bytes"
            );
            let fallback = if name == "req.arg_or" {
                let _ = host.string(args[1])?;
                args[1]
            } else {
                0
            };
            let value = if matches!(name, "req.arg" | "req.arg_or") {
                let query = host
                    .outcome
                    .edits
                    .query
                    .as_ref()
                    .unwrap_or(&host.request.query);
                fast::query_arg_fast(query, key).map(std::borrow::Cow::into_owned)
            } else if let Some(edited) = host.outcome.edits.get_last("cookie") {
                edited.and_then(|v| {
                    v.split(';')
                        .filter_map(|part| part.trim().split_once('='))
                        .find(|(k, _)| *k == key)
                        .map(|(_, v)| v.to_owned())
                })
            } else {
                host.request.headers.cookie(key).map(str::to_owned)
            };
            value.map_or(Ok(fallback), |v| host.put(v))
        }
        "req.header_or" => {
            let key = host.string(args[0])?.to_ascii_lowercase();
            let _ = host.string(args[1])?;
            let value = match host.outcome.edits.get_last(&key) {
                Some(v) => v.map(str::to_owned),
                None => host.request.headers.get(&key).map(str::to_owned),
            };
            value.map_or(Ok(args[1]), |v| host.put(v))
        }
        "config.get" | "config.get_or" => {
            let key = host.string(args[0])?;
            ensure!(key.len() <= 512, "config key exceeds 512 bytes");
            let fallback = if name == "config.get_or" {
                let _ = host.string(args[1])?;
                args[1]
            } else {
                0
            };
            let value = host
                .plugin_config
                .as_ref()
                .and_then(|c| c.lookup(key))
                .map(str::to_owned);
            value.map_or(Ok(fallback), |v| host.put(v))
        }
        "config.int" => {
            let key = host.string(args[0])?;
            ensure!(key.len() <= 512, "config key exceeds 512 bytes");
            let fallback = args[1];
            let parsed = host
                .plugin_config
                .as_ref()
                .and_then(|c| c.lookup(key))
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(fallback);
            Ok(parsed)
        }
        "route.add_mirror" => {
            host.request_phase()?;
            let backend = host.string(args[0])?.to_owned();
            ensure!(
                !backend.is_empty() && backend.len() <= 512,
                "invalid mirror backend name"
            );
            host.charge(backend.len() + 32)?;
            if host.outcome.mirrors.contains(&backend) {
                return Ok(0);
            }
            ensure!(
                host.outcome.mirrors.len() < 4,
                "at most 4 mirror targets may be staged per request"
            );
            host.outcome.mirrors.push(backend);
            Ok(0)
        }
        "backend.healthy" => {
            let backend = host.string(args[0])?;
            ensure!(backend.len() <= 512, "backend name too long");
            Ok(i64::from(
                host.request
                    .backend_health
                    .get(backend)
                    .copied()
                    .unwrap_or(false),
            ))
        }
        "cohort.bucket" => {
            let key = host.string(args[0])?;
            let salt = host.string(args[1])?;
            let buckets = args[2];
            ensure!(
                (1..=1_000_000).contains(&buckets),
                "cohort.bucket buckets must be 1..=1000000"
            );
            let mut digest = Sha256::new();
            digest.update(salt.as_bytes());
            digest.update([0]);
            digest.update(key.as_bytes());
            let hash: [u8; 32] = digest.finalize().into();
            let raw = u64::from_be_bytes(hash[..8].try_into().unwrap());
            Ok(crate::rollout::cohort_bucket(
                raw,
                buckets as u64,
                crate::rollout::CohortHash::Full64,
            ) as i64)
        }
        "exp.set_reason" => {
            host.request_phase()?;
            let reason = host.string(args[0])?.to_owned();
            ensure!(
                !reason.is_empty()
                    && reason.len() <= 128
                    && reason
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')),
                "invalid experiment reason"
            );
            host.charge(reason.len() + 32)?;
            if let Some((_, val)) = host
                .outcome
                .trace_attrs
                .iter_mut()
                .find(|(k, _)| k == "rgnix.plugin.reason")
            {
                *val = reason;
            } else if host.outcome.trace_attrs.len() < 8 {
                host.outcome
                    .trace_attrs
                    .push(("rgnix.plugin.reason".into(), reason));
            }
            Ok(0)
        }
        "str.hash" => {
            let value = host.string(args[0])?;
            let hash = Sha256::digest(value.as_bytes());
            Ok((u64::from_be_bytes(hash[..8].try_into().unwrap()) & i64::MAX as u64) as i64)
        }
        "req.method" => host.put(host.request.method.clone()),
        "req.path" => host.put(
            host.outcome
                .edits
                .path
                .as_ref()
                .unwrap_or(&host.request.path)
                .clone(),
        ),
        "req.query" => host.put(
            host.outcome
                .edits
                .query
                .as_ref()
                .unwrap_or(&host.request.query)
                .clone(),
        ),
        "req.host" => host.put(host.request.host.clone()),
        "req.remote_addr" => host.put(host.request.remote_addr.clone()),
        "req.claim" => {
            let key = host.string(args[0])?;
            let value = host.request.claims.get(key).cloned();
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.header" | "resp.header" => {
            let key = host.string(args[0])?.to_ascii_lowercase();
            let value = if name == "req.header" {
                match host.outcome.edits.get_last(&key) {
                    Some(v) => v.map(str::to_owned),
                    None => host.request.headers.get(&key).map(str::to_owned),
                }
            } else {
                host.response_phase()?;
                effective_resp_header_last(
                    host.response_header_map.as_ref(),
                    &host.response_headers,
                    &host.response_edits,
                    &key,
                )
                .map(str::to_owned)
            };
            value.map_or(Ok(0), |v| host.put(v))
        }
        "req.set_path" | "req.set_query" => {
            host.request_phase()?;
            let raw = host.string(args[0])?;
            let is_path = name == "req.set_path";
            validate_rewrite_uri(raw, is_path)?;
            let value = if is_path {
                crate::proxy::normalized_decoded_path(raw)?
            } else {
                raw.to_owned()
            };
            host.charge(value.len())?;
            if is_path {
                host.outcome.edits.path = Some(value);
            } else {
                host.outcome.edits.query = Some(value);
            }
            Ok(0)
        }
        "req.set_header" | "req.remove_header" | "resp.set_header" | "resp.remove_header" => {
            let response = name.starts_with("resp.");
            if response {
                host.response_phase()?;
            } else {
                host.request_phase()?;
            }
            let raw_key = host.string(args[0])?.to_owned();
            let raw_val = if name.ends_with("set_header") {
                Some(host.string(args[1])?.to_owned())
            } else {
                None
            };
            let (key, value) = validate_header_edit_for(&raw_key, raw_val, response)?;
            host.charge(key.len() + value.as_ref().map_or(0, String::len) + 64)?;
            let op = match value {
                Some(v) => HeaderOp::Set(key, v),
                None => HeaderOp::Remove(key),
            };
            if response {
                host.response_edits.push(op);
            } else {
                host.outcome.edits.headers.push(op);
            }
            Ok(0)
        }
        "resp.status" => {
            host.response_phase()?;
            Ok(i64::from(host.status))
        }
        "route.pass" => host.decide(Decision::Pass),
        "route.proxy" => {
            host.request_phase()?;
            let backend = host.string(args[0])?.to_owned();
            ensure!(backend.len() <= 512, "backend name too long");
            host.charge(backend.len())?;
            host.decide(Decision::Proxy(backend))
        }
        "resp.reply" => {
            host.request_phase()?;
            let status = u16::try_from(args[0])?;
            ensure!((200..=599).contains(&status), "invalid response status");
            let body = host.string(args[1])?.to_owned();
            ensure!(body.len() <= 65536, "reply exceeds 64 KiB");
            host.charge(body.len())?;
            host.decide(Decision::reply(status, body))
        }
        "resp.reply_with" => {
            host.request_phase()?;
            let status = u16::try_from(args[0])?;
            ensure!((200..=599).contains(&status), "invalid response status");
            let content_type = host.string(args[1])?.to_owned();
            ensure!(
                !content_type.is_empty() && content_type.len() <= 256,
                "invalid content-type"
            );
            http::HeaderValue::from_str(&content_type).context("invalid content-type header")?;
            let body = host.string(args[2])?.to_owned();
            ensure!(body.len() <= 65536, "reply exceeds 64 KiB");
            host.charge(content_type.len() + body.len())?;
            host.decide(Decision::Reply {
                status,
                headers: vec![("content-type".into(), content_type, false)],
                body: body.into_bytes(),
                reason: None,
            })
        }
        "sec.waf_score" => Ok(i64::from(host.request.defense.score)),
        "sec.is_trapped" => Ok(i64::from(host.request.defense.trapped)),
        "sec.has_tag" => {
            let tag = host.string(args[0])?;
            Ok(i64::from(host.request.defense.tags.contains(tag)))
        }
        "str.eq" => {
            if args[0] == 0 || args[1] == 0 {
                Ok(i64::from(args[0] == args[1]))
            } else {
                Ok(i64::from(host.string(args[0])? == host.string(args[1])?))
            }
        }
        "str.concat" => {
            let a = host.string(args[0])?;
            let b = host.string(args[1])?;
            ensure!(a.len() + b.len() <= 65536, "string exceeds 64 KiB");
            host.put(format!("{a}{b}"))
        }
        "str.starts_with" => Ok(i64::from(
            host.string(args[0])?.starts_with(host.string(args[1])?),
        )),
        "str.ends_with" => Ok(i64::from(
            host.string(args[0])?.ends_with(host.string(args[1])?),
        )),
        "str.trim" => {
            let trimmed = host.string(args[0])?.trim().to_owned();
            host.put(trimmed)
        }
        "str.int_to_str" => host.put(args[0].to_string()),
        "str.contains" => Ok(i64::from(
            host.string(args[0])?.contains(host.string(args[1])?),
        )),
        "str.len" => Ok(host.string(args[0])?.len() as i64),
        "str.lower" => {
            let value = host.string(args[0])?.to_ascii_lowercase();
            host.put(value)
        }
        _ => bail!("unknown host call {name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tenant_compilation_budget_does_not_block_cached_scripts_or_other_tenants() -> Result<()> {
        let compiler = Arc::new(Compiler::new()?);
        let first = b"function on_request() return route.pass() end";
        let second = b"function on_request() return resp.reply(200, \"other\") end";
        let script = compiler.for_tenant("one", first, PluginFormat::Rgl, 1, true)?;
        assert!(
            compiler
                .for_tenant("one", second, PluginFormat::Rgl, 1, true)
                .is_err()
        );
        assert!(Arc::ptr_eq(
            &script,
            &compiler.for_tenant("one", first, PluginFormat::Rgl, 1, true)?
        ));
        let other = compiler.for_tenant("two", second, PluginFormat::Rgl, 1, true)?;
        assert_ne!(script.digest, other.digest);
        assert!(
            compiler
                .for_tenant("three", b"invalid RGL", PluginFormat::Rgl, 1, true)
                .is_err()
        );
        let wasm_bytes = compile("function on_request() return route.pass() end")?;
        let wasm_script = compiler.for_tenant("four", &wasm_bytes, PluginFormat::Wasm, 2, true)?;
        assert_eq!(
            wasm_script.digest,
            format!("{:x}", Sha256::digest(&wasm_bytes))
        );
        assert!(
            compiler
                .for_tenant("four", b"not wasm", PluginFormat::Wasm, 2, true)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn body_access_is_bounded_and_json_requires_complete_input() -> Result<()> {
        use crate::body::BodyView;
        use bytes::Bytes;
        let compiler = Compiler::new()?;
        let script = compiler.from_bytes(
            br#"
function on_request()
    if req.json_string("/a~1b/~0key/1") == "vip" then return route.proxy("canary") end
    if req.body_contains("marker") and req.body() == nil then return resp.reply(201, "binary") end
    return route.pass()
end"#,
            false,
        )?;
        let input = br#"{"a/b":{"~key":["regular","vip"]}}"#;
        let request = |bytes: &[u8], complete| RequestData {
            body: Some(BodyView {
                bytes: Bytes::copy_from_slice(bytes),
                complete,
            }),
            ..RequestData::default()
        };
        assert!(matches!(
            script.request(request(input, true))?.1.decision,
            Decision::Proxy(_)
        ));
        assert!(matches!(
            script.request(request(input, false))?.1.decision,
            Decision::Pass
        ));
        assert!(matches!(
            script.request(request(b"marker\xff", false))?.1.decision,
            Decision::Reply { status: 201, .. }
        ));
        assert!(matches!(
            script.request(RequestData::default())?.1.decision,
            Decision::Pass
        ));
        for invalid in [
            br#"{"a/b":{"~key":["regular","vip"]}}garbage"#.as_slice(),
            br#"{"a/b":{"~key":["regular","vip"]},"a/b":null}"#,
        ] {
            assert!(matches!(
                script.request(request(invalid, true))?.1.decision,
                Decision::Pass
            ));
        }
        let expensive = compiler.from_bytes(b"function on_request() while true do local match = req.body_contains(\"absent\") end end", false)?;
        assert!(
            expensive
                .request(request(&vec![b'x'; crate::body::MAX_INSPECT_BYTES], false))
                .is_err()
        );
        let allocations = compiler.from_bytes(br#"function on_request() while true do local field = req.json_string("/tenant") end end"#, false)?;
        assert!(
            allocations
                .request(request(br#"{"tenant":"vip"}"#, true))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn compiled_functions_branches_and_response_hooks() -> Result<()> {
        let compiler = Compiler::for_runtime(1)?;
        let source = br#"
function constant(value)
    return value
end
function choose(value)
    if value == "1" then return route.proxy("canary") end
    return route.pass()
end
function on_request()
    local n = 0
    while n < 3 do n = n + 1 end
    if n == 3 and req.header("absent") == nil then
        req.set_header("x-count", "three")
    end
    return choose(constant(req.header("x-canary")))
end
function on_response()
    resp.set_header("x-result", str.lower("OK"))
end"#;
        let module = compiler.from_bytes(source, false)?;
        let mut request = RequestData::default();
        request.headers.insert("x-canary".into(), "1".into());
        let (mut execution, out) = module.request(request)?;
        assert!(matches!(out.decision,Decision::Proxy(ref name) if name=="canary"));
        assert_eq!(out.edits.get_last("x-count"), Some(Some("three")));
        let resp_out = execution.response(200, BTreeMap::new())?;
        assert_eq!(
            resp_out.edits,
            vec![HeaderOp::Set("x-result".into(), "ok".into())]
        );
        assert!(matches!(
            module.request(RequestData::default())?.1.decision,
            Decision::Pass
        ));
        for (first, second) in [
            ("route.proxy(\"app\")", "route.proxy(\"canary\")"),
            (
                "resp.reply(401, \"denied\")",
                "resp.reply(200, \"allowed\")",
            ),
        ] {
            let source = format!(
                "function on_request() local first = {first} local second = {second} return first end"
            );
            let script = compiler.from_bytes(source.as_bytes(), false)?;
            assert!(script.request(RequestData::default()).is_err());
        }
        Ok(())
    }
    #[test]
    fn compiler_rejects_recursion_and_runtime_bounds_loops() -> Result<()> {
        assert!(compile("function on_request() return on_request() end").is_err());
        assert!(compile("function on_request() local x = 1 x = true end").is_err());
        let compiler = Compiler::for_runtime(1)?;
        let script = compiler.from_bytes(b"function on_request() while true do end end", false)?;
        assert!(script.request(RequestData::default()).is_err());
        Ok(())
    }

    #[test]
    fn budgets_cover_host_allocations_and_imported_wasm_memory() -> Result<()> {
        let compiler = Compiler::for_runtime(1)?;
        let source = format!(
            "function on_request() local value = \"{}\" local n = 0 while n < 200 do req.set_header(\"x-budget\", value) n = n + 1 end return route.pass() end",
            "a".repeat(8192)
        );
        let script = compiler.from_bytes(source.as_bytes(), false)?;
        assert!(script.request(RequestData::default()).is_err());

        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
            MemorySection, MemoryType, Module, TypeSection, ValType,
        };
        let mut module = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I64]);
        module.section(&types);
        let mut functions = FunctionSection::new();
        functions.function(0);
        module.section(&functions);
        let mut memory = MemorySection::new();
        memory.memory(MemoryType {
            minimum: 129,
            maximum: Some(129),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&memory);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 0);
        module.section(&exports);
        let mut code = CodeSection::new();
        let mut function = Function::new([]);
        function
            .instruction(&Instruction::I64Const(0))
            .instruction(&Instruction::End);
        code.function(&function);
        module.section(&code);
        assert!(compiler.from_bytes(&module.finish(), true).is_err());
        Ok(())
    }

    #[test]
    fn constant_pool_and_legacy_memory_literals_obey_the_same_host_contract() -> Result<()> {
        use wasm_encoder::{
            CodeSection, ConstExpr, CustomSection, DataSection, EntityType, ExportKind,
            ExportSection, Function, FunctionSection, ImportSection, Instruction as I,
            MemorySection, MemoryType, Module, TypeSection, ValType,
        };
        let compiler = Compiler::for_runtime(1)?;
        for (legacy, offset, length, success) in [
            (false, 0, 3, true),
            (false, 1, 2, true),
            (false, 2, 1, false),
            (false, 0, 4, false),
            (false, -1, 1, false),
            (false, 0, 65537, false),
            (true, 0, 3, true),
            (true, 65535, 3, false),
        ] {
            let mut module = Module::new();
            let mut types = TypeSection::new();
            types
                .ty()
                .function([ValType::I64, ValType::I64], [ValType::I64]);
            types.ty().function([], [ValType::I64]);
            module.section(&types);
            let mut imports = ImportSection::new();
            imports.import(
                "rgnix_v1",
                if legacy { "literal" } else { "constant" },
                EntityType::Function(0),
            );
            imports.import("rgnix_v1", "resp.reply", EntityType::Function(0));
            module.section(&imports);
            let mut functions = FunctionSection::new();
            functions.function(1);
            module.section(&functions);
            if legacy {
                let mut memory = MemorySection::new();
                memory.memory(MemoryType {
                    minimum: 1,
                    maximum: Some(1),
                    memory64: false,
                    shared: false,
                    page_size_log2: None,
                });
                module.section(&memory);
            }
            let mut exports = ExportSection::new();
            exports.export("on_request", ExportKind::Func, 2);
            if legacy {
                exports.export("memory", ExportKind::Memory, 0);
            }
            module.section(&exports);
            let mut code = CodeSection::new();
            let mut function = Function::new([]);
            function
                .instruction(&I::I64Const(200))
                .instruction(&I::I64Const(offset))
                .instruction(&I::I64Const(length))
                .instruction(&I::Call(0))
                .instruction(&I::Call(1))
                .instruction(&I::End);
            code.function(&function);
            module.section(&code);
            if legacy {
                let mut data = DataSection::new();
                data.active(0, &ConstExpr::i32_const(0), "aé".as_bytes().iter().copied());
                module.section(&data);
            } else {
                module.section(&CustomSection {
                    name: "rgnix.constants".into(),
                    data: "aé".as_bytes().into(),
                });
            }
            let script = compiler.from_bytes(&module.finish(), true)?;
            for _ in 0..3 {
                let result = script.request(RequestData::default());
                assert_eq!(result.is_ok(), success);
                if let Ok((_, outcome)) = result {
                    let expected = if offset == 0 { "aé" } else { "é" };
                    assert!(matches!(
                        outcome.decision,
                        Decision::Reply { status: 200, ref body, .. } if body.as_slice() == expected.as_bytes()
                    ));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn pooled_instances_reset_guest_state_and_leave_control_plane_capacity() -> Result<()> {
        use wasm_encoder::{
            BlockType, CodeSection, ConstExpr, DataSection, ExportKind, ExportSection, Function,
            FunctionSection, GlobalSection, GlobalType, Instruction as I, MemArg, MemorySection,
            MemoryType, Module, TypeSection, ValType,
        };
        let mut module = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I64]);
        module.section(&types);
        let mut functions = FunctionSection::new();
        functions.function(0);
        functions.function(0);
        module.section(&functions);
        let mut memory = MemorySection::new();
        memory.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&memory);
        let mut globals = GlobalSection::new();
        globals.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(7),
        );
        module.section(&globals);
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 0);
        exports.export("on_response", ExportKind::Func, 1);
        module.section(&exports);
        let address = MemArg {
            offset: 0,
            align: 0,
            memory_index: 0,
        };
        let mut code = CodeSection::new();
        for response in [false, true] {
            let mut function = Function::new([]);
            for instruction in [
                I::I32Const(0),
                I::I32Load8U(address),
                I::I32Const(if response { 99 } else { 7 }),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                I::GlobalGet(0),
                I::I32Const(if response { 99 } else { 7 }),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
                I::MemorySize(0),
                I::I32Const(if response { 2 } else { 1 }),
                I::I32Ne,
                I::If(BlockType::Empty),
                I::Unreachable,
                I::End,
            ] {
                function.instruction(&instruction);
            }
            if !response {
                for instruction in [
                    I::I32Const(0),
                    I::I32Const(99),
                    I::I32Store8(address),
                    I::I32Const(99),
                    I::GlobalSet(0),
                    I::I32Const(1),
                    I::MemoryGrow(0),
                    I::Drop,
                ] {
                    function.instruction(&instruction);
                }
            }
            function.instruction(&I::I64Const(0)).instruction(&I::End);
            code.function(&function);
        }
        module.section(&code);
        let mut data = DataSection::new();
        data.active(0, &ConstExpr::i32_const(0), [7]);
        module.section(&data);

        let compiler = Compiler::for_runtime(1)?;
        let script = compiler.from_bytes(&module.finish(), true)?;
        let mut held = Vec::new();
        // One HTTP execution and two simulations fill their respective budgets.
        for _ in 0..3 {
            held.push(script.request(RequestData::default())?.0);
        }
        let other = compiler.from_bytes(b"function on_request() return route.pass() end", false)?;
        held.push(script.request(RequestData::default())?.0);
        assert!(script.request(RequestData::default()).is_err());
        for mut execution in held {
            execution.response(200, BTreeMap::new())?;
        }
        for _ in 0..20 {
            let (mut execution, _) = script.request(RequestData::default())?;
            execution.response(200, BTreeMap::new())?;
            drop(execution);
            other.request(RequestData::default())?;
        }
        // Trap cleanup must also make the slot safe to reuse by another module.
        let trap = compiler.from_bytes(b"function on_request() while true do end end", false)?;
        for _ in 0..8 {
            assert!(trap.request(RequestData::default()).is_err());
            script.request(RequestData::default())?;
        }
        Ok(())
    }

    #[test]
    fn rgl_json_lookups_on_256kib_body_succeed_in_wasm_and_fast_plan() -> Result<()> {
        // Construct a valid ~250 KiB JSON body with nested 4-segment pointers.
        let pad = "x".repeat(248 * 1024);
        let body =
            format!(r#"{{"pad":"{pad}","a":{{"b":{{"c":{{"d":"ok-str","n":42,"ok":true}}}}}}}}"#);
        assert!(body.len() > 248 * 1024 && body.len() <= crate::body::MAX_INSPECT_BYTES);

        let src = r#"
function on_request()
    local s = req.json_string("/a/b/c/d")
    local n = req.json_int("/a/b/c/n", 0)
    local b = req.json_bool("/a/b/c/ok", false)
    if s == "ok-str" and n == 42 and b then
        req.set_header("x-json-ok", s)
        return route.pass()
    end
    return resp.reply(400, "mismatch")
end
"#;
        let compiler = Compiler::for_runtime(2)?;
        let script = compiler.from_bytes(src.as_bytes(), false)?;
        let req = Arc::new(RequestData {
            method: "POST".into(),
            path: "/api/submit".into(),
            host: "api.example.test".into(),
            body: Some(crate::body::BodyView {
                bytes: bytes::Bytes::from(body),
                complete: true,
            }),
            ..Default::default()
        });

        // 1. Wasm v1 execution (previously failed on 2nd lookup with HOST_LIMIT / FUEL exhaustion).
        let (_, wasm_out) = script.request_with_config(req.clone(), None)?;
        assert!(matches!(wasm_out.decision, Decision::Pass));
        assert!(
            wasm_out
                .edits
                .headers
                .iter()
                .any(|op| matches!(op, HeaderOp::Set(k, v) if k == "x-json-ok" && v == "ok-str"))
        );

        // 2. FastRequestPlan execution (also previously failed on 2nd lookup at 1026 KiB > 1 MiB).
        let fast = script
            .fast_request
            .as_ref()
            .expect("script should lower to FastRequestPlan");
        let fast_out = fast.eval_request_data(&req)?;
        assert!(matches!(fast_out.decision, Decision::Pass));
        assert!(
            fast_out
                .edits
                .headers
                .iter()
                .any(|op| matches!(op, HeaderOp::Set(k, v) if k == "x-json-ok" && v == "ok-str"))
        );
        Ok(())
    }
}
