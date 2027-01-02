//! Wasmtime engine setup, Cranelift compiler cache, pooled instance reuse, and execution lifecycle.

use super::{
    Decision, FUEL, FUEL_V2, HOST_LIMIT, MEMORY_LIMIT, PendingCompilation, PluginAbi, PluginConfig,
    PluginFormat, RequestData, RequestOutcome, ResponseOutcome, budget, codegen, compile, fast,
    has_wasm_magic,
    host::{Host, host_call},
    queue, v2,
};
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
    PoolingAllocationConfig, Store, Strategy,
};

const EPOCH_TICK_MS: u64 = 5;
const FAST_RESET_MEMORY_LIMIT: usize = 256 * 1024;
const REUSE_SHARDS: usize = 16;

pub(super) fn wasm_memory_limit_bytes() -> usize {
    static LIM: OnceLock<usize> = OnceLock::new();
    *LIM.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_WASM_MEMORY_LIMIT_BYTES",
            MEMORY_LIMIT,
            1024 * 1024,
            256 * 1024 * 1024,
        )
    })
}

fn wasm_stack_bytes() -> usize {
    static LIM: OnceLock<usize> = OnceLock::new();
    *LIM.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_WASM_STACK_BYTES",
            256 * 1024usize,
            64 * 1024,
            4 * 1024 * 1024,
        )
    })
}

fn epoch_deadline_ticks() -> u64 {
    static TICKS: OnceLock<u64> = OnceLock::new();
    *TICKS.get_or_init(|| {
        let ms =
            crate::runtime::env_parse_clamped("RGNIX_WASM_EPOCH_DEADLINE_MS", 50u64, 10, 5_000);
        ms.div_ceil(EPOCH_TICK_MS).max(2)
    })
}

fn reuse_per_shard() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_WASM_REUSE_POOL_PER_SHARD", 2usize, 1, 64)
    })
}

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
    pool_capacity: Option<u32>,
    engine: OnceLock<Arc<Engine>>,
    cache: Mutex<HashMap<[u8; 32], Cached>>,
    build_lock: Mutex<()>,
    queue: OnceLock<Arc<queue::Queue>>,
    pub(crate) warm: Mutex<VecDeque<(Instant, Arc<CompiledScript>)>>,
    reusable: Arc<Mutex<Vec<Weak<CompiledScript>>>>,
}

enum Cached {
    Ready(Weak<CompiledScript>),
    Rejected(String),
}

pub(crate) struct ReuseTemplate {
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
    pub(crate) reuse_template: Option<ReuseTemplate>,
    reuse_shards: Vec<Mutex<Vec<Execution>>>,
    reusable_registry: Arc<Mutex<Vec<Weak<CompiledScript>>>>,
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
        Ok(Self {
            changed: tokio::sync::Notify::new(),
            generation: std::sync::atomic::AtomicU64::new(0),
            pool_capacity: capacity,
            engine: OnceLock::new(),
            cache: Mutex::new(HashMap::new()),
            build_lock: Mutex::new(()),
            queue: OnceLock::new(),
            warm: Mutex::new(VecDeque::new()),
            reusable: Arc::new(Mutex::new(Vec::new())),
        })
    }

    fn init_engine(capacity: Option<u32>) -> Result<Arc<Engine>> {
        let mem_limit = wasm_memory_limit_bytes();
        let mut config = Config::new();
        config
            .strategy(Strategy::Cranelift)
            .consume_fuel(true)
            .epoch_interruption(true)
            .max_wasm_stack(wasm_stack_bytes());
        if let Some(capacity) = capacity {
            let mut pool = PoolingAllocationConfig::new();
            pool.total_core_instances(capacity)
                .total_memories(capacity)
                .max_memories_per_module(1)
                .max_memory_size(mem_limit)
                .total_tables(capacity)
                .max_tables_per_module(1)
                .table_elements(budget::V2_MAX_TABLE_ELEMENTS as usize)
                .max_unused_warm_slots(0)
                .linear_memory_keep_resident(64 * 1024);
            config
                .memory_reservation(mem_limit as u64)
                .memory_guard_size(64 * 1024)
                .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
        }
        let engine = Arc::new(Engine::new(&config)?);
        register_epoch_engine(&engine);
        Ok(engine)
    }

    /// Lazily initializes the Wasmtime engine and pooling allocator on first actual
    /// plugin compilation so script-free deployments pay zero Wasmtime memory or thread cost.
    fn engine(&self) -> Result<&Arc<Engine>> {
        if let Some(engine) = self.engine.get() {
            return Ok(engine);
        }
        let built = Self::init_engine(self.pool_capacity)?;
        let _ = self.engine.set(built);
        Ok(self.engine.get().expect("wasmtime engine initialized"))
    }
    pub fn load(&self, path: &Path) -> Result<Arc<CompiledScript>> {
        let max_bytes = super::artifact::max_artifact_bytes();
        let bytes = read_input(path, max_bytes)?;
        self.from_bytes(&bytes, path.extension().is_some_and(|s| s == "wasm"))
            .with_context(|| path.display().to_string())
    }
    pub fn from_bytes(&self, bytes: &[u8], wasm: bool) -> Result<Arc<CompiledScript>> {
        let max_bytes = super::artifact::max_artifact_bytes();
        ensure!(
            bytes.len() <= max_bytes,
            "plugin input exceeds {max_bytes} bytes"
        );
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
    pub(crate) fn cached(&self, key: &[u8; 32]) -> Result<Option<Result<Arc<CompiledScript>>>> {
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
        let max_bytes = if wasm {
            super::artifact::max_artifact_bytes()
        } else {
            1024 * 1024
        };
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
                        let mem_limit = wasm_memory_limit_bytes();
                        ensure!(
                            section.data().len() <= mem_limit,
                            "constant pool exceeds {mem_limit} bytes"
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
        let engine = self.engine()?;
        let module = Module::from_binary(engine, &compiled_binary)?;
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
            PluginAbi::V1 => make_linker(engine)?,
            PluginAbi::V2 => v2::make_linker(engine)?,
        };
        let instance_pre = linker.instantiate_pre(&module)?;
        let reuse_template = if can_try_reuse {
            let dummy_host = Host::new_empty(constants.clone().unwrap_or_default(), abi);
            let mut probe_store = Store::new(engine, dummy_host);
            probe_store.limiter(|h| &mut h.limits);
            probe_store.set_epoch_deadline(epoch_deadline_ticks());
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
            engine: engine.clone(),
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
        store.set_epoch_deadline(epoch_deadline_ticks());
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
                exec.store.set_epoch_deadline(epoch_deadline_ticks());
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
        if bucket.len() < reuse_per_shard() {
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
        self.store.set_epoch_deadline(epoch_deadline_ticks());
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
