use anyhow::Result;
use clap::Parser;

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// ABI-exact C `const char *` wrapper for jemalloc's `_rjem_malloc_conf`.
#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[repr(transparent)]
pub struct MallocConf(*const std::ffi::c_char);
#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
unsafe impl Sync for MallocConf {}

/// Keep startup/control jemalloc arena fanout minimal (2 arenas) with short dirty/muzzy
/// page decay and a single background purge thread; `runtime::host` dynamically scales
/// dedicated worker arenas via `_rjem_mallctl("arenas.create")` / `"thread.arena"` to
/// match `--threads` (or `RGNIX_JEMALLOC_ARENAS`) so low-thread containers stay compact
/// while 32–128 core servers avoid arena lock contention. Operators can still override
/// everything via `_RJEM_MALLOC_CONF` / `MALLOC_CONF`.
#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: MallocConf = MallocConf(
    c"narenas:2,dirty_decay_ms:1000,muzzy_decay_ms:1000,background_thread:true,max_background_threads:1"
        .as_ptr(),
);

fn main() -> Result<()> {
    rgnix::tls_policy::init_crypto_provider();
    rgnix::logging::init()?;
    let cli = rgnix::cli::Cli::parse();
    rgnix::cli::run(cli)
}
