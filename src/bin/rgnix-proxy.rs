//! Lean data-plane binary (`rgnix-proxy`) for standalone edge or Kubernetes Gateway/Ingress Pods.
//!
//! Can be built with `--no-default-features --features http3,io-uring,jemalloc` (or adding
//! `kubernetes,otlp` for K8s clusters) to strip Wasmtime/Cranelift JIT, XDP eBPF tooling,
//! migration/LSP/MCP CLI tools, and the embedded Web UI from the data-plane executable.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[repr(transparent)]
pub struct MallocConf(*const std::ffi::c_char);
#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
unsafe impl Sync for MallocConf {}

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: MallocConf = MallocConf(
    c"narenas:2,dirty_decay_ms:1000,muzzy_decay_ms:1000,background_thread:true,max_background_threads:1"
        .as_ptr(),
);

#[derive(Parser)]
#[command(
    name = "rgnix-proxy",
    version,
    about = "Lean rgnix HTTP/H2/H3/L4 data-plane proxy binary"
)]
struct ProxyCli {
    #[command(subcommand)]
    command: ProxyCommand,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ProxyCommand {
    /// Serve a standalone rgnix configuration file.
    Serve {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9090", env = "RGNIX_ADMIN_LISTEN")]
        admin: SocketAddr,
        #[command(flatten)]
        limits: rgnix::runtime::Limits,
        #[command(flatten)]
        otlp: rgnix::otlp::Options,
        #[command(flatten)]
        diagnostics: rgnix::diagnostics::Options,
    },
    /// Validate a standalone configuration file without opening listeners.
    Check {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[command(flatten)]
        engine: rgnix::runtime::EngineOptions,
        #[arg(long, env = "RGNIX_REQUIRE_PQC")]
        require_pqc: bool,
    },
    /// Shell-free Kubernetes preStop helper: touch drain marker file and sleep.
    DrainWait {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        sleep: u64,
    },
    /// Run a pre-provisioned Gateway API data plane bound to namespace/name.
    #[cfg(feature = "kubernetes")]
    Gateway {
        #[arg(long)]
        gateway: String,
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        #[arg(long, default_value_t = 443)]
        https_port: u16,
        #[arg(long = "gateway-extra-ports", value_delimiter = ',')]
        extra_ports: Vec<String>,
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
        #[arg(long, default_value_t = false)]
        no_gateway_class_status: bool,
        #[command(flatten)]
        common: rgnix::cli::ControllerArgs,
    },
    /// Run a Kubernetes Ingress controller data plane.
    #[cfg(feature = "kubernetes")]
    Ingress {
        #[arg(long, default_value = "rgnix")]
        ingress_class: String,
        #[arg(long, env = "RGNIX_INGRESS_CONTROLLER_NAME")]
        controller_name: Option<String>,
        #[command(flatten)]
        common: rgnix::cli::ControllerArgs,
    },
}

fn main() -> Result<()> {
    let cli = ProxyCli::parse();
    let command = match cli.command {
        ProxyCommand::DrainWait { file, sleep } => {
            return rgnix::cli::run_drain_wait(file.as_deref(), sleep);
        }
        ProxyCommand::Serve {
            config,
            admin,
            limits,
            otlp,
            diagnostics,
        } => rgnix::cli::Command::Serve {
            config,
            admin,
            limits,
            otlp,
            diagnostics,
        },
        ProxyCommand::Check {
            config,
            engine,
            require_pqc,
        } => rgnix::cli::Command::Check {
            config,
            engine,
            require_pqc,
        },
        #[cfg(feature = "kubernetes")]
        ProxyCommand::Gateway {
            gateway,
            http_port,
            https_port,
            extra_ports,
            controller_name,
            no_gateway_class_status,
            common,
        } => rgnix::cli::Command::Gateway {
            gateway,
            http_port,
            https_port,
            extra_ports,
            controller_name,
            no_gateway_class_status,
            common,
        },
        #[cfg(feature = "kubernetes")]
        ProxyCommand::Ingress {
            ingress_class,
            controller_name,
            common,
        } => rgnix::cli::Command::Ingress {
            ingress_class,
            controller_name,
            common,
        },
    };
    rgnix::cli::run(rgnix::cli::Cli { command })
}
