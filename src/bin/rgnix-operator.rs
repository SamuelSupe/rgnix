//! Dedicated Kubernetes multi-Gateway Operator binary (`rgnix-operator`).
//!
//! Can be built with `--no-default-features --features kubernetes,jemalloc` to exclude Wasmtime,
//! XDP eBPF tooling, OTLP, HTTP/3, and offline CLI tools from the control-plane controller Pod.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::{net::SocketAddr, path::PathBuf};

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Parser)]
#[command(
    name = "rgnix-operator",
    version,
    about = "rgnix multi-Gateway Kubernetes auto-provisioning Operator"
)]
struct OperatorCli {
    #[command(subcommand)]
    command: OperatorCommand,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum OperatorCommand {
    /// Run the multi-Gateway auto-provisioning Operator.
    Operator {
        #[arg(long = "watch-namespace")]
        watch_namespaces: Vec<String>,
        #[arg(long, env = "RGNIX_DATA_PLANE_IMAGE")]
        data_plane_image: Option<String>,
        #[arg(
            long,
            default_value = "rgnix-dataplane",
            env = "RGNIX_DATA_PLANE_SERVICE_ACCOUNT"
        )]
        service_account: String,
        #[arg(long, default_value_t = 2)]
        replicas: i32,
        #[arg(long, default_value = "LoadBalancer")]
        service_type: String,
        #[arg(long, default_value_t = 9090)]
        admin_port: u16,
        #[arg(long, env = "RGNIX_OPERATOR_ADMIN_LISTEN")]
        admin_listen: Option<SocketAddr>,
        #[arg(long, default_value = "0.0.0.0", env = "RGNIX_DATA_PLANE_LISTEN_HOST")]
        data_plane_listen_host: String,
        #[arg(long, env = "RGNIX_DATA_PLANE_IMAGE_PULL_POLICY")]
        data_plane_image_pull_policy: Option<String>,
        #[arg(long = "data-plane-image-pull-secret")]
        data_plane_image_pull_secrets: Vec<String>,
        #[arg(long = "data-plane-extra-arg")]
        data_plane_extra_args: Vec<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        report_replicas: bool,
        #[arg(long, env = "POD_NAMESPACE")]
        lease_namespace: Option<String>,
        #[arg(long, default_value = "rgnix-operator-leader")]
        lease_name: String,
        #[arg(long, env = "POD_NAME")]
        identity: Option<String>,
        #[arg(long, default_value_t = false)]
        isolate_data_plane_namespace: bool,
        #[arg(long, env = "RGNIX_SECRET_LABEL_SELECTOR")]
        secret_label_selector: Option<String>,
        #[arg(
            long = "allowed-secret-name",
            value_delimiter = ',',
            env = "RGNIX_ALLOWED_SECRET_NAMES"
        )]
        allowed_secret_names: Vec<String>,
        #[arg(long, env = "RGNIX_DATA_PLANE_BINARY_NAME")]
        data_plane_binary_name: Option<String>,
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
        #[arg(long, env = "RGNIX_OPERATOR_FIELD_MANAGER")]
        field_manager: Option<String>,
        #[arg(long, env = "RGNIX_DATA_PLANE_EBPF_BAN_SOCKET")]
        data_plane_ebpf_ban_socket: Option<String>,
    },
    /// Shell-free Kubernetes preStop helper.
    DrainWait {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long, default_value_t = 0)]
        sleep: u64,
    },
}

fn main() -> Result<()> {
    let cli = OperatorCli::parse();
    match cli.command {
        OperatorCommand::DrainWait { file, sleep } => {
            rgnix::cli::run_drain_wait(file.as_deref(), sleep)
        }
        OperatorCommand::Operator {
            watch_namespaces,
            data_plane_image,
            service_account,
            replicas,
            service_type,
            admin_port,
            admin_listen,
            data_plane_listen_host,
            data_plane_image_pull_policy,
            data_plane_image_pull_secrets,
            data_plane_extra_args,
            report_replicas,
            lease_namespace,
            lease_name,
            identity,
            isolate_data_plane_namespace,
            secret_label_selector,
            allowed_secret_names,
            data_plane_binary_name,
            controller_name,
            field_manager,
            data_plane_ebpf_ban_socket,
        } => rgnix::cli::run(rgnix::cli::Cli {
            command: rgnix::cli::Command::Operator {
                watch_namespaces,
                data_plane_image,
                service_account,
                replicas,
                service_type,
                admin_port,
                admin_listen,
                data_plane_listen_host,
                data_plane_image_pull_policy,
                data_plane_image_pull_secrets,
                data_plane_extra_args,
                report_replicas,
                lease_namespace,
                lease_name,
                identity,
                isolate_data_plane_namespace,
                secret_label_selector,
                allowed_secret_names,
                data_plane_binary_name,
                controller_name,
                field_manager,
                data_plane_ebpf_ban_socket,
            },
        }),
    }
}
