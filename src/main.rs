use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use rgnix::{
    config, ingress,
    model::{Listener, RuntimeSnapshot},
    runtime::{self, Source},
    script::{self, Compiler},
};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};

#[cfg(all(feature = "jemalloc", target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Parser)]
#[command(
    name = "rgnix",
    version,
    about = "Programmable HTTP server and Kubernetes Ingress controller"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(clap::Args)]
struct ControllerArgs {
    /// Restrict application watches to these namespaces; repeat for multiple namespaces.
    #[arg(long = "watch-namespace")]
    watch_namespaces: Vec<String>,
    #[arg(long)]
    publish_service: String,
    #[arg(long, default_value = "0.0.0.0:8080")]
    http_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:8443")]
    https_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:9090")]
    admin: SocketAddr,
    #[arg(long, env = "POD_NAME")]
    identity: Option<String>,
    #[command(flatten)]
    forwarding: rgnix::identity::Forwarding,
    #[command(flatten)]
    limits: runtime::Limits,
    #[command(flatten)]
    otlp: rgnix::otlp::Options,
    #[command(flatten)]
    diagnostics: rgnix::diagnostics::Options,
}

impl ControllerArgs {
    fn listeners(&self, http2_plaintext: bool) -> Vec<Listener> {
        [
            (self.http_listen, false, http2_plaintext),
            (self.https_listen, true, true),
        ]
        .into_iter()
        .map(|(address, tls, http2)| Listener {
            address,
            tls,
            http2,
            proxy_protocol: self.forwarding.proxy_protocol,
            proxy_trusted: self.forwarding.trusted_proxy.clone(),
        })
        .collect()
    }
    fn identity(&self) -> String {
        self.identity
            .clone()
            .unwrap_or_else(|| format!("rgnix-{}", std::process::id()))
    }
}

#[derive(Subcommand)]
enum Command {
    /// Wait for all discovered controller replicas to accept the expected configuration digest.
    Wait(rgnix::fleet::WaitOptions),
    /// Compile or run an administrator-owned RGL packet filter in Linux XDP.
    Xdp {
        #[command(subcommand)]
        command: rgnix::xdp::Command,
    },
    /// Assess or convert existing configurations without changing a running deployment.
    Migrate {
        #[command(subcommand)]
        command: rgnix::migration::Command,
    },
    /// Run a pre-provisioned Gateway API data plane bound to namespace/name.
    Gateway {
        #[arg(long)]
        gateway: String,
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        #[arg(long, default_value_t = 443)]
        https_port: u16,
        #[command(flatten)]
        common: ControllerArgs,
    },
    Serve {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long, default_value = "127.0.0.1:9090")]
        admin: SocketAddr,
        #[command(flatten)]
        limits: runtime::Limits,
        #[command(flatten)]
        otlp: rgnix::otlp::Options,
        #[command(flatten)]
        diagnostics: rgnix::diagnostics::Options,
    },
    Check {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[command(flatten)]
        engine: runtime::EngineOptions,
    },
    Diff {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        against: PathBuf,
    },
    Dump {
        #[arg(short = 'c', long)]
        config: PathBuf,
    },
    Explain {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        listener: Option<SocketAddr>,
        #[arg(long, default_value = "")]
        host: String,
        #[arg(long, default_value = "/")]
        path: String,
    },
    Simulate {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        live_auth: bool,
    },
    Compile {
        source: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    Ingress {
        #[arg(long, default_value = "rgnix")]
        ingress_class: String,
        #[command(flatten)]
        common: ControllerArgs,
    },
}
fn main() -> Result<()> {
    rgnix::logging::init()?;
    let cli = Cli::parse();
    match cli.command {
        Command::Wait(options) => options.run(),
        Command::Xdp { command } => rgnix::xdp::run(command),
        Command::Migrate { command } => rgnix::migration::run(command),
        Command::Gateway {
            gateway,
            http_port,
            https_port,
            common,
        } => {
            let (namespace, name) = gateway
                .split_once('/')
                .context("gateway must be namespace/name")?;
            let (publish_namespace, publish_service) = common
                .publish_service
                .split_once('/')
                .context("publish-service must be namespace/name")?;
            anyhow::ensure!(
                [namespace, name, publish_namespace, publish_service]
                    .into_iter()
                    .chain(common.watch_namespaces.iter().map(String::as_str))
                    .all(rgnix::tenancy::namespace_name),
                "invalid Kubernetes name or namespace"
            );
            anyhow::ensure!(
                http_port > 0
                    && https_port > 0
                    && http_port != https_port
                    && common.http_listen != common.https_listen,
                "HTTP and HTTPS need distinct nonzero ports and addresses"
            );
            let listeners = common.listeners(true);
            let identity = common.identity();
            let options = rgnix::gateway::Options {
                namespace: namespace.into(),
                name: name.into(),
                namespaces: common.watch_namespaces,
                publish_namespace: publish_namespace.into(),
                publish_service: publish_service.into(),
                identity,
                http_port,
                https_port,
                identity_policy: common.forwarding.policy()?,
            };
            runtime::serve(
                RuntimeSnapshot::empty(listeners),
                Arc::new(Compiler::for_runtime(common.limits.max_plugin_instances)?),
                Source::Gateway(options),
                common.admin,
                common.limits,
                common.otlp,
                common.diagnostics,
            )
        }
        Command::Diff { config, against } => {
            let compiler = Compiler::new()?;
            let before = rgnix::config::load(&against, &compiler, 1)?;
            let after = rgnix::config::load(&config, &compiler, 1)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rgnix::diagnostics::preflight::diff(
                    &before, &after
                ))?
            );
            Ok(())
        }
        Command::Dump { config: path } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rgnix::diagnostics::describe(&snapshot))?
            );
            Ok(())
        }
        Command::Explain {
            config: path,
            listener,
            host,
            path: uri,
        } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            let listener = listener
                .or_else(|| snapshot.listeners.first().map(|l| l.address))
                .context("missing listener")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&rgnix::diagnostics::explain(
                    &snapshot, listener, &host, &uri
                )?)?
            );
            Ok(())
        }
        Command::Simulate {
            config: path,
            request,
            live_auth,
        } => {
            let snapshot = config::load(&path, &Compiler::new()?, 1)?;
            let bytes = std::fs::read(request)?;
            anyhow::ensure!(
                bytes.len() <= 1024 * 1024,
                "simulation fixture exceeds 1 MiB"
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&tokio::runtime::Runtime::new()?.block_on(
                    rgnix::diagnostics::simulate(
                        &snapshot,
                        serde_json::from_slice(&bytes)?,
                        live_auth,
                    )
                )?)?
            );
            Ok(())
        }
        Command::Compile { source, output } => {
            let text = script::read_source(&source)?;
            let bytes = script::compile(&text).with_context(|| source.display().to_string())?;
            Compiler::new()?.from_bytes(&bytes, true)?;
            std::fs::write(&output, &bytes)?;
            println!(
                "compiled {} -> {} ({} bytes)",
                source.display(),
                output.display(),
                bytes.len()
            );
            Ok(())
        }
        Command::Check {
            config: path,
            engine,
        } => {
            let compiler = Compiler::new()?;
            let snapshot = config::load(&path, &compiler, 1)?;
            let engine = runtime::check(&snapshot, &engine)?;
            println!(
                "configuration valid: {} listeners, {} virtual hosts, {} backends, engine={}",
                snapshot.listeners.len(),
                snapshot.hosts.len(),
                snapshot.backends.len(),
                engine.name()
            );
            Ok(())
        }
        Command::Serve {
            config: path,
            admin,
            limits,
            otlp,
            diagnostics,
        } => {
            let compiler = Arc::new(Compiler::for_runtime(limits.max_plugin_instances)?);
            let path = path.canonicalize().or_else(|error| {
                if diagnostics.history_dir.is_some() {
                    Ok(std::env::current_dir()?
                        .join(&path)
                        .parent()
                        .unwrap()
                        .canonicalize()?
                        .join(path.file_name().unwrap()))
                } else {
                    Err(error)
                }
            })?;
            let snapshot =
                rgnix::history::initial(&path, diagnostics.history_dir.as_deref(), &compiler)?;
            runtime::serve(
                snapshot,
                compiler,
                Source::File(path),
                admin,
                limits,
                otlp,
                diagnostics,
            )
        }
        Command::Ingress {
            ingress_class,
            common,
        } => {
            let (namespace, service) = common
                .publish_service
                .split_once('/')
                .context("publish-service must be namespace/name")?;
            anyhow::ensure!(
                !namespace.is_empty() && !service.is_empty(),
                "publish-service must be namespace/name"
            );
            anyhow::ensure!(
                common
                    .watch_namespaces
                    .iter()
                    .all(|n| rgnix::tenancy::namespace_name(n)),
                "invalid watched namespace"
            );
            let listeners = common.listeners(false);
            let identity = common.identity();
            let options = ingress::Options {
                namespaces: common.watch_namespaces,
                class: ingress_class,
                publish_namespace: namespace.into(),
                publish_service: service.into(),
                identity,
                identity_policy: common.forwarding.policy()?,
            };
            runtime::serve(
                RuntimeSnapshot::empty(listeners),
                Arc::new(Compiler::for_runtime(common.limits.max_plugin_instances)?),
                Source::Ingress(options),
                common.admin,
                common.limits,
                common.otlp,
                common.diagnostics,
            )
        }
    }
}
