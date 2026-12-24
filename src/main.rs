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
    about = "Safe, programmable Rust Kubernetes Gateway and HTTP reverse proxy"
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
    /// Optional writable directory enabling Hyper proxy disk caching for Ingress/Gateway routes.
    #[arg(long)]
    cache_dir: Option<PathBuf>,
    /// Maximum disk cache size in bytes when --cache-dir is set (default 256 MiB).
    #[arg(long, default_value_t = 256 * 1024 * 1024)]
    cache_max_size: u64,
    /// Inactive cache entry expiry in seconds when --cache-dir is set (default 600s).
    #[arg(long, default_value_t = 600)]
    cache_inactive_secs: u64,
    /// Optional writable directory for buffered request upload spool files in Ingress/Gateway mode.
    #[arg(long)]
    upload_temp_dir: Option<PathBuf>,
    /// Allowed OCI/HTTPS registry URL prefixes for tenant RoutePolicy Wasm artifacts.
    #[arg(long = "allowed-artifact-registry")]
    allowed_artifact_registries: Vec<String>,
    /// Allowed hostnames (or *.domain wildcards) for tenant RoutePolicy Wasm artifacts.
    #[arg(long = "allowed-artifact-host")]
    allowed_artifact_hosts: Vec<String>,
    /// Optional local directory for content-addressed .wasm artifact caching (defaults to <cache-dir>).
    #[arg(long)]
    plugin_cache_dir: Option<PathBuf>,
    /// Maximum disk budget in bytes for cached .wasm plugin artifacts (default 128 MiB).
    #[arg(long, default_value_t = rgnix::script::artifact::DEFAULT_MAX_DISK_BYTES)]
    plugin_cache_max_bytes: u64,
    /// Optional PEM CA bundle for HTTPS/OCI Wasm artifact registries (added to system roots).
    #[arg(long)]
    artifact_ca_file: Option<PathBuf>,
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
            tls_policy: Default::default(),
        })
        .collect()
    }
    fn cache_zone(&self) -> Result<Option<rgnix::cache::ZoneConfig>> {
        let Some(path) = &self.cache_dir else {
            return Ok(None);
        };
        anyhow::ensure!(
            self.cache_max_size >= 128 * 1024,
            "--cache-max-size must be at least 128 KiB"
        );
        anyhow::ensure!(
            self.cache_inactive_secs >= 1 && self.cache_inactive_secs <= 30 * 86400,
            "--cache-inactive-secs must be 1..=2592000"
        );
        Ok(Some(rgnix::cache::ZoneConfig {
            name: "controller".into(),
            path: path.clone(),
            keys_size: 16 * 1024 * 1024,
            max_size: self.cache_max_size,
            inactive: std::time::Duration::from_secs(self.cache_inactive_secs),
            levels: vec![1, 2],
        }))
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
        /// Require runtime OpenSSL (>= 3.5 LTS) and rustls X25519MLKEM768 support.
        #[arg(long, env = "RGNIX_REQUIRE_PQC")]
        require_pqc: bool,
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
    /// Run offline unit tests against an RGL (.rgl) or compiled Wasm (.wasm) plugin.
    Test {
        plugin: PathBuf,
        #[arg(short = 's', long)]
        suite: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a compiled Wasm plugin and verify its budget, ABI, imports, and exports.
    CheckWasm {
        plugin: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Format an RGL source file canonically (or verify formatting with --check).
    Fmt {
        source: PathBuf,
        #[arg(long)]
        check: bool,
        #[arg(long)]
        stdout: bool,
    },
    /// Start the built-in RGL Language Server (JSON-RPC over stdio) for editors such as VS Code.
    Lsp,
    /// Agent-oriented RGL contract inspection and unified verification gate.
    Rgl {
        #[command(subcommand)]
        command: RglCommand,
    },
    /// Start the built-in MCP (Model Context Protocol) JSON-RPC server over stdio.
    Mcp,
    Ingress {
        #[arg(long, default_value = "rgnix")]
        ingress_class: String,
        #[command(flatten)]
        common: ControllerArgs,
    },
}
#[derive(Subcommand)]
enum RglCommand {
    /// Inspect a Kubernetes Gateway route contract (allowed backends, Service version tags, RGL API, guardrails, live status).
    Inspect {
        #[arg(long)]
        route: Option<String>,
        #[arg(long)]
        k8s_namespace: Option<String>,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        admin_url: Option<String>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        #[arg(long)]
        ca_file: Option<PathBuf>,
    },
    /// Unified verification gate for RGL scripts or scriptless declarative params.json rules.
    Verify {
        source: Option<PathBuf>,
        #[arg(long)]
        params: Option<PathBuf>,
        #[arg(long)]
        contract: Option<PathBuf>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        strict: bool,
        #[arg(long)]
        tests: Option<PathBuf>,
        #[arg(long, default_value_t = 100)]
        fuzz: usize,
        #[arg(long, default_value_t = 50.0)]
        max_fuel_pct: f64,
        #[arg(long)]
        before: Option<PathBuf>,
        #[arg(long)]
        before_params: Option<PathBuf>,
        #[arg(long)]
        corpus: Option<PathBuf>,
        #[arg(long)]
        validate_admin_url: Option<String>,
        #[arg(long)]
        validate_token_file: Option<PathBuf>,
        #[arg(long)]
        validate_ca_file: Option<PathBuf>,
        #[arg(long)]
        validate_manifest: Option<PathBuf>,
    },
    /// Wait for Gateway convergence purely via Kubernetes RoutePolicy.status (no admin HTTP access needed).
    Wait {
        #[arg(long)]
        k8s_namespace: String,
        #[arg(long)]
        route_policy: String,
        #[arg(long)]
        expected_sha256: String,
        #[arg(long, default_value_t = 1)]
        replicas: usize,
        #[arg(long, default_value_t = 60)]
        timeout_seconds: u64,
    },
}

fn main() -> Result<()> {
    rgnix::tls_policy::init_crypto_provider();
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
            let cache_zone = common.cache_zone()?;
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
                cache_zone,
                upload_temp_dir: common.upload_temp_dir,
                artifact_policy: rgnix::script::artifact::ArtifactPolicy {
                    allowed_registries: common.allowed_artifact_registries,
                    allowed_hosts: common.allowed_artifact_hosts,
                    cache_dir: common.plugin_cache_dir.or(common.cache_dir),
                    ca_cert_path: common.artifact_ca_file,
                    max_disk_bytes: common.plugin_cache_max_bytes,
                    ..rgnix::script::artifact::ArtifactPolicy::default()
                },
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
        Command::Test {
            plugin,
            suite,
            json: as_json,
        } => {
            let report = script::tools::run_tests(&plugin, &suite)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for case in &report.cases {
                    if case.passed {
                        println!("PASS  {} [{}]", case.name, case.decision);
                    } else {
                        println!("FAIL  {} [{}]", case.name, case.decision);
                        for err in &case.failures {
                            println!("      - {err}");
                        }
                    }
                }
                println!(
                    "\n{} passed, {} failed ({} total) — {}",
                    report.passed, report.failed, report.total, report.plugin
                );
            }
            anyhow::ensure!(
                report.failed == 0,
                "{} plugin test(s) failed",
                report.failed
            );
            Ok(())
        }
        Command::Fmt {
            source,
            check,
            stdout,
        } => {
            let original = script::read_source(&source)?;
            let formatted = script::tools::format_rgl(&original)?;
            if check {
                anyhow::ensure!(
                    original == formatted,
                    "{} is not formatted; run `rgnix fmt {}`",
                    source.display(),
                    source.display()
                );
                return Ok(());
            }
            if stdout {
                print!("{formatted}");
            } else if original != formatted {
                std::fs::write(&source, formatted)?;
            }
            Ok(())
        }
        Command::CheckWasm { plugin, json } => {
            let inspection = script::tools::check_wasm(&plugin)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&inspection)?);
            } else {
                println!(
                    "{}: abi={}, instructions={}/{}, functions={}/{}, types={}/{}, tables={} (max_elems={}/{}), memories={} ({} pages), imports=[{}], exports=[{}]",
                    plugin.display(),
                    inspection.abi,
                    inspection.instructions,
                    inspection.budget_instructions,
                    inspection.functions,
                    inspection.budget_functions,
                    inspection.types,
                    inspection.budget_types,
                    inspection.tables,
                    inspection.table_elements,
                    inspection.budget_table_elements,
                    inspection.memories,
                    inspection.initial_memory_pages,
                    inspection.imports.join(", "),
                    inspection.exports.join(", "),
                );
            }
            Ok(())
        }
        Command::Lsp => script::tools::run_lsp(),
        Command::Mcp => script::agent::run_mcp(),
        Command::Rgl { command } => match command {
            RglCommand::Inspect {
                route,
                k8s_namespace,
                manifest,
                admin_url,
                token_file,
                ca_file,
            } => {
                let contract = if let Some(path) = manifest {
                    script::agent::inspect_route_from_manifest(&path, route.as_deref())?
                } else if let Some(ns) = k8s_namespace {
                    let route = route.context("--route is required with --k8s-namespace")?;
                    script::agent::inspect_route_from_k8s(&ns, &route)?
                } else if let Some(url) = admin_url {
                    let route = route.context("--route is required with --admin-url")?;
                    script::agent::inspect_route_from_admin(
                        &url,
                        token_file.as_deref(),
                        ca_file.as_deref(),
                        &route,
                    )?
                } else {
                    anyhow::bail!("provide --k8s-namespace, --manifest, or --admin-url");
                };
                println!("{}", serde_json::to_string_pretty(&contract)?);
                Ok(())
            }
            RglCommand::Verify {
                source,
                params,
                contract,
                strict,
                tests,
                fuzz,
                max_fuel_pct,
                before,
                before_params,
                corpus,
                validate_admin_url,
                validate_token_file,
                validate_ca_file,
                validate_manifest,
            } => {
                fn read_json<T: serde::de::DeserializeOwned>(
                    path: Option<&std::path::Path>,
                    limit: usize,
                ) -> Result<Option<T>> {
                    path.map(|p| {
                        Ok(serde_json::from_slice(&script::agent::read_bounded(
                            p, limit,
                        )?)?)
                    })
                    .transpose()
                }
                let src = source
                    .as_deref()
                    .map(script::read_source)
                    .transpose()?
                    .unwrap_or_default();
                let report = script::agent::verify_rgl(script::agent::VerifyInput {
                    source: src,
                    params: read_json(params.as_deref(), 256 * 1024)?,
                    contract: read_json(contract.as_deref(), 4 * 1024 * 1024)?,
                    strict,
                    tests: read_json(tests.as_deref(), 4 * 1024 * 1024)?,
                    fuzz_cases: fuzz,
                    max_fuel_pct,
                    before_source: before.as_deref().map(script::read_source).transpose()?,
                    before_params: read_json(before_params.as_deref(), 256 * 1024)?,
                    corpus: corpus
                        .as_deref()
                        .map(|p| {
                            script::agent::parse_corpus_bytes(&script::agent::read_bounded(
                                p,
                                16 * 1024 * 1024,
                            )?)
                        })
                        .transpose()?,
                    validate_admin_url,
                    validate_token_file,
                    validate_ca_file,
                    validate_manifest_yaml: validate_manifest
                        .as_deref()
                        .map(|p| {
                            Ok::<_, anyhow::Error>(String::from_utf8(script::agent::read_bounded(
                                p,
                                4 * 1024 * 1024,
                            )?)?)
                        })
                        .transpose()?,
                })?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                anyhow::ensure!(report.ok, "RGL verification failed");
                Ok(())
            }
            RglCommand::Wait {
                k8s_namespace,
                route_policy,
                expected_sha256,
                replicas,
                timeout_seconds,
            } => {
                let res = script::agent::wait_ready_from_k8s(
                    &k8s_namespace,
                    &route_policy,
                    &expected_sha256,
                    replicas,
                    timeout_seconds,
                )?;
                println!("{}", serde_json::to_string_pretty(&res)?);
                Ok(())
            }
        },
        Command::Check {
            config: path,
            engine,
            require_pqc,
        } => {
            if require_pqc {
                rgnix::tls_policy::CryptoCapabilities::detect().verify_require_pqc()?;
            }
            let compiler = Compiler::new()?;
            let snapshot = config::bundle::Bundle::load(&path, &compiler, 1)?;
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
            let path = std::path::absolute(&path)?;
            let migrate_from = diagnostics
                .history_migrate_from
                .as_deref()
                .map(std::path::absolute)
                .transpose()?;
            let snapshot = rgnix::history::initial_with_migration(
                &path,
                diagnostics.history_dir.as_deref(),
                migrate_from.as_deref(),
                &compiler,
            )?;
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
            let cache_zone = common.cache_zone()?;
            let options = ingress::Options {
                namespaces: common.watch_namespaces,
                class: ingress_class,
                publish_namespace: namespace.into(),
                publish_service: service.into(),
                identity,
                identity_policy: common.forwarding.policy()?,
                cache_zone,
                upload_temp_dir: common.upload_temp_dir,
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
