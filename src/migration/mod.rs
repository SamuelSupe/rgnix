mod ingress;
mod modsec;
mod nginx;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::path::PathBuf;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Inventory NGINX directives, report differences, and write a validated candidate.
    Nginx {
        #[arg(short = 'c', long)]
        config: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Explicitly discard NGINX process-model directives; review the reported differences.
        #[arg(long)]
        accept_process_differences: bool,
    },
    /// Convert standard Ingress YAML/JSON to Gateway API. Service manifests resolve named ports.
    Ingress {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "rgnix")]
        gateway_class: String,
        #[arg(long, default_value = "rgnix")]
        gateway_name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
        /// Emit typed rgnix.io/v1beta1 RoutePolicy CRDs instead of route annotations where applicable.
        #[arg(long)]
        emit_policy_crd: bool,
        /// HTTP listener port for generated Gateway manifests (default 80).
        #[arg(long, default_value_t = 80)]
        http_port: u16,
        /// HTTPS listener port for generated Gateway manifests (default 443).
        #[arg(long, default_value_t = 443)]
        https_port: u16,
        /// Optional GatewayClass `spec.controllerName` override (defaults to `rgnix.io/gateway-controller`).
        #[arg(long, env = "RGNIX_CONTROLLER_NAME")]
        controller_name: Option<String>,
    },
    /// Convert ModSecurity v2/v3 or Coraza SecRule configs to an rgnix.io/v1beta1 SecurityPolicy CRD.
    Modsec {
        #[arg(short = 'f', long)]
        file: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "migrated-waf-policy")]
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
        /// Target Gateway API kind: Gateway, HTTPRoute, or GRPCRoute.
        #[arg(long, default_value = "HTTPRoute")]
        target_kind: String,
        /// Target Gateway or Route resource name in the same namespace.
        #[arg(long, default_value = "app")]
        target_name: String,
        /// Populate all 8 built-in OWASP rulesets when no explicit attack tags are present.
        #[arg(long)]
        enable_owasp_defaults: bool,
        /// Allow writing a partial SecurityPolicy even when Include/syntax/capacity blockers are present.
        #[arg(long)]
        allow_partial: bool,
    },
    /// Compare observable offline simulation results for a JSON array of request fixtures.
    Compare {
        #[arg(long)]
        before: PathBuf,
        #[arg(long)]
        after: PathBuf,
        #[arg(long)]
        requests: PathBuf,
    },
    /// Migrate a standalone history directory from a legacy target path to a stable symlink path.
    History {
        /// Private persistent configuration history directory to migrate.
        #[arg(long)]
        history_dir: PathBuf,
        /// Logical configuration file (or symlink) path that owns the history directory.
        #[arg(short = 'c', long)]
        config: PathBuf,
        /// Previous configuration path recorded in history.json (required if the symlink was already switched).
        #[arg(long)]
        from: Option<PathBuf>,
        /// Optional AES-256-GCM key file for encrypted history.json journals.
        #[arg(long, env = "RGNIX_HISTORY_KEY_FILE")]
        history_key_file: Option<PathBuf>,
    },
}

pub fn run(command: Command) -> Result<()> {
    run_with_extensions(command, None)
}

pub fn run_with_extensions(
    command: Command,
    history_cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<()> {
    let report = match command {
        Command::Nginx {
            config,
            output,
            accept_process_differences,
        } => nginx::assess(&config, output.as_deref(), accept_process_differences)?,
        Command::Ingress {
            file,
            output,
            gateway_class,
            gateway_name,
            namespace,
            emit_policy_crd,
            http_port,
            https_port,
            controller_name,
        } => ingress::convert_with_options(
            &file,
            output.as_deref(),
            &gateway_class,
            &gateway_name,
            &namespace,
            emit_policy_crd,
            http_port,
            https_port,
            controller_name.as_deref(),
        )?,
        Command::Modsec {
            file,
            output,
            name,
            namespace,
            target_kind,
            target_name,
            enable_owasp_defaults,
            allow_partial,
        } => modsec::convert_with_options(
            &file,
            output.as_deref(),
            &name,
            &namespace,
            &target_kind,
            &target_name,
            enable_owasp_defaults,
            allow_partial,
        )?,
        Command::History {
            history_dir,
            config,
            from,
            history_key_file,
        } => {
            if let Some(cipher) = history_cipher {
                crate::history::migrate_with_cipher(
                    &history_dir,
                    &config,
                    from.as_deref(),
                    Some(cipher),
                )?
            } else {
                crate::history::migrate_with_key(
                    &history_dir,
                    &config,
                    from.as_deref(),
                    history_key_file.as_deref(),
                )?
            }
        }
        Command::Compare {
            before,
            after,
            requests,
        } => {
            let compiler = crate::script::Compiler::new()?;
            let before = crate::config::load(&before, &compiler, 1)?;
            let after = crate::config::load(&after, &compiler, 1)?;
            let max_input = crate::runtime::env_parse_clamped(
                "RGNIX_MIGRATE_MAX_INPUT_BYTES",
                4 * 1024 * 1024usize,
                256 * 1024,
                64 * 1024 * 1024,
            );
            let fixtures: Vec<Value> =
                serde_json::from_slice(&crate::controls::read_bounded(&requests, max_input)?)?;
            ensure!(fixtures.len() <= 1000, "at most 1000 request fixtures");
            let runtime = tokio::runtime::Runtime::new()?;
            let mut cases = vec![];
            for (index, fixture) in fixtures.into_iter().enumerate() {
                let a = runtime
                    .block_on(crate::diagnostics::simulate(
                        &before,
                        serde_json::from_value(fixture.clone())?,
                        false,
                    ))
                    .with_context(|| format!("before fixture {index}"))?;
                let b = runtime
                    .block_on(crate::diagnostics::simulate(
                        &after,
                        serde_json::from_value(fixture)?,
                        false,
                    ))
                    .with_context(|| format!("after fixture {index}"))?;
                // Route IDs and versions identify configuration objects, not request behavior.
                let normalize = |mut result: Value| {
                    if let Some(o) = result.as_object_mut() {
                        o.remove("version");
                        o.remove("route");
                    }
                    result
                };
                let a = normalize(a);
                let b = normalize(b);
                cases.push(json!({"index":index,"equal":a==b,"before":a,"after":b}));
            }
            json!({"kind":"request-comparison","compatible":cases.iter().all(|c| c["equal"]==true),"cases":cases,"scope":"offline rgnix simulations; external authentication uses fixtures; no upstream traffic or NGINX runtime is exercised"})
        }
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    ensure!(
        report["compatible"] == true,
        "migration requires manual review; see JSON report"
    );
    Ok(())
}

fn write_new(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .with_context(|| {
            format!(
                "create {} (existing files are never overwritten)",
                path.display()
            )
        })?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod v22_prop_tests;
