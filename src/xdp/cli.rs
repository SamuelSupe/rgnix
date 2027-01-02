use super::{artifact, compiler, config, history};
#[cfg(target_os = "linux")]
use super::{diagnostics, kernel, lifecycle, service};

use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Mode {
    Native,
    Generic,
}

#[derive(Subcommand)]
pub enum Command {
    /// Compile the on_xdp() RGL subset to a portable little-endian eBPF ELF object.
    Compile {
        source: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        /// Build an immutable libxdp component instead of a managed-agent artifact.
        #[arg(long)]
        dispatcher: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "clang", env = "RGNIX_XDP_CLANG")]
        clang: PathBuf,
    },
    /// Validate a policy without attaching; --kernel also runs the kernel verifier.
    Check {
        /// Policy source (`.rgl`, precompiled `.o`, or `builtin` for zero-clang embedded CO-RE).
        #[arg(required_unless_present = "builtin")]
        source: Option<PathBuf>,
        /// Use the embedded precompiled CO-RE XDP program configured via `--config` (no clang required).
        #[arg(long)]
        builtin: bool,
        #[arg(long)]
        kernel: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "clang", env = "RGNIX_XDP_CLANG")]
        clang: PathBuf,
    },
    /// Own one or more interface attachments until exit; SIGHUP atomically replaces this policy.
    /// Accepts `auto` (default-route NIC) or comma-separated interface names (e.g. `eth0,eth1`).
    Run {
        /// Policy source (`.rgl`, precompiled `.o`, or `builtin` for zero-clang embedded CO-RE).
        #[arg(required_unless_present = "builtin")]
        source: Option<PathBuf>,
        /// Use the embedded precompiled CO-RE XDP program configured via `--config` (no clang required).
        #[arg(long)]
        builtin: bool,
        #[arg(long)]
        interface: String,
        #[arg(long, value_enum, default_value = "native")]
        mode: Mode,
        #[arg(long, default_value = "127.0.0.1:9191", env = "RGNIX_XDP_ADMIN")]
        admin: SocketAddr,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(0..=3600))]
        watch_interval: u64,
        #[arg(long, env = "RGNIX_XDP_PIN_DIR")]
        pin_dir: Option<PathBuf>,
        #[arg(long, env = "RGNIX_XDP_LOCK_DIR")]
        lock_dir: Option<PathBuf>,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        history_dir: Option<PathBuf>,
        #[command(flatten)]
        otlp: crate::otlp::Options,
        #[arg(long, default_value = "clang", env = "RGNIX_XDP_CLANG")]
        clang: PathBuf,
        #[arg(long, env = "RGNIX_XDP_BAN_SOCKET")]
        ban_socket: Option<PathBuf>,
        #[arg(long, env = "RGNIX_XDP_BAN_SOCKET_GID")]
        ban_socket_gid: Option<u32>,
    },
    /// Execute a raw Ethernet frame through the real kernel program without attaching.
    Test {
        /// Policy source (`.rgl`, precompiled `.o`, or `builtin` for zero-clang embedded CO-RE).
        #[arg(required_unless_present = "builtin")]
        source: Option<PathBuf>,
        /// Use the embedded precompiled CO-RE XDP program configured via `--config` (no clang required).
        #[arg(long)]
        builtin: bool,
        #[arg(long)]
        packet: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100_000))]
        repeat: u32,
        #[arg(long, default_value = "clang", env = "RGNIX_XDP_CLANG")]
        clang: PathBuf,
    },
    /// Read kernel, interface, existing XDP/CNI and bpffs capabilities without attaching.
    Doctor {
        #[arg(long)]
        interface: String,
    },
    /// Read the agent's actual and desired revisions, errors, and rule counters.
    Status {
        #[arg(long, default_value = "127.0.0.1:9191", env = "RGNIX_XDP_ADMIN")]
        admin: SocketAddr,
        /// Optional explicit HTTP/HTTPS origin (e.g. `https://127.0.0.1:9191`) overriding `--admin`.
        #[arg(long, env = "RGNIX_XDP_ADMIN_URL")]
        admin_url: Option<String>,
        /// Optional Bearer token file for authenticated XDP management listeners.
        #[arg(long, env = "RGNIX_XDP_ADMIN_TOKEN_FILE")]
        token_file: Option<PathBuf>,
        /// Optional CA bundle file when querying an HTTPS XDP management listener.
        #[arg(long, env = "RGNIX_XDP_ADMIN_CA_FILE")]
        ca_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "health")]
        ready: bool,
        #[arg(long)]
        health: bool,
    },
    /// Replay a classic Ethernet PCAP through the kernel and explain matched rules.
    Replay {
        /// Policy source (`.rgl`, precompiled `.o`, or `builtin` for zero-clang embedded CO-RE).
        #[arg(required_unless_present = "builtin")]
        source: Option<PathBuf>,
        /// Use the embedded precompiled CO-RE XDP program configured via `--config` (no clang required).
        #[arg(long)]
        builtin: bool,
        #[arg(long)]
        pcap: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "clang", env = "RGNIX_XDP_CLANG")]
        clang: PathBuf,
    },
    /// Remove only the persistent link and state owned by this interface.
    Detach {
        #[arg(long)]
        interface: String,
        #[arg(long, value_enum, default_value = "native")]
        mode: Mode,
        #[arg(long, env = "RGNIX_XDP_PIN_DIR")]
        pin_dir: Option<PathBuf>,
        #[arg(long, env = "RGNIX_XDP_LOCK_DIR")]
        lock_dir: Option<PathBuf>,
    },
    /// Atomically point a watched configuration at an immutable saved policy revision.
    Rollback {
        #[arg(long)]
        history_dir: PathBuf,
        #[arg(long)]
        revision: String,
        #[arg(long)]
        config: PathBuf,
    },
}

pub fn run(command: Command) -> Result<()> {
    run_with_extensions(command, crate::ext::RuntimeExtensions::default())
}

pub fn run_with_extensions(
    command: Command,
    extensions: crate::ext::RuntimeExtensions,
) -> Result<()> {
    match command {
        Command::Compile {
            source,
            output,
            dispatcher,
            config,
            clang,
        } => {
            let settings = config::Config::read(config.as_deref())?;
            let object = compiler::compile_with_config(
                &crate::script::read_source(&source)
                    .with_context(|| source.display().to_string())?,
                &clang,
                Some(&settings),
                dispatcher,
                config::HookKind::Xdp,
            )
            .with_context(|| source.display().to_string())?;
            crate::controls::write_atomic(&output, &object, None, false)?;
            println!(
                "compiled {} -> {} ({} bytes)",
                source.display(),
                output.display(),
                object.len()
            );
            Ok(())
        }
        Command::Check {
            source,
            builtin,
            kernel,
            config,
            clang,
        } => {
            let source = resolve_policy_source(source, builtin)?;
            ensure!(
                kernel || source.extension().is_none_or(|s| s != "o"),
                "precompiled objects require --kernel for validation"
            );
            let candidate =
                artifact::Inputs::read(&source, config.as_deref())?.prepare(&clang, None)?;
            let object = &candidate.object;
            if kernel {
                verify(candidate.clone())?;
            }
            println!(
                "XDP policy valid: {} ({} bytes, kernel verification: {kernel})",
                source.display(),
                object.len()
            );
            Ok(())
        }
        #[cfg(target_os = "linux")]
        Command::Run {
            source,
            builtin,
            interface,
            mode,
            admin,
            config,
            watch_interval,
            pin_dir,
            lock_dir,
            persist,
            history_dir,
            otlp,
            clang,
            ban_socket,
            ban_socket_gid,
        } => {
            let source = resolve_policy_source(source, builtin)?;
            service::run_with_extensions(
                service::Options {
                    source,
                    interface,
                    mode,
                    admin,
                    config,
                    watch_interval,
                    pin_dir,
                    lock_dir,
                    persist,
                    history_dir,
                    otlp,
                    clang,
                    ban_socket,
                    ban_socket_gid,
                },
                extensions,
            )
        }
        #[cfg(target_os = "linux")]
        Command::Test {
            source,
            builtin,
            packet,
            config,
            repeat,
            clang,
        } => {
            let source = resolve_policy_source(source, builtin)?;
            let loaded = kernel::Loaded::configured(
                artifact::Inputs::read(&source, config.as_deref())?.prepare(&clang, None)?,
                None,
            )?;
            let frame = config::read_bounded(&packet, 65536)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&loaded.test(&frame, repeat)?)?
            );
            Ok(())
        }
        Command::Rollback {
            history_dir,
            revision,
            config,
        } => history::rollback_with_extensions(
            &history_dir,
            &revision,
            &config,
            extensions.history_cipher.as_deref(),
            extensions.audit_sink.as_deref(),
        ),
        #[cfg(target_os = "linux")]
        Command::Doctor { interface } => diagnostics::doctor(&interface),
        #[cfg(target_os = "linux")]
        Command::Status {
            admin,
            admin_url,
            token_file,
            ca_file,
            ready,
            health,
        } => diagnostics::status(
            admin,
            admin_url.as_deref(),
            token_file.as_deref(),
            ca_file.as_deref(),
            ready,
            health,
        ),
        #[cfg(target_os = "linux")]
        Command::Replay {
            source,
            builtin,
            pcap,
            config,
            clang,
        } => {
            let source = resolve_policy_source(source, builtin)?;
            diagnostics::replay(&source, &pcap, config.as_deref(), &clang)
        }
        #[cfg(target_os = "linux")]
        Command::Detach {
            interface,
            mode,
            pin_dir,
            lock_dir,
        } => {
            let ifaces = resolve_interfaces(&interface)?;
            let multi = ifaces.len() > 1;
            for iface in ifaces {
                let per_pin = if multi {
                    pin_dir.as_ref().map(|d| d.join(&iface))
                } else {
                    pin_dir.clone()
                };
                lifecycle::Pins::open_with_options(
                    &iface,
                    mode,
                    per_pin,
                    lock_dir.as_deref(),
                    true,
                    true,
                )?
                .detach()?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        _ => anyhow::bail!(
            "XDP execution requires Linux with BPF links and atomics (kernel 5.12+); compilation can run wherever Clang supports bpfel"
        ),
    }
}

fn resolve_policy_source(source: Option<PathBuf>, builtin: bool) -> Result<PathBuf> {
    if builtin {
        ensure!(
            source.is_none(),
            "cannot combine --builtin with an explicit policy source path"
        );
        return Ok(PathBuf::from(artifact::BUILTIN_SOURCE_SENTINEL));
    }
    source.context("policy source path is required unless --builtin is set")
}

/// Parses Linux `/proc/net/route` content and picks the non-loopback default-route interface
/// (`Destination == 00000000` and `Mask == 00000000`) with the lowest metric.
pub(crate) fn parse_default_interface_from_route_table(table: &str) -> Result<String> {
    let mut best: Option<(u32, String)> = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = cols[7];
        if iface != "lo" && dest == "00000000" && mask == "00000000" {
            let replace = best.as_ref().is_none_or(|(m, _)| metric < *m);
            if replace {
                best = Some((metric, iface.to_owned()));
            }
        }
    }
    best.map(|(_, iface)| iface).context(
        "could not auto-detect default-route network interface from /proc/net/route; pass --interface <nic> explicitly",
    )
}

/// Resolves `--interface` supporting `auto` (default-route NIC) and comma-separated multi-NIC lists.
pub(crate) fn resolve_interfaces(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resolved = if trimmed.eq_ignore_ascii_case("auto") {
            let table = std::fs::read_to_string("/proc/net/route")
                .context("read /proc/net/route to resolve --interface auto")?;
            parse_default_interface_from_route_table(&table)?
        } else {
            ensure!(
                trimmed.len() < 16 && !trimmed.chars().any(char::is_control),
                "invalid interface name {trimmed:?}"
            );
            trimmed.to_owned()
        };
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    ensure!(!out.is_empty(), "at least one --interface is required");
    Ok(out)
}

pub(crate) fn read_object(path: &Path) -> Result<Vec<u8>> {
    let bytes = config::read_bounded(path, 4 * 1024 * 1024)?;
    ensure!(bytes.starts_with(b"\x7fELF"), "expected an eBPF ELF object");
    Ok(bytes)
}
fn verify(candidate: artifact::Candidate) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        kernel::Loaded::configured(candidate, None)?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = candidate;
        anyhow::bail!("kernel verification requires Linux")
    }
}

#[cfg(test)]
mod interface_tests {
    use super::*;

    #[test]
    fn parse_default_interface_selects_lowest_metric_non_loopback_route() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
ens5\t00000000\t010010AC\t0003\t0\t0\t200\t00000000\t0\t0\t0
eth0\t00000000\t010010AC\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t000010AC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_default_interface_from_route_table(table).unwrap(),
            "eth0"
        );
        assert!(parse_default_interface_from_route_table("Iface\tDestination\n").is_err());
        assert_eq!(
            resolve_interfaces("eth0, eth1, eth0").unwrap(),
            vec!["eth0".to_owned(), "eth1".to_owned()]
        );
    }
}
