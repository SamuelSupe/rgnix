#[cfg(test)]
use super::Engine;
use super::EngineOptions;
#[cfg(feature = "kubernetes")]
use crate::ingress;
use std::{net::SocketAddr, path::PathBuf};

pub(crate) fn env_parse_opt_clamped<T: std::str::FromStr + Ord>(
    name: &str,
    min: T,
    max: T,
) -> Option<T> {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<T>().ok())
        .map(|v| v.clamp(min, max))
}

pub(crate) fn env_parse_clamped<T: std::str::FromStr + Ord>(
    name: &str,
    default: T,
    min: T,
    max: T,
) -> T {
    env_parse_opt_clamped(name, min, max).unwrap_or(default)
}

pub(crate) fn max_admission_concurrency() -> usize {
    env_parse_clamped("RGNIX_MAX_ADMISSION_CONCURRENCY", 32, 1, 512)
}

pub(crate) fn max_concurrent_simulations() -> usize {
    env_parse_clamped("RGNIX_MAX_CONCURRENT_SIMULATIONS", 2, 1, 128)
}

#[derive(Clone, clap::Args)]
pub struct Limits {
    #[command(flatten)]
    pub engine: EngineOptions,
    /// Maximum accepted Hyper connections across listeners, including TLS handshakes and tunnels.
    #[arg(long, default_value_t = 16384)]
    pub hyper_max_connections: usize,
    /// Per-source IP connection limit; 0 selects min(process limit / 4, 1024).
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_ip: usize,
    /// Per-listener connection limit; 0 divides the process limit across listeners.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_connections_per_listener: usize,
    /// Pending TLS/QUIC handshakes and initial TCP requests; 0 selects an automatic limit.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes: usize,
    /// Pending handshakes/initial requests per source IP; 0 selects an automatic limit.
    #[arg(long, default_value_t = 0)]
    pub hyper_max_handshakes_per_ip: usize,
    /// A stale native runtime heartbeat makes healthz and readyz fail.
    #[arg(long, default_value_t = 5)]
    pub hyper_worker_stall_timeout_seconds: u64,
    /// Sample native reactor and independent-thread wakeup delay every 1 ms for diagnostics.
    #[arg(long, default_value_t = false)]
    pub hyper_wakeup_probe: bool,
    /// Enable HTTP/3 on the UDP port of each TLS listener (requires the http3 feature).
    #[cfg(feature = "http3")]
    #[arg(long, env = "RGNIX_HYPER_HTTP3")]
    pub hyper_http3: bool,
    /// Optional administrator-owned marker file; creation starts connection draining.
    #[arg(long)]
    pub drain_file: Option<PathBuf>,
    #[arg(long, default_value_t = 5)]
    pub shutdown_grace_seconds: u64,
    #[arg(long, default_value_t = 25)]
    pub shutdown_timeout_seconds: u64,
    /// Publish per-Pod configuration acknowledgements and observe peers selected by publish-service.
    #[arg(long)]
    pub report_replicas: bool,
    /// Administrator-controlled namespace quotas and domains (JSON); automatically reloaded.
    #[arg(long)]
    pub tenant_policy_file: Option<PathBuf>,
    /// Administrator-owned HTTP metric providers for release gates (JSON).
    #[arg(long)]
    pub rollout_metrics_file: Option<PathBuf>,
    /// Administrator-controlled plugin provenance, publisher keys, capability ceilings, and revocations (JSON); automatically reloaded.
    #[arg(long, env = "RGNIX_PLUGIN_TRUST_POLICY_FILE")]
    pub plugin_trust_policy_file: Option<PathBuf>,
    #[arg(long, default_value_t = 2)]
    pub threads: usize,
    /// Idle upstream pool budget per worker; each listener/protocol pool shares threads times this size.
    #[arg(long, default_value_t = 128)]
    pub upstream_keepalive_pool_size: usize,
    #[arg(long, default_value_t = 1024)]
    pub max_inflight: usize,
    /// Maximum combined length of live upload temporary files (bytes or k/m/g); 0 is unlimited.
    #[arg(long, default_value = "0", value_parser = crate::config::size)]
    pub max_upload_temp_bytes: u64,
    #[arg(long, default_value_t = 32)]
    pub max_plugin_instances: usize,
    /// Maximum concurrent background traffic mirror requests process-wide.
    #[arg(long, env = "RGNIX_MAX_MIRRORS", default_value_t = 64)]
    pub max_mirrors: usize,
    #[arg(long, default_value_t = 3)]
    pub upstream_max_fails: usize,
    #[arg(long, default_value_t = 10)]
    pub upstream_fail_timeout_secs: u64,
    /// Require OpenSSL (>= 3.5 LTS) and rustls X25519MLKEM768 support at startup.
    #[arg(long, env = "RGNIX_REQUIRE_PQC")]
    pub require_pqc: bool,
    /// Linux io_uring async file I/O mode: auto (probe and fallback), on (fail-fast), or off.
    #[arg(long, value_enum, env = "RGNIX_IO_URING", default_value_t = crate::io_uring::Mode::Auto)]
    pub io_uring: crate::io_uring::Mode,
    /// Per-worker io_uring submission queue entries (power of two, 64..=16384).
    #[arg(long, env = "RGNIX_IO_URING_ENTRIES", default_value_t = 1024)]
    pub io_uring_entries: u32,
    /// Experimental Linux io_uring network I/O mode (multishot accept/recv, provided buffer ring, send): off, auto, or on.
    #[arg(long, value_enum, env = "RGNIX_IO_URING_NET", default_value_t = crate::io_uring::Mode::Off)]
    pub io_uring_net: crate::io_uring::Mode,
    /// Per-worker io_uring provided buffer ring entries (power of two, 64..=4096; 16 KiB each).
    #[arg(long, env = "RGNIX_IO_URING_BUF_RING_ENTRIES", default_value_t = 256)]
    pub io_uring_buf_ring_entries: u16,
    /// Enable zero-copy TCP send (IORING_OP_SEND_ZC) for large writes (>= 16 KiB) when io_uring network I/O is active.
    #[arg(long, env = "RGNIX_IO_URING_SEND_ZC", default_value_t = false)]
    pub io_uring_send_zc: bool,
    /// Maximum concurrent asynchronous deception tarpit streams process-wide.
    #[arg(long, env = "RGNIX_MAX_TARPIT_CONCURRENT", default_value_t = crate::defense::deception::DEFAULT_MAX_TARPIT_CONCURRENT)]
    pub max_tarpit_concurrent: usize,
    /// Maximum capacity of the dual-scope sharded TTL taint table.
    #[arg(long, env = "RGNIX_TAINT_TABLE_CAPACITY", default_value_t = crate::defense::taint::DEFAULT_TAINT_CAPACITY)]
    pub taint_table_capacity: usize,
    /// Maximum entries retained in the in-memory WAF/honeypot forensic event ring buffer.
    #[arg(long, env = "RGNIX_FORENSIC_RING_CAPACITY", default_value_t = crate::defense::forensic::DEFAULT_FORENSIC_RING_CAPACITY)]
    pub forensic_ring_capacity: usize,
    /// Maximum unique rate-limit keys tracked by the process-wide route rate limiter.
    #[arg(long, env = "RGNIX_RATE_LIMIT_TABLE_CAPACITY", default_value_t = 16384)]
    pub rate_limit_table_capacity: usize,
    /// Optional UDP bind address enabling HMAC-authenticated multi-replica taint gossip sync.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_BIND")]
    pub defense_gossip_bind: Option<SocketAddr>,
    /// UDP port used when targeting peer Gateway Pods discovered via Kubernetes EndpointSlice.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_PORT", default_value_t = crate::defense::gossip::DEFAULT_GOSSIP_PORT)]
    pub defense_gossip_port: u16,
    /// Optional comma-separated static peer UDP addresses for taint gossip sync.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_PEERS", value_delimiter = ',')]
    pub defense_gossip_peers: Vec<SocketAddr>,
    /// Optional 32..=4096 byte shared secret file authenticating taint gossip packets and canary cookies.
    #[arg(long, env = "RGNIX_DEFENSE_GOSSIP_SECRET_FILE")]
    pub defense_gossip_secret_file: Option<PathBuf>,
    #[command(flatten)]
    pub ebpf: crate::xdp::handoff::EbpfHandoffArgs,
}

#[cfg(test)]
impl Limits {
    pub(crate) fn for_test() -> Self {
        Self {
            engine: EngineOptions {
                engine: Some(Engine::Hyper),
            },
            hyper_max_connections: 1024,
            hyper_max_connections_per_ip: 0,
            hyper_max_connections_per_listener: 0,
            hyper_max_handshakes: 0,
            hyper_max_handshakes_per_ip: 0,
            hyper_worker_stall_timeout_seconds: 5,
            hyper_wakeup_probe: false,
            #[cfg(feature = "http3")]
            hyper_http3: false,
            drain_file: None,
            shutdown_grace_seconds: 5,
            shutdown_timeout_seconds: 25,
            report_replicas: false,
            tenant_policy_file: None,
            rollout_metrics_file: None,
            plugin_trust_policy_file: None,
            threads: 1,
            upstream_keepalive_pool_size: 16,
            max_inflight: 64,
            max_upload_temp_bytes: 0,
            max_plugin_instances: 8,
            max_mirrors: 64,
            upstream_max_fails: 1,
            upstream_fail_timeout_secs: 60,
            require_pqc: false,
            io_uring: crate::io_uring::Mode::Auto,
            io_uring_entries: 1024,
            io_uring_net: crate::io_uring::Mode::Off,
            io_uring_buf_ring_entries: 256,
            io_uring_send_zc: false,
            max_tarpit_concurrent: crate::defense::deception::DEFAULT_MAX_TARPIT_CONCURRENT,
            taint_table_capacity: crate::defense::taint::DEFAULT_TAINT_CAPACITY,
            forensic_ring_capacity: crate::defense::forensic::DEFAULT_FORENSIC_RING_CAPACITY,
            rate_limit_table_capacity: 16384,
            defense_gossip_bind: None,
            defense_gossip_port: crate::defense::gossip::DEFAULT_GOSSIP_PORT,
            defense_gossip_peers: vec![],
            defense_gossip_secret_file: None,
            ebpf: crate::xdp::handoff::EbpfHandoffArgs::default(),
        }
    }
}

pub enum Source {
    File(PathBuf),
    #[cfg(feature = "kubernetes")]
    Ingress(ingress::Options),
    #[cfg(feature = "kubernetes")]
    Gateway(crate::gateway::Options),
}
