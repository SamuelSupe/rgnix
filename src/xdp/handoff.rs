use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const DEFAULT_TLS_FLOOD_THRESHOLD: u32 = 20;
const DEFAULT_TLS_FLOOD_WINDOW_SECS: u64 = 10;
const DEFAULT_TLS_FLOOD_IPV6_PREFIX: u8 = 128;
const FLOOD_TRACKER_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FloodConfig {
    /// Failures within `window_secs` required to trigger an XDP ban; 0 disables TLS flood auto-banning.
    pub threshold: u32,
    pub window_secs: u64,
    pub ipv6_prefix: u8,
}

impl Default for FloodConfig {
    fn default() -> Self {
        Self {
            threshold: DEFAULT_TLS_FLOOD_THRESHOLD,
            window_secs: DEFAULT_TLS_FLOOD_WINDOW_SECS,
            ipv6_prefix: DEFAULT_TLS_FLOOD_IPV6_PREFIX,
        }
    }
}

impl FloodConfig {
    pub fn from_env() -> Self {
        Self {
            threshold: crate::runtime::env_parse_clamped(
                "RGNIX_XDP_TLS_FLOOD_THRESHOLD",
                DEFAULT_TLS_FLOOD_THRESHOLD,
                0,
                u32::MAX,
            ),
            window_secs: crate::runtime::env_parse_clamped(
                "RGNIX_XDP_TLS_FLOOD_WINDOW_SECS",
                DEFAULT_TLS_FLOOD_WINDOW_SECS,
                1,
                3600,
            ),
            ipv6_prefix: crate::runtime::env_parse_clamped(
                "RGNIX_XDP_TLS_FLOOD_IPV6_PREFIX",
                DEFAULT_TLS_FLOOD_IPV6_PREFIX,
                48,
                128,
            ),
        }
    }
}

fn flood_tracker_capacity() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_XDP_TLS_FLOOD_CAPACITY",
            FLOOD_TRACKER_CAPACITY,
            64,
            262_144,
        )
    })
}

fn ban_cooldown_secs() -> u64 {
    static SECS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SECS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_XDP_BAN_COOLDOWN_SECS", 30u64, 1, 3600)
    })
}

fn ban_socket_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_millis(crate::runtime::env_parse_clamped(
            "RGNIX_XDP_BAN_SOCKET_TIMEOUT_MS",
            500u64,
            100,
            30_000,
        ))
    })
}

fn ban_queue_cap() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_XDP_BAN_QUEUE_CAP", 512usize, 32, 32_768)
    })
}

#[derive(Clone, Debug, Default, clap::Args)]
pub struct EbpfHandoffArgs {
    /// Unix domain socket exposed by privileged `rgnix xdp run --ban-socket` for sub-ms L7 dynamic bans.
    #[arg(long, env = "RGNIX_EBPF_BAN_SOCKET")]
    pub ebpf_ban_socket: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BanRequest {
    pub cidr: String,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub reason: String,
}

#[derive(Clone, Debug)]
pub enum BanOp {
    Upsert(BanRequest),
    Delete { cidr: String },
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct BanReceiver {
    delete_rx: tokio::sync::mpsc::Receiver<String>,
    upsert_rx: tokio::sync::mpsc::Receiver<BanOp>,
}

#[derive(Clone)]
pub struct BanClient {
    upsert_tx: Option<tokio::sync::mpsc::Sender<BanOp>>,
    delete_tx: Option<tokio::sync::mpsc::Sender<String>>,
    ipv6_prefix: u8,
    tracker: Arc<Mutex<FloodTracker>>,
}

struct FloodEntry {
    window_start: Instant,
    last_seen: Instant,
    seq: u64,
    failures: u32,
    last_banned: Option<Instant>,
}

struct FloodTracker {
    entries: HashMap<IpAddr, FloodEntry>,
    seq: u64,
    config: FloodConfig,
}

fn mask_ipv6_prefix(v6: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    if prefix == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    if prefix < 48 {
        let mask = u128::MAX << (128 - prefix);
        return Ipv6Addr::from(u128::from(v6) & mask);
    }
    Ipv6Addr::from(crate::defense::taint::mask_v6_prefix(v6, prefix))
}

fn flood_key(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match crate::identity::canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => IpAddr::V6(mask_ipv6_prefix(v6, ipv6_prefix)),
    }
}

impl FloodTracker {
    fn new(config: FloodConfig) -> Self {
        Self {
            entries: HashMap::new(),
            seq: 0,
            config,
        }
    }

    fn record_failure_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.config.threshold == 0 {
            return false;
        }
        let ip = flood_key(ip, self.config.ipv6_prefix);
        let stale_secs = self.config.window_secs.max(60);
        let cap = flood_tracker_capacity();
        if self.entries.len() >= cap && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, v| now.duration_since(v.last_seen).as_secs() < stale_secs);
            if self.entries.len() >= cap
                && let Some(evict) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| (v.last_seen, v.seq))
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&evict);
            }
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let entry = self.entries.entry(ip).or_insert(FloodEntry {
            window_start: now,
            last_seen: now,
            seq,
            failures: 0,
            last_banned: None,
        });
        entry.last_seen = now;
        entry.seq = seq;
        if now.duration_since(entry.window_start).as_secs() >= self.config.window_secs {
            entry.window_start = now;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.config.threshold {
            let cooldown_ok = entry
                .last_banned
                .is_none_or(|t| now.duration_since(t).as_secs() >= ban_cooldown_secs());
            if cooldown_ok {
                entry.last_banned = Some(now);
                return true;
            }
        }
        false
    }

    fn record_failure(&mut self, ip: IpAddr) -> bool {
        self.record_failure_at(ip, Instant::now())
    }
}

impl BanClient {
    pub fn disabled() -> Self {
        Self {
            upsert_tx: None,
            delete_tx: None,
            ipv6_prefix: DEFAULT_TLS_FLOOD_IPV6_PREFIX,
            tracker: Arc::new(Mutex::new(FloodTracker::new(FloodConfig::default()))),
        }
    }

    pub fn spawn(
        socket_path: Option<PathBuf>,
    ) -> (Arc<Self>, Option<BanReceiver>, Option<PathBuf>) {
        Self::spawn_with_config(socket_path, FloodConfig::from_env())
    }

    pub fn spawn_with_config(
        socket_path: Option<PathBuf>,
        flood_config: FloodConfig,
    ) -> (Arc<Self>, Option<BanReceiver>, Option<PathBuf>) {
        let Some(socket_path) = socket_path else {
            return (Arc::new(Self::disabled()), None, None);
        };
        let qcap = ban_queue_cap();
        let (upsert_tx, upsert_rx) = tokio::sync::mpsc::channel::<BanOp>(qcap);
        let (delete_tx, delete_rx) = tokio::sync::mpsc::channel::<String>(qcap.saturating_mul(2));
        let client = Arc::new(Self {
            upsert_tx: Some(upsert_tx),
            delete_tx: Some(delete_tx),
            ipv6_prefix: flood_config.ipv6_prefix.clamp(48, 128),
            tracker: Arc::new(Mutex::new(FloodTracker::new(flood_config))),
        });
        (
            client,
            Some(BanReceiver {
                delete_rx,
                upsert_rx,
            }),
            Some(socket_path),
        )
    }

    pub async fn run_dispatcher(socket_path: PathBuf, mut rx: BanReceiver) {
        #[cfg(not(unix))]
        {
            let _ = (&socket_path, &mut rx);
        }
        #[cfg(unix)]
        loop {
            let op = tokio::select! {
                biased;
                del = rx.delete_rx.recv() => match del {
                    Some(cidr) => BanOp::Delete { cidr },
                    None => match rx.upsert_rx.recv().await {
                        Some(op) => op,
                        None => break,
                    },
                },
                op = rx.upsert_rx.recv() => match op {
                    Some(op) => op,
                    None => match rx.delete_rx.recv().await {
                        Some(cidr) => BanOp::Delete { cidr },
                        None => break,
                    },
                },
            };
            match op {
                BanOp::Upsert(req) => {
                    if let Err(err) = send_ban_unix(&socket_path, &req).await {
                        log::warn!(
                            "dynamic ban dispatch failed for {}: {}",
                            req.cidr,
                            err.message
                        );
                    }
                }
                BanOp::Delete { cidr } => {
                    for attempt in 0..3u32 {
                        match send_unban_unix(&socket_path, &cidr).await {
                            Ok(()) => break,
                            Err(err) if attempt < 2 && err.retryable => {
                                tokio::time::sleep(Duration::from_millis(50u64 << attempt)).await;
                            }
                            Err(err) => {
                                log::warn!(
                                    "dynamic unban dispatch failed for {cidr}: {}",
                                    err.message
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn record_tls_handshake_failure(&self, ip: IpAddr) {
        let ip = crate::identity::canonical_ip(ip);
        if self.upsert_tx.is_none() || ip.is_loopback() || ip.is_unspecified() {
            return;
        }
        let trigger = self
            .tracker
            .lock()
            .map(|mut g| g.record_failure(ip))
            .unwrap_or(false);
        if trigger {
            self.ban_ip(ip, 0, "tls_handshake_flood");
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.upsert_tx.is_some()
    }

    fn ip_to_ban_cidr_with_prefix(&self, ip: IpAddr, v6_prefix: u8) -> String {
        match crate::identity::canonical_ip(ip) {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => {
                let pfx = v6_prefix.clamp(48, 128);
                let net = mask_ipv6_prefix(v6, pfx);
                format!("{net}/{pfx}")
            }
        }
    }

    #[cfg(test)]
    fn ip_to_ban_cidr(&self, ip: IpAddr) -> String {
        self.ip_to_ban_cidr_with_prefix(ip, self.ipv6_prefix)
    }

    pub fn ban_ip(&self, ip: IpAddr, ttl_secs: u64, reason: &str) {
        self.ban_ip_with_v6_prefix(ip, ttl_secs, reason, self.ipv6_prefix);
    }

    pub fn ban_ip_with_v6_prefix(&self, ip: IpAddr, ttl_secs: u64, reason: &str, v6_prefix: u8) {
        let Some(tx) = &self.upsert_tx else {
            return;
        };
        let cidr = self.ip_to_ban_cidr_with_prefix(ip, v6_prefix);
        let _ = tx.try_send(BanOp::Upsert(BanRequest {
            cidr,
            ttl_secs,
            reason: reason.to_string(),
        }));
    }

    /// Prioritized asynchronous XDP unban (`DELETE /v1/bans`) using a dedicated delete channel
    /// so an upsert burst cannot drop operator/untaint unban operations.
    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        self.unban_ip_with_v6_prefix(ip, self.ipv6_prefix)
    }

    pub fn unban_ip_with_v6_prefix(&self, ip: IpAddr, v6_prefix: u8) -> bool {
        let Some(tx) = &self.delete_tx else {
            return false;
        };
        let cidr = self.ip_to_ban_cidr_with_prefix(ip, v6_prefix);
        tx.try_send(cidr).is_ok()
    }
}

#[cfg(unix)]
struct DispatchError {
    message: String,
    retryable: bool,
}

#[cfg(unix)]
impl DispatchError {
    fn retryable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }
    fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }
}

#[cfg(unix)]
fn parse_http_status(raw: &[u8]) -> Option<u16> {
    let line = raw.split(|b| *b == b'\n').next()?;
    let text = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
    let mut parts = text.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

#[cfg(unix)]
async fn send_unix_http(
    path: &std::path::Path,
    msg: &[u8],
    allow_404: bool,
) -> std::result::Result<(), DispatchError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let io_timeout = ban_socket_timeout();
    let mut stream = tokio::time::timeout(io_timeout, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| DispatchError::retryable("ban socket connect timed out"))?
        .map_err(|e| DispatchError::retryable(format!("ban socket connect failed: {e}")))?;
    tokio::time::timeout(io_timeout, stream.write_all(msg))
        .await
        .map_err(|_| DispatchError::retryable("ban socket write timed out"))?
        .map_err(|e| DispatchError::retryable(format!("ban socket write failed: {e}")))?;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let read_res = tokio::time::timeout(io_timeout, async {
        while buf.len() < 512 && !buf.contains(&b'\n') {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n.min(512 - buf.len())]);
        }
        std::io::Result::Ok(())
    })
    .await
    .map_err(|_| DispatchError::retryable("ban socket read timed out"))?;
    read_res.map_err(|e| DispatchError::retryable(format!("ban socket read failed: {e}")))?;
    if buf.is_empty() {
        return Err(DispatchError::retryable(
            "ban socket closed connection without HTTP response",
        ));
    }
    let Some(status) = parse_http_status(&buf) else {
        return Err(DispatchError::retryable(format!(
            "invalid HTTP response from ban socket: {:?}",
            String::from_utf8_lossy(&buf[..buf.len().min(128)])
        )));
    };
    if (200..300).contains(&status) || (allow_404 && status == 404) {
        return Ok(());
    }
    let msg = format!(
        "ban socket returned HTTP {status}: {}",
        String::from_utf8_lossy(&buf[..buf.len().min(256)]).trim()
    );
    if status >= 500 || status == 429 {
        Err(DispatchError::retryable(msg))
    } else {
        Err(DispatchError::permanent(msg))
    }
}

#[cfg(unix)]
async fn send_unix_json(
    path: &std::path::Path,
    method: &str,
    body: &[u8],
    allow_404: bool,
) -> std::result::Result<(), DispatchError> {
    let mut msg = format!(
        "{method} /v1/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    msg.extend_from_slice(body);
    send_unix_http(path, &msg, allow_404).await
}

#[cfg(unix)]
async fn send_ban_unix(
    path: &std::path::Path,
    req: &BanRequest,
) -> std::result::Result<(), DispatchError> {
    let body = serde_json::to_vec(req)
        .map_err(|e| DispatchError::permanent(format!("serialize ban request: {e}")))?;
    send_unix_json(path, "POST", &body, false).await
}

#[cfg(unix)]
async fn send_unban_unix(
    path: &std::path::Path,
    cidr: &str,
) -> std::result::Result<(), DispatchError> {
    let body = serde_json::json!({ "cidr": cidr }).to_string();
    send_unix_json(path, "DELETE", body.as_bytes(), true).await
}

pub fn parse_cidr_or_ip(raw: &str) -> Result<IpNet> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "empty ban target");
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    let ip: IpAddr = trimmed.parse().context("invalid IP or CIDR")?;
    Ok(IpNet::from(ip))
}

pub fn cidrs_overlap(a: IpNet, b: IpNet) -> bool {
    let a = a.trunc();
    let b = b.trunc();
    match (a, b) {
        (IpNet::V4(a4), IpNet::V4(b4)) => a4.contains(&b4.network()) || b4.contains(&a4.network()),
        (IpNet::V6(a6), IpNet::V6(b6)) => a6.contains(&b6.network()) || b6.contains(&a6.network()),
        _ => false,
    }
}

#[cfg(feature = "xdp")]
pub fn validate_ban_request(
    cidr_str: &str,
    ttl_secs: u64,
    cfg: &super::config::DynamicBanConfig,
    scope: &super::config::Scope,
) -> Result<(IpNet, u64)> {
    let opted_in_private: Vec<IpNet> = std::env::var("RGNIX_XDP_BAN_ALLOW_CIDRS")
        .ok()
        .map(|raw| {
            raw.split(',')
                .filter_map(|s| s.trim().parse::<IpNet>().ok())
                .map(crate::identity::canonical_net)
                .filter(|n| n.prefix_len() > 0)
                .collect()
        })
        .unwrap_or_default();
    validate_ban_request_with_opt_in(cidr_str, ttl_secs, cfg, scope, &opted_in_private)
}

#[cfg(feature = "xdp")]
fn validate_ban_request_with_opt_in(
    cidr_str: &str,
    ttl_secs: u64,
    cfg: &super::config::DynamicBanConfig,
    scope: &super::config::Scope,
    opted_in_private: &[IpNet],
) -> Result<(IpNet, u64)> {
    ensure!(
        cfg.enabled,
        "dynamic bans are disabled in active XDP config"
    );
    let net = parse_cidr_or_ip(cidr_str)?;
    match net {
        IpNet::V4(v4) => {
            ensure!(
                v4.prefix_len() >= cfg.min_prefix_v4,
                "IPv4 prefix /{} exceeds minimum allowed /{}",
                v4.prefix_len(),
                cfg.min_prefix_v4
            );
        }
        IpNet::V6(v6) => {
            ensure!(
                v6.prefix_len() >= cfg.min_prefix_v6,
                "IPv6 prefix /{} exceeds minimum allowed /{}",
                v6.prefix_len(),
                cfg.min_prefix_v6
            );
        }
    }
    // Unconditionally forbidden ranges (unspecified, loopback, link-local/IMDS, multicast,
    // broadcast, IPv4-mapped, NAT64) can never be banned even via `RGNIX_XDP_BAN_ALLOW_CIDRS`.
    const ALWAYS_FORBIDDEN: [&str; 11] = [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "fe80::/10",
        "ff00::/8",
    ];
    for reserved in ALWAYS_FORBIDDEN {
        let reserved: IpNet = reserved.parse().expect("valid static CIDR");
        ensure!(
            !cidrs_overlap(net, reserved),
            "refusing dynamic ban overlapping reserved range {reserved}"
        );
    }
    // Private/internal enterprise ranges (RFC1918, CGNAT, ULA) are forbidden by default,
    // but operators on internal networks may opt in to specific sub-ranges via `RGNIX_XDP_BAN_ALLOW_CIDRS`.
    const PRIVATE_RANGES: [&str; 5] = [
        "100.64.0.0/10",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    ];
    let explicitly_allowed = opted_in_private.iter().any(|allow| allow.contains(&net));
    if !explicitly_allowed {
        for reserved in PRIVATE_RANGES {
            let reserved: IpNet = reserved.parse().expect("valid static CIDR");
            ensure!(
                !cidrs_overlap(net, reserved),
                "refusing dynamic ban overlapping reserved range {reserved}"
            );
        }
    }
    for allowed in cfg
        .allowlist
        .iter()
        .chain(cfg.trusted_proxies.iter())
        .chain(scope.destinations.iter())
    {
        ensure!(
            !cidrs_overlap(net, *allowed),
            "refusing dynamic ban overlapping protected CIDR {allowed}"
        );
    }
    let ttl = if ttl_secs == 0 {
        cfg.default_ttl_secs
    } else {
        ttl_secs
    };
    ensure!(ttl <= 2_592_000, "dynamic ban TTL exceeds 30 days maximum");
    Ok((net, ttl))
}

/// Parses `/proc/<pid>/status` and returns `true` when `target_gid` appears in the `Groups:` line.
pub(crate) fn proc_status_has_group(status_text: &str, target_gid: u32) -> bool {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            return rest
                .split_whitespace()
                .any(|tok| tok.parse::<u32>().ok() == Some(target_gid));
        }
    }
    false
}

#[cfg(all(target_os = "linux", feature = "xdp"))]
pub mod ban_server {
    use super::super::{
        management::{HeadRead, read_http_head, write_http_reply},
        service::State,
    };
    use super::{BanRequest, parse_cidr_or_ip, validate_ban_request};
    use anyhow::{Context, Result, ensure};
    use std::{
        os::{
            fd::AsRawFd,
            unix::{
                ffi::OsStrExt,
                fs::{FileTypeExt, PermissionsExt},
                net::UnixListener as StdUnixListener,
            },
        },
        path::Path,
        sync::{Arc, Mutex},
        time::Duration,
    };
    use tokio::{
        io::AsyncReadExt,
        net::{UnixListener, UnixStream},
        sync::Semaphore,
    };

    pub fn bind(path: &Path, allowed_gid: Option<u32>) -> Result<UnixListener> {
        use std::os::unix::fs::MetadataExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .context("ban socket path must have a parent directory")?;
        let parent_meta = std::fs::symlink_metadata(parent)
            .with_context(|| format!("stat ban socket parent {}", parent.display()))?;
        ensure!(
            parent_meta.is_dir() && !parent_meta.file_type().is_symlink(),
            "ban socket parent must be a real directory"
        );
        let euid = unsafe { libc::geteuid() };
        ensure!(
            parent_meta.uid() == 0 || parent_meta.uid() == euid,
            "ban socket parent directory must be owned by root or current user"
        );
        ensure!(
            parent_meta.mode() & 0o022 == 0,
            "ban socket parent directory must not be group- or world-writable"
        );
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            ensure!(
                !meta.file_type().is_symlink(),
                "ban socket path must not be a symlink"
            );
            ensure!(
                meta.file_type().is_socket(),
                "existing ban socket path is not a socket"
            );
            std::fs::remove_file(path)?;
        }
        // Bind to a private sibling path, tighten permissions/group ownership before
        // publishing, then atomically rename onto `path` to eliminate any umask window.
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let tmp_name = format!(
            ".rgnix-ban-{}-{:016x}.sock",
            std::process::id(),
            rand::random::<u64>()
        );
        let tmp_path = parent.join(tmp_name);
        let std_listener = StdUnixListener::bind(&tmp_path)
            .with_context(|| format!("bind dynamic ban socket {}", tmp_path.display()))?;
        let publish = (|| -> Result<()> {
            let meta = std::fs::symlink_metadata(&tmp_path)?;
            ensure!(
                meta.file_type().is_socket() && !meta.file_type().is_symlink(),
                "bound ban socket changed unexpectedly"
            );
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o660))?;
            if let Some(gid) = allowed_gid {
                let cpath = std::ffi::CString::new(tmp_path.as_os_str().as_bytes())?;
                let rc =
                    unsafe { libc::chown(cpath.as_ptr(), libc::uid_t::MAX, gid as libc::gid_t) };
                ensure!(
                    rc == 0,
                    "chown dynamic ban socket {} failed: {}",
                    tmp_path.display(),
                    std::io::Error::last_os_error()
                );
            }
            std::fs::rename(&tmp_path, path)
                .with_context(|| format!("publish dynamic ban socket {}", path.display()))?;
            Ok(())
        })();
        if let Err(err) = publish {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
        std_listener.set_nonblocking(true)?;
        Ok(UnixListener::from_std(std_listener)?)
    }

    pub(in crate::xdp) async fn serve(
        listener: UnixListener,
        state: Arc<Mutex<State>>,
        allowed_gid: Option<u32>,
    ) -> Result<()> {
        let permits = Arc::new(Semaphore::new(16));
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(conn) => conn,
                Err(err) => {
                    log::warn!("XDP ban socket accept failed (retrying): {err}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            if let Ok(permit) = permits.clone().try_acquire_owned() {
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        handle(stream, state, allowed_gid),
                    )
                    .await;
                });
            }
        }
    }

    pub(super) fn parse_ban_request_head(head: &[u8]) -> Result<(String, String, usize)> {
        let text = std::str::from_utf8(head).context("non-UTF-8 request header")?;
        let mut lines = text.split("\r\n");
        let first = lines.next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("malformed HTTP request line");
        };
        ensure!(
            matches!(version, "HTTP/1.0" | "HTTP/1.1"),
            "unsupported HTTP version"
        );
        let mut content_len: Option<usize> = None;
        for line in lines {
            if line.is_empty() {
                break;
            }
            let Some((k, v)) = line.split_once(':') else {
                anyhow::bail!("malformed HTTP header");
            };
            if k.eq_ignore_ascii_case("transfer-encoding") {
                anyhow::bail!("transfer-encoding is unsupported on ban socket");
            }
            if k.eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .context("invalid content-length")?;
                if let Some(prev) = content_len {
                    ensure!(prev == parsed, "conflicting content-length headers");
                }
                content_len = Some(parsed);
            }
        }
        Ok((
            method.to_string(),
            target.to_string(),
            content_len.unwrap_or(0),
        ))
    }

    pub(super) fn decode_delete_path_target(rest: &str) -> Result<String> {
        percent_encoding::percent_decode_str(rest)
            .decode_utf8()
            .context("invalid UTF-8 target CIDR")
            .map(std::borrow::Cow::into_owned)
    }

    fn peer_authorized(stream: &UnixStream, allowed_gid: Option<u32>) -> bool {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return false;
        }
        let euid = unsafe { libc::geteuid() };
        if cred.uid == 0 || cred.uid == euid {
            return true;
        }
        if let Some(g) = allowed_gid {
            if cred.gid == g {
                return true;
            }
            if cred.pid > 0
                && let Ok(status) = std::fs::read_to_string(format!("/proc/{}/status", cred.pid))
                && super::proc_status_has_group(&status, g)
            {
                return true;
            }
        }
        false
    }

    fn err_json(msg: impl std::fmt::Display) -> String {
        serde_json::json!({ "error": msg.to_string() }).to_string()
    }

    async fn handle(
        mut stream: UnixStream,
        state: Arc<Mutex<State>>,
        allowed_gid: Option<u32>,
    ) -> Result<()> {
        if !peer_authorized(&stream, allowed_gid) {
            return write_reply(
                &mut stream,
                403,
                r#"{"error":"forbidden peer credentials"}"#,
            )
            .await;
        }
        let (mut raw, header_end) = match read_http_head(&mut stream, 8192).await? {
            HeadRead::Eof => return Ok(()),
            HeadRead::TooLarge => {
                return write_reply(&mut stream, 431, r#"{"error":"request header too large"}"#)
                    .await;
            }
            HeadRead::Ready { raw, header_end } => (raw, header_end),
        };
        let (method, target, content_len) = match parse_ban_request_head(&raw[..header_end]) {
            Ok(parsed) => parsed,
            Err(err) => {
                let body = err_json(format!("{err:#}"));
                return write_reply(&mut stream, 400, &body).await;
            }
        };
        if content_len > 8192 {
            return write_reply(&mut stream, 400, r#"{"error":"body too large"}"#).await;
        }
        let mut buf = [0u8; 1024];
        while raw.len() < header_end + content_len {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return write_reply(&mut stream, 400, r#"{"error":"truncated request body"}"#)
                    .await;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[header_end..header_end + content_len].to_vec();
        let (status, json) = tokio::task::spawn_blocking(move || -> Result<(u16, String)> {
            let mut active = state
                .lock()
                .map_err(|_| anyhow::anyhow!("XDP state poisoned"))?;
            Ok(match (method.as_str(), target.as_str()) {
                ("GET", "/v1/bans/stats") => {
                    let (entries, _) = active.prune_dynamic_bans().unwrap_or((0, 0));
                    active.dynamic_ban_entries = entries;
                    let stats = active.all_stats().unwrap_or([0; 32]);
                    let drops = active.previous[13].saturating_add(stats[13]);
                    (
                        200,
                        serde_json::json!({
                            "enabled": active.loaded.candidate.config.dynamic_bans.enabled,
                            "active": entries,
                            "capacity": super::super::config::DYNAMIC_BAN_CAPACITY,
                            "ban_drops": drops,
                            "rejected": active.dynamic_ban_rejected,
                        })
                        .to_string(),
                    )
                }
                ("POST", "/v1/bans") => match serde_json::from_slice::<BanRequest>(&body) {
                    Ok(req) => {
                        let cfg = &active.loaded.candidate.config;
                        match validate_ban_request(
                            &req.cidr,
                            req.ttl_secs,
                            &cfg.dynamic_bans,
                            &cfg.scope,
                        ) {
                            Ok((net, ttl)) => match active.upsert_dynamic_ban(net, ttl) {
                                Ok(()) => (
                                    200,
                                    serde_json::json!({
                                        "status": "banned",
                                        "cidr": net.to_string(),
                                        "ttl_secs": ttl
                                    })
                                    .to_string(),
                                ),
                                Err(err) => {
                                    active.dynamic_ban_rejected += 1;
                                    (400, err_json(format_args!("{err:#}")))
                                }
                            },
                            Err(err) => {
                                active.dynamic_ban_rejected += 1;
                                (403, err_json(format_args!("{err:#}")))
                            }
                        }
                    }
                    Err(err) => (400, err_json(format_args!("invalid json: {err}"))),
                },
                ("DELETE", p) if p == "/v1/bans" || p.starts_with("/v1/bans/") => {
                    let target_cidr = if let Some(rest) = p.strip_prefix("/v1/bans/") {
                        decode_delete_path_target(rest)
                    } else if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        v.get("cidr")
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                            .context("missing cidr field")
                    } else {
                        Err(anyhow::anyhow!("missing target cidr"))
                    };
                    match target_cidr.and_then(|raw| parse_cidr_or_ip(&raw)) {
                        Ok(net) => match active.delete_dynamic_ban(net) {
                            Ok(()) => (
                                200,
                                serde_json::json!({ "status": "deleted", "cidr": net.to_string() })
                                    .to_string(),
                            ),
                            Err(err) => (404, err_json(format_args!("{err:#}"))),
                        },
                        Err(err) => (400, err_json(format_args!("{err:#}"))),
                    }
                }
                _ => (404, r#"{"error":"not found"}"#.to_string()),
            })
        })
        .await
        .context("XDP ban handler task panicked")??;
        write_reply(&mut stream, status, &json).await
    }

    async fn write_reply(stream: &mut UnixStream, status: u16, json: &str) -> Result<()> {
        write_http_reply(stream, status, "application/json", "", json, false).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_status_has_group_matches_supplemental_groups() {
        let status = "Name:\trgnix\nUid:\t10101\t10101\t10101\t10101\nGid:\t10101\t10101\t10101\t10101\nGroups:\t100 10101 20050 \n";
        assert!(proc_status_has_group(status, 20050));
        assert!(proc_status_has_group(status, 100));
        assert!(!proc_status_has_group(status, 9999));
        assert!(!proc_status_has_group("Name:\trgnix\n", 100));
    }

    #[test]
    fn flood_tracker_respects_config_threshold_ipv6_prefix_and_oldest_eviction() {
        // 1. threshold = 0 disables TLS flood auto-banning completely.
        let mut disabled = FloodTracker::new(FloodConfig {
            threshold: 0,
            window_secs: 10,
            ipv6_prefix: 128,
        });
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        for _ in 0..50 {
            assert!(!disabled.record_failure(ip));
        }

        // 2. Default safer /128 IPv6 prefix isolates individual hosts instead of nuking /64.
        let mut v6_tracker = FloodTracker::new(FloodConfig {
            threshold: 3,
            window_secs: 10,
            ipv6_prefix: 128,
        });
        let host_a: IpAddr = "2001:db8::1".parse().unwrap();
        let host_b: IpAddr = "2001:db8::2".parse().unwrap();
        assert!(!v6_tracker.record_failure(host_a));
        assert!(!v6_tracker.record_failure(host_a));
        assert!(!v6_tracker.record_failure(host_b));
        assert!(v6_tracker.record_failure(host_a));

        // Configurable /64 aggregates hosts within the same /64 when explicitly requested.
        let mut v6_64 = FloodTracker::new(FloodConfig {
            threshold: 3,
            window_secs: 10,
            ipv6_prefix: 64,
        });
        assert!(!v6_64.record_failure(host_a));
        assert!(!v6_64.record_failure(host_b));
        assert!(v6_64.record_failure("2001:db8::3".parse().unwrap()));

        // 3. Oldest-entry eviction when full (1024 entries): oldest IP is evicted, newer ones stay.
        let mut tracker = FloodTracker::new(FloodConfig {
            threshold: 10,
            window_secs: 60,
            ipv6_prefix: 128,
        });
        let t0 = Instant::now();
        let oldest = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
        tracker.record_failure_at(oldest, t0);
        for i in 1..FLOOD_TRACKER_CAPACITY {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0xc633_6400u32 + (i as u32) + 1));
            tracker.record_failure_at(ip, t0 + Duration::from_millis(i as u64));
        }
        assert_eq!(tracker.entries.len(), FLOOD_TRACKER_CAPACITY);
        let newest = IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 250));
        tracker.record_failure_at(newest, t0 + Duration::from_secs(2));
        assert_eq!(tracker.entries.len(), FLOOD_TRACKER_CAPACITY);
        assert!(
            !tracker.entries.contains_key(&oldest),
            "oldest entry must be evicted first"
        );
        assert!(tracker.entries.contains_key(&newest));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unban_is_prioritized_over_saturated_upserts_and_retries_transient_503() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("ban.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let del_attempts = Arc::new(AtomicUsize::new(0));
        let reqs_bg = requests.clone();
        let del_bg = del_attempts.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let is_delete = text.starts_with("DELETE ");
                reqs_bg.lock().unwrap().push(text);
                let reply = if is_delete && del_bg.fetch_add(1, Ordering::SeqCst) == 0 {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n{}"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
                };
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });

        let (client, rx, path) =
            BanClient::spawn_with_config(Some(sock_path.clone()), FloodConfig::default());
        // Saturate the entire 512-slot upsert channel BEFORE starting dispatcher.
        for i in 0..600u32 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                198,
                51,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            client.ban_ip(ip, 60, "burst");
        }
        // Even with upsert queue completely full, unban_ip MUST succeed via dedicated delete channel!
        let target: IpAddr = "2001:db8::42".parse().unwrap();
        assert!(
            client.unban_ip(target),
            "unban_ip must not be dropped when upsert queue is saturated"
        );
        assert_eq!(client.ip_to_ban_cidr(target), "2001:db8::42/128");

        let dispatcher = tokio::spawn(BanClient::run_dispatcher(path.unwrap(), rx.unwrap()));
        // Wait until the DELETE succeeded (after retrying the initial 503).
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if del_attempts.load(Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seen = requests.lock().unwrap().clone();
        assert!(
            seen.len() >= 2
                && seen[0].starts_with("DELETE /v1/bans")
                && seen[0].contains("2001:db8::42/128")
                && seen[1].starts_with("DELETE /v1/bans"),
            "DELETE must run BEFORE queued upserts and retry transient 503; first two={:?}",
            &seen[..seen.len().min(2)]
        );

        dispatcher.abort();
        server.abort();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ban_server_head_validation_and_percent_encoded_ipv6_delete_targets() {
        assert_eq!(
            ban_server::parse_ban_request_head(
                b"POST /v1/bans HTTP/1.1\r\nContent-Length: 42\r\n\r\n"
            )
            .unwrap(),
            ("POST".into(), "/v1/bans".into(), 42)
        );
        assert!(
            ban_server::parse_ban_request_head(
                b"POST /v1/bans HTTP/1.1\r\nContent-Length: bogus\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            ban_server::parse_ban_request_head(
                b"POST /v1/bans HTTP/1.1\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n"
            )
            .is_err()
        );
        assert!(
            ban_server::parse_ban_request_head(
                b"POST /v1/bans HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .is_err()
        );
        let decoded = ban_server::decode_delete_path_target("2001%3Adb8%3A%3A1%2F128").unwrap();
        assert_eq!(
            parse_cidr_or_ip(&decoded).unwrap(),
            "2001:db8::1/128".parse::<IpNet>().unwrap()
        );
    }

    #[test]
    fn validate_ban_request_private_opt_in_and_ipv6_prefix_helper() {
        let cfg = super::super::config::DynamicBanConfig {
            enabled: true,
            default_ttl_secs: 300,
            min_prefix_v4: 24,
            min_prefix_v6: 64,
            ..Default::default()
        };
        let scope = super::super::config::Scope::default();

        // Private RFC1918 rejected by default, permitted when explicitly opted in.
        assert!(validate_ban_request_with_opt_in("10.20.30.40/32", 60, &cfg, &scope, &[]).is_err());
        let opt_in: Vec<IpNet> = vec!["10.20.0.0/16".parse().unwrap()];
        let (net, ttl) =
            validate_ban_request_with_opt_in("10.20.30.40/32", 60, &cfg, &scope, &opt_in).unwrap();
        assert_eq!(net, "10.20.30.40/32".parse::<IpNet>().unwrap());
        assert_eq!(ttl, 60);
        // Outside opted-in subrange remains rejected.
        assert!(
            validate_ban_request_with_opt_in("10.99.1.1/32", 60, &cfg, &scope, &opt_in).is_err()
        );
        // Loopback & link-local/IMDS remain unconditionally forbidden even if placed in opt-in list.
        let evil_opt: Vec<IpNet> = vec![
            "127.0.0.0/8".parse().unwrap(),
            "169.254.0.0/16".parse().unwrap(),
        ];
        assert!(
            validate_ban_request_with_opt_in("127.0.0.1/32", 60, &cfg, &scope, &evil_opt).is_err()
        );
        assert!(
            validate_ban_request_with_opt_in("169.254.169.254/32", 60, &cfg, &scope, &evil_opt)
                .is_err()
        );

        let client = BanClient::disabled();
        let v6: IpAddr = "2001:db8:abcd:1234::99".parse().unwrap();
        assert_eq!(
            client.ip_to_ban_cidr_with_prefix(v6, 64),
            "2001:db8:abcd:1234::/64"
        );
        assert_eq!(
            client.ip_to_ban_cidr_with_prefix(v6, 128),
            "2001:db8:abcd:1234::99/128"
        );
    }
}
