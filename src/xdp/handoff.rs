use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Clone, Debug, Default, clap::Args)]
pub struct EbpfHandoffArgs {
    /// Unix domain socket exposed by privileged `rgnix xdp run --ban-socket` for sub-ms L7 dynamic bans.
    #[arg(long)]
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

#[derive(Clone)]
pub struct BanClient {
    tx: Option<tokio::sync::mpsc::Sender<BanOp>>,
    tracker: Arc<Mutex<FloodTracker>>,
}

struct FloodEntry {
    window_start: Instant,
    failures: u32,
    last_banned: Option<Instant>,
}

struct FloodTracker {
    entries: HashMap<IpAddr, FloodEntry>,
}

fn flood_key(ip: IpAddr) -> IpAddr {
    match crate::identity::canonical_ip(ip) {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        // Aggregate IPv6 floods by /64 prefix so rotating host suffixes cannot evade tracking.
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from(
            u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
        )),
    }
}

impl FloodTracker {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn record_failure(&mut self, ip: IpAddr) -> bool {
        let ip = flood_key(ip);
        let now = Instant::now();
        if self.entries.len() >= 1024 && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, v| now.duration_since(v.window_start).as_secs() < 60);
            if self.entries.len() >= 1024
                && let Some(evict) = self.entries.keys().next().copied()
            {
                self.entries.remove(&evict);
            }
        }
        let entry = self.entries.entry(ip).or_insert(FloodEntry {
            window_start: now,
            failures: 0,
            last_banned: None,
        });
        if now.duration_since(entry.window_start).as_secs() >= 10 {
            entry.window_start = now;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= 5 {
            let cooldown_ok = entry
                .last_banned
                .is_none_or(|t| now.duration_since(t).as_secs() >= 30);
            if cooldown_ok {
                entry.last_banned = Some(now);
                return true;
            }
        }
        false
    }
}

impl BanClient {
    pub fn disabled() -> Self {
        Self {
            tx: None,
            tracker: Arc::new(Mutex::new(FloodTracker::new())),
        }
    }

    pub fn spawn(
        socket_path: Option<PathBuf>,
    ) -> (
        Arc<Self>,
        Option<tokio::sync::mpsc::Receiver<BanOp>>,
        Option<PathBuf>,
    ) {
        let Some(socket_path) = socket_path else {
            return (Arc::new(Self::disabled()), None, None);
        };
        let (tx, rx) = tokio::sync::mpsc::channel::<BanOp>(512);
        let client = Arc::new(Self {
            tx: Some(tx),
            tracker: Arc::new(Mutex::new(FloodTracker::new())),
        });
        (client, Some(rx), Some(socket_path))
    }

    pub async fn run_dispatcher(socket_path: PathBuf, mut rx: tokio::sync::mpsc::Receiver<BanOp>) {
        #[cfg(not(unix))]
        {
            let _ = (&socket_path, &mut rx);
        }
        #[cfg(unix)]
        while let Some(op) = rx.recv().await {
            let res = match op {
                BanOp::Upsert(req) => send_ban_unix(&socket_path, &req).await,
                BanOp::Delete { cidr } => send_unban_unix(&socket_path, &cidr).await,
            };
            if let Err(err) = res {
                log::debug!("dynamic ban dispatch failed: {err:#}");
            }
        }
    }

    pub fn record_tls_handshake_failure(&self, ip: IpAddr) {
        let ip = crate::identity::canonical_ip(ip);
        if self.tx.is_none() || ip.is_loopback() || ip.is_unspecified() {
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
        self.tx.is_some()
    }

    fn ip_to_ban_cidr(ip: IpAddr) -> String {
        match crate::identity::canonical_ip(ip) {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => {
                let net = std::net::Ipv6Addr::from(
                    u128::from(v6) & 0xffff_ffff_ffff_ffff_0000_0000_0000_0000,
                );
                format!("{net}/64")
            }
        }
    }

    pub fn ban_ip(&self, ip: IpAddr, ttl_secs: u64, reason: &str) {
        let Some(tx) = &self.tx else {
            return;
        };
        let cidr = Self::ip_to_ban_cidr(ip);
        let _ = tx.try_send(BanOp::Upsert(BanRequest {
            cidr,
            ttl_secs,
            reason: reason.to_string(),
        }));
    }

    /// Best-effort asynchronous XDP unban (`DELETE /v1/bans/<cidr>`) paired with live untaint.
    pub fn unban_ip(&self, ip: IpAddr) -> bool {
        let Some(tx) = &self.tx else {
            return false;
        };
        let cidr = Self::ip_to_ban_cidr(ip);
        tx.try_send(BanOp::Delete { cidr }).is_ok()
    }
}

#[cfg(unix)]
async fn send_ban_unix(path: &std::path::Path, req: &BanRequest) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = serde_json::to_vec(req)?;
    let mut msg = format!(
        "POST /v1/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    msg.extend_from_slice(&body);
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::UnixStream::connect(path),
    )
    .await
    .context("ban socket connect timed out")??;
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        stream.write_all(&msg),
    )
    .await
    .context("ban socket write timed out")??;
    let mut buf = [0u8; 512];
    let _ =
        tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf)).await;
    Ok(())
}

#[cfg(unix)]
async fn send_unban_unix(path: &std::path::Path, cidr: &str) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let body = serde_json::json!({ "cidr": cidr }).to_string();
    let mut msg = format!(
        "DELETE /v1/bans HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    msg.extend_from_slice(body.as_bytes());
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        tokio::net::UnixStream::connect(path),
    )
    .await
    .context("ban socket connect timed out")??;
    tokio::time::timeout(
        std::time::Duration::from_millis(500),
        stream.write_all(&msg),
    )
    .await
    .context("ban socket write timed out")??;
    let mut buf = [0u8; 512];
    let _ =
        tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf)).await;
    Ok(())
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

pub fn validate_ban_request(
    cidr_str: &str,
    ttl_secs: u64,
    cfg: &super::config::DynamicBanConfig,
    scope: &super::config::Scope,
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
    const FORBIDDEN: [&str; 14] = [
        "0.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "fe80::/10",
    ];
    for reserved in FORBIDDEN {
        let reserved: IpNet = reserved.parse().expect("valid static CIDR");
        ensure!(
            !cidrs_overlap(net, reserved),
            "refusing dynamic ban overlapping reserved range {reserved}"
        );
    }
    let ula: IpNet = "fc00::/7".parse().expect("valid static CIDR");
    let multicast6: IpNet = "ff00::/8".parse().expect("valid static CIDR");
    ensure!(
        !cidrs_overlap(net, ula) && !cidrs_overlap(net, multicast6),
        "refusing dynamic ban overlapping ULA or IPv6 multicast range"
    );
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

#[cfg(target_os = "linux")]
pub mod ban_server {
    use super::super::service::State;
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
        io::{AsyncReadExt, AsyncWriteExt},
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
        let std_listener = StdUnixListener::bind(path)
            .with_context(|| format!("bind dynamic ban socket {}", path.display()))?;
        let meta = std::fs::symlink_metadata(path)?;
        ensure!(
            meta.file_type().is_socket() && !meta.file_type().is_symlink(),
            "bound ban socket changed unexpectedly"
        );
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        if let Some(gid) = allowed_gid {
            let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            let rc = unsafe { libc::chown(cpath.as_ptr(), libc::uid_t::MAX, gid as libc::gid_t) };
            ensure!(
                rc == 0,
                "chown dynamic ban socket {} failed: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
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
            let (stream, _) = listener.accept().await?;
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
        cred.uid == 0 || cred.uid == euid || allowed_gid.is_some_and(|g| cred.gid == g)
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
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        let header_end = loop {
            if raw.len() >= 8192 {
                return write_reply(&mut stream, 400, r#"{"error":"request too large"}"#).await;
            }
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let (method, target, content_len) = {
            let head = std::str::from_utf8(&raw[..header_end]).unwrap_or("");
            let mut lines = head.split("\r\n");
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut content_len: usize = 0;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            (method, target, content_len)
        };
        if content_len > 8192 {
            return write_reply(&mut stream, 400, r#"{"error":"body too large"}"#).await;
        }
        while raw.len() < header_end + content_len {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[header_end..(header_end + content_len).min(raw.len())].to_vec();
        let (status, json) = tokio::task::spawn_blocking(move || -> Result<(u16, String)> {
            let mut active = state
                .lock()
                .map_err(|_| anyhow::anyhow!("XDP state poisoned"))?;
            Ok(match (method.as_str(), target.as_str()) {
                ("GET", "/v1/bans/stats") => {
                    let (entries, _) = active.loaded.prune_dynamic_bans().unwrap_or((0, 0));
                    active.dynamic_ban_entries = entries;
                    let stats = active.loaded.all_stats().unwrap_or([0; 32]);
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
                            Ok((net, ttl)) => match active.loaded.upsert_dynamic_ban(net, ttl) {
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
                                    (
                                        400,
                                        serde_json::json!({ "error": format!("{err:#}") })
                                            .to_string(),
                                    )
                                }
                            },
                            Err(err) => {
                                active.dynamic_ban_rejected += 1;
                                (
                                    403,
                                    serde_json::json!({ "error": format!("{err:#}") }).to_string(),
                                )
                            }
                        }
                    }
                    Err(err) => (
                        400,
                        serde_json::json!({ "error": format!("invalid json: {err}") }).to_string(),
                    ),
                },
                ("DELETE", p) if p == "/v1/bans" || p.starts_with("/v1/bans/") => {
                    let target_cidr = if let Some(rest) = p.strip_prefix("/v1/bans/") {
                        Ok(rest.to_string())
                    } else if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        v.get("cidr")
                            .and_then(|s| s.as_str())
                            .map(str::to_string)
                            .context("missing cidr field")
                    } else {
                        Err(anyhow::anyhow!("missing target cidr"))
                    };
                    match target_cidr.and_then(|raw| parse_cidr_or_ip(&raw)) {
                        Ok(net) => match active.loaded.delete_dynamic_ban(net) {
                            Ok(()) => (
                                200,
                                serde_json::json!({ "status": "deleted", "cidr": net.to_string() })
                                    .to_string(),
                            ),
                            Err(err) => (
                                404,
                                serde_json::json!({ "error": format!("{err:#}") }).to_string(),
                            ),
                        },
                        Err(err) => (
                            400,
                            serde_json::json!({ "error": format!("{err:#}") }).to_string(),
                        ),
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
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            _ => "Error",
        };
        let reply = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        stream.write_all(reply.as_bytes()).await?;
        Ok(())
    }
}
