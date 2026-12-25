//! Zero-dependency HMAC-SHA256 primitives, stateless canary cookie tripwire,
//! and multi-replica UDP taint gossip sync across sibling Gateway Pods.

use super::taint::{IpKey, TaintLevel, TaintScope, TaintTable};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, sync::mpsc};

pub const DEFAULT_GOSSIP_PORT: u16 = 9443;
pub const GOSSIP_PACKET_LEN: usize = 88;
const GOSSIP_BODY_LEN: usize = 56;
const GOSSIP_MAGIC: [u8; 4] = *b"RGT1";
const MAX_CLOCK_SKEW_SECS: u64 = 60;
const REPLAY_WINDOW_SECS: u64 = MAX_CLOCK_SKEW_SECS * 2 + 5;
const MAX_REPLAY_ENTRIES: usize = 4096;
const GOSSIP_CHANNEL_CAP: usize = 2048;
const MAX_INVALID_PER_SRC_PER_SEC: u32 = 200;
const MAX_GLOBAL_INVALID_PER_SEC: u32 = 2_000;
const MAX_TRACKED_INVALID_SRCS: usize = 128;

/// RFC 2104 HMAC-SHA256 built directly over `sha2::Sha256` (zero extra dependencies).
pub fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[msg])
}

/// Multi-slice RFC 2104 HMAC-SHA256 (avoids temporary heap `format!` allocations).
fn hmac_sha256_slices(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &k) in key.iter().enumerate() {
        ipad[i] ^= k;
        opad[i] ^= k;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time byte-slice equality.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[inline]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Loads a shared defense cluster secret file (32..=4096 bytes) and hashes it to a 32B key.
pub fn load_cluster_secret(path: &Path) -> Result<[u8; 32]> {
    let raw = crate::controls::read_bounded(path, 4098)
        .with_context(|| format!("read defense cluster secret {}", path.display()))?;
    let trimmed = std::str::from_utf8(&raw).map(str::trim).unwrap_or_default();
    let bytes = if !trimmed.is_empty() {
        trimmed.as_bytes()
    } else {
        raw.as_slice()
    };
    ensure!(
        (32..=4096).contains(&bytes.len()),
        "defense cluster secret must be 32..=4096 bytes"
    );
    Ok(Sha256::digest(bytes).into())
}

/// Derives a domain-separated 32-byte subkey from the cluster master secret.
pub fn derive_subkey(master: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    hmac_sha256(master, domain)
}

pub fn derive_gossip_key(master: &[u8; 32]) -> [u8; 32] {
    derive_subkey(master, b"rgnix:defense:gossip:v1")
}

pub fn derive_canary_key(master: &[u8; 32]) -> [u8; 32] {
    derive_subkey(master, b"rgnix:defense:canary:v1")
}

// ---------------------------------------------------------------------------
// Stateless HMAC-Signed Canary Cookie Tripwire (Cross-IP Attacker Tracking)
// ---------------------------------------------------------------------------

pub const CANARY_PREFIX: &str = "cnry_";
const MAX_CANARY_TS: u64 = (1u64 << 48) - 1;

/// Mints a stateless HMAC-SHA256 signed canary cookie value: `cnry_<ts12>_<nonce16>_<mac16>`.
pub fn sign_canary_token(secret: &[u8; 32], cookie_name: &str, now_unix: u64) -> String {
    let nonce: u64 = rand::random();
    sign_canary_token_with_nonce(secret, cookie_name, now_unix, nonce)
}

#[inline]
fn fmt_hex_lower(val: u64, out: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = (n - 1 - i) * 4;
        *slot = HEX[((val >> shift) & 0xf) as usize];
    }
}

pub fn sign_canary_token_with_nonce(
    secret: &[u8; 32],
    cookie_name: &str,
    now_unix: u64,
    nonce: u64,
) -> String {
    let ts = now_unix.min(MAX_CANARY_TS);
    let mut ts_buf = [0u8; 12];
    let mut nonce_buf = [0u8; 16];
    fmt_hex_lower(ts, &mut ts_buf);
    fmt_hex_lower(nonce, &mut nonce_buf);
    let mac = hmac_sha256_slices(
        secret,
        &[cookie_name.as_bytes(), b":", &ts_buf, b":", &nonce_buf],
    );
    let mac_u64 = u64::from_be_bytes(mac[..8].try_into().unwrap());
    let mut mac_buf = [0u8; 16];
    fmt_hex_lower(mac_u64, &mut mac_buf);
    let mut out = String::with_capacity(CANARY_PREFIX.len() + 12 + 1 + 16 + 1 + 16);
    out.push_str(CANARY_PREFIX);
    out.push_str(std::str::from_utf8(&ts_buf).unwrap());
    out.push('_');
    out.push_str(std::str::from_utf8(&nonce_buf).unwrap());
    out.push('_');
    out.push_str(std::str::from_utf8(&mac_buf).unwrap());
    out
}

/// Verifies a stateless HMAC-SHA256 canary cookie value within `max_age_secs` (60s future skew tolerance).
pub fn verify_canary_token(
    secret: &[u8; 32],
    cookie_name: &str,
    token: &str,
    now_unix: u64,
    max_age_secs: u64,
) -> bool {
    let Some(rest) = token.strip_prefix(CANARY_PREFIX) else {
        return false;
    };
    let mut parts = rest.split('_');
    let (Some(ts_hex), Some(nonce_hex), Some(mac_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ts_hex.len() != 12
        || nonce_hex.len() != 16
        || mac_hex.len() != 16
        || !ts_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !mac_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let (Ok(ts), Ok(nonce), Ok(got_mac)) = (
        u64::from_str_radix(ts_hex, 16),
        u64::from_str_radix(nonce_hex, 16),
        u64::from_str_radix(mac_hex, 16),
    ) else {
        return false;
    };
    if ts > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return false;
    }
    if now_unix.saturating_sub(ts) > max_age_secs.max(1) {
        return false;
    }
    let mut ts_buf = [0u8; 12];
    let mut nonce_buf = [0u8; 16];
    fmt_hex_lower(ts, &mut ts_buf);
    fmt_hex_lower(nonce, &mut nonce_buf);
    let expected = hmac_sha256_slices(
        secret,
        &[cookie_name.as_bytes(), b":", &ts_buf, b":", &nonce_buf],
    );
    ct_eq(&got_mac.to_be_bytes(), &expected[..8])
}

// ---------------------------------------------------------------------------
// Multi-Replica Taint Gossip Wire Protocol & UDP Service
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipEvent {
    Record {
        scope: TaintScope,
        route_hash: u64,
        ip: IpKey,
        disc: u64,
        level: TaintLevel,
        score: u32,
        ttl_secs: u32,
    },
    ClearIp {
        ip: IpKey,
        route_hash: Option<u64>,
    },
    ClearAll,
}

pub fn encode_packet(
    secret: &[u8; 32],
    origin_id: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> [u8; GOSSIP_PACKET_LEN] {
    let mut buf = [0u8; GOSSIP_PACKET_LEN];
    buf[0..4].copy_from_slice(&GOSSIP_MAGIC);
    buf[4..12].copy_from_slice(&ts_unix.to_be_bytes());
    buf[12..20].copy_from_slice(&origin_id.to_be_bytes());
    let (op, scope, level, score, ttl_secs, route_hash, ip_opt, disc) = match event {
        GossipEvent::Record {
            scope,
            route_hash,
            ip,
            disc,
            level,
            score,
            ttl_secs,
        } => (
            1u8,
            scope as u8,
            level as u8,
            score,
            ttl_secs,
            route_hash,
            Some(ip),
            disc,
        ),
        GossipEvent::ClearIp { ip, route_hash } => match route_hash {
            None => (2u8, 0, 0, 0, 0, 0, Some(ip), 0),
            Some(rh) => (3u8, 1, 0, 0, 0, rh, Some(ip), 0),
        },
        GossipEvent::ClearAll => (4u8, 0, 0, 0, 0, 0, None, 0),
    };
    buf[20] = op;
    buf[21] = scope;
    buf[22] = level;
    if let Some(ip) = ip_opt {
        match ip {
            IpKey::V4(v4) => {
                buf[23] = 4;
                buf[40..44].copy_from_slice(&v4.to_be_bytes());
            }
            IpKey::V6Prefix64(p64) => {
                buf[23] = 6;
                buf[40..48].copy_from_slice(&p64.to_be_bytes());
            }
        }
    }
    buf[24..28].copy_from_slice(&score.to_be_bytes());
    buf[28..32].copy_from_slice(&ttl_secs.to_be_bytes());
    buf[32..40].copy_from_slice(&route_hash.to_be_bytes());
    buf[48..56].copy_from_slice(&disc.to_be_bytes());
    let mac = hmac_sha256(secret, &buf[..GOSSIP_BODY_LEN]);
    buf[GOSSIP_BODY_LEN..GOSSIP_PACKET_LEN].copy_from_slice(&mac);
    buf
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Malformed,
    InvalidMac,
    StaleTimestamp,
    SelfOrigin,
}

pub fn decode_packet(
    secret: &[u8; 32],
    local_origin: u64,
    now_unix: u64,
    raw: &[u8],
) -> std::result::Result<GossipEvent, DecodeError> {
    if raw.len() != GOSSIP_PACKET_LEN || raw[0..4] != GOSSIP_MAGIC {
        return Err(DecodeError::Malformed);
    }
    let expected = hmac_sha256(secret, &raw[..GOSSIP_BODY_LEN]);
    if !ct_eq(&raw[GOSSIP_BODY_LEN..GOSSIP_PACKET_LEN], &expected) {
        return Err(DecodeError::InvalidMac);
    }
    let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
    if now_unix.abs_diff(ts) > MAX_CLOCK_SKEW_SECS {
        return Err(DecodeError::StaleTimestamp);
    }
    let origin = u64::from_be_bytes(raw[12..20].try_into().unwrap());
    if origin == local_origin {
        return Err(DecodeError::SelfOrigin);
    }
    let op = raw[20];
    let scope = match raw[21] {
        0 => TaintScope::Gateway,
        1 => TaintScope::Route,
        _ => return Err(DecodeError::Malformed),
    };
    let level = match raw[22] {
        0 => TaintLevel::None,
        1 => TaintLevel::Suspicious,
        2 => TaintLevel::Trapped,
        3 => TaintLevel::Banned,
        _ => return Err(DecodeError::Malformed),
    };
    let ip = match raw[23] {
        0 => None,
        4 => Some(IpKey::V4(u32::from_be_bytes(
            raw[40..44].try_into().unwrap(),
        ))),
        6 => Some(IpKey::V6Prefix64(u64::from_be_bytes(
            raw[40..48].try_into().unwrap(),
        ))),
        _ => return Err(DecodeError::Malformed),
    };
    let score = u32::from_be_bytes(raw[24..28].try_into().unwrap());
    let ttl_secs = u32::from_be_bytes(raw[28..32].try_into().unwrap());
    let route_hash = u64::from_be_bytes(raw[32..40].try_into().unwrap());
    let disc = u64::from_be_bytes(raw[48..56].try_into().unwrap());
    match op {
        1 => Ok(GossipEvent::Record {
            scope,
            route_hash,
            ip: ip.ok_or(DecodeError::Malformed)?,
            disc,
            level,
            score,
            ttl_secs,
        }),
        2 => Ok(GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: None,
        }),
        3 => Ok(GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: Some(route_hash),
        }),
        4 => Ok(GossipEvent::ClearAll),
        _ => Err(DecodeError::Malformed),
    }
}

#[derive(Default)]
struct PeerSet {
    static_peers: Vec<SocketAddr>,
    k8s_peers: Vec<SocketAddr>,
    merged: Vec<SocketAddr>,
}
impl PeerSet {
    fn rebuild(&mut self, self_addr: Option<SocketAddr>) {
        let mut uniq = BTreeSet::new();
        for &a in self.static_peers.iter().chain(&self.k8s_peers) {
            if self_addr.is_some_and(|s| s == a) {
                continue;
            }
            uniq.insert(a);
        }
        self.merged = uniq.into_iter().collect();
    }
}

pub struct GossipPeers {
    port: u16,
    self_addr: Option<SocketAddr>,
    inner: RwLock<PeerSet>,
}
impl GossipPeers {
    pub fn new(port: u16, static_peers: Vec<SocketAddr>, self_addr: Option<SocketAddr>) -> Self {
        let mut set = PeerSet {
            static_peers,
            k8s_peers: Vec::new(),
            merged: Vec::new(),
        };
        set.rebuild(self_addr);
        Self {
            port,
            self_addr,
            inner: RwLock::new(set),
        }
    }
    pub fn update_k8s_ips(&self, ips: &[IpAddr]) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.k8s_peers = ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, self.port))
            .collect();
        g.rebuild(self.self_addr);
    }
    pub fn snapshot(&self) -> Vec<SocketAddr> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .clone()
    }
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .iter()
            .any(|a| a.ip() == ip)
    }
}

pub struct TaintGossip {
    pub enabled: bool,
    pub peers: Arc<GossipPeers>,
}
impl TaintGossip {
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            enabled: false,
            peers: Arc::new(GossipPeers::new(DEFAULT_GOSSIP_PORT, vec![], None)),
        })
    }
    pub fn prepare(
        bind: SocketAddr,
        gossip_port: u16,
        static_peers: Vec<SocketAddr>,
        taint: &TaintTable,
    ) -> (Arc<Self>, mpsc::Receiver<GossipEvent>) {
        let (tx, rx) = mpsc::channel(GOSSIP_CHANNEL_CAP);
        taint.attach_gossip(tx);
        let self_addr = if !bind.ip().is_unspecified() {
            Some(bind)
        } else {
            std::env::var("POD_IP")
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, gossip_port))
        };
        let peers = Arc::new(GossipPeers::new(gossip_port, static_peers, self_addr));
        (
            Arc::new(Self {
                enabled: true,
                peers,
            }),
            rx,
        )
    }
    pub fn update_k8s_peers(&self, ips: &[IpAddr]) {
        if self.enabled {
            self.peers.update_k8s_ips(ips);
        }
    }
}

/// Bounded time-windowed MAC replay filter preventing captured `ClearAll`/`ClearIp`/`Record`
/// gossip datagrams from being replayed within the `MAX_CLOCK_SKEW_SECS` acceptance window.
pub struct GossipReplayCache {
    seen: HashMap<[u8; 16], Instant>,
    order: VecDeque<([u8; 16], Instant)>,
    window: Duration,
    capacity: usize,
}
impl Default for GossipReplayCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(REPLAY_WINDOW_SECS), MAX_REPLAY_ENTRIES)
    }
}
impl GossipReplayCache {
    pub fn new(window: Duration, capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            seen: HashMap::with_capacity(cap.min(256)),
            order: VecDeque::with_capacity(cap.min(256)),
            window,
            capacity: cap,
        }
    }

    /// Returns `true` if `packet` has not been observed within the replay window (and records it),
    /// or `false` if it is a replay.
    pub fn check_and_insert(&mut self, raw_packet: &[u8], now: Instant) -> bool {
        if raw_packet.len() != GOSSIP_PACKET_LEN {
            return false;
        }
        let mac_prefix: [u8; 16] = raw_packet[GOSSIP_BODY_LEN..GOSSIP_BODY_LEN + 16]
            .try_into()
            .unwrap();
        while let Some(&(old_mac, at)) = self.order.front() {
            if now.saturating_duration_since(at) >= self.window {
                self.order.pop_front();
                if self.seen.get(&old_mac).copied() == Some(at) {
                    self.seen.remove(&old_mac);
                }
            } else {
                break;
            }
        }
        if let Some(&at) = self.seen.get(&mac_prefix)
            && now.saturating_duration_since(at) < self.window
        {
            return false;
        }
        while self.seen.len() >= self.capacity {
            let Some((old_mac, at)) = self.order.pop_front() else {
                self.seen.clear();
                break;
            };
            if self.seen.get(&old_mac).copied() == Some(at) {
                self.seen.remove(&old_mac);
            }
        }
        self.seen.insert(mac_prefix, now);
        self.order.push_back((mac_prefix, now));
        true
    }
}

/// Runs the authenticated UDP taint gossip send/receive loop until `shutdown` fires.
#[allow(clippy::too_many_arguments)]
pub async fn run_gossip_loop(
    socket: UdpSocket,
    secret: [u8; 32],
    origin_id: u64,
    taint: Arc<TaintTable>,
    peers: Arc<GossipPeers>,
    mut rx: mpsc::Receiver<GossipEvent>,
    telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if *shutdown.borrow() {
        return;
    }
    let mut recv_buf = [0u8; 256];
    let mut replay_cache = GossipReplayCache::default();
    let mut invalid_window_start = Instant::now();
    let mut invalid_total = 0u32;
    let mut invalid_by_src: HashMap<IpAddr, u32> = HashMap::new();
    let inc = |dir: &'static str, res: &'static str| {
        if let Some(tel) = &telemetry {
            tel.defense_gossip_packets
                .with_label_values(&[dir, res])
                .inc();
        }
    };
    let sync_gauges = || {
        if let Some(tel) = &telemetry {
            let st = taint.stats();
            tel.defense_taint_entries
                .with_label_values(&["gateway"])
                .set(st.gateway_entries as i64);
            tel.defense_taint_entries
                .with_label_values(&["route"])
                .set(st.route_entries as i64);
        }
    };
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            maybe_ev = rx.recv() => {
                let Some(ev) = maybe_ev else { break };
                let targets = peers.snapshot();
                if targets.is_empty() {
                    continue;
                }
                let pkt = encode_packet(&secret, origin_id, now_unix_secs(), ev);
                for addr in targets {
                    match socket.send_to(&pkt, addr).await {
                        Ok(_) => inc("sent", "ok"),
                        Err(_) => inc("sent", "error"),
                    }
                }
            }
            recv_res = socket.recv_from(&mut recv_buf) => {
                let Ok((n, src)) = recv_res else {
                    inc("received", "error");
                    continue;
                };
                let now_inst = Instant::now();
                if now_inst.duration_since(invalid_window_start) >= Duration::from_secs(1) {
                    invalid_window_start = now_inst;
                    invalid_total = 0;
                    invalid_by_src.clear();
                }
                let src_ip = src.ip();
                let src_throttled = invalid_by_src
                    .get(&src_ip)
                    .is_some_and(|&c| c >= MAX_INVALID_PER_SRC_PER_SEC);
                if src_throttled
                    || (invalid_total >= MAX_GLOBAL_INVALID_PER_SEC && !peers.contains_ip(src_ip))
                {
                    inc("received", "rate_limited");
                    continue;
                }
                match decode_packet(&secret, origin_id, now_unix_secs(), &recv_buf[..n]) {
                    Ok(ev) => {
                        if !replay_cache.check_and_insert(&recv_buf[..n], now_inst) {
                            inc("received", "replay");
                            continue;
                        }
                        match ev {
                            GossipEvent::Record {
                                scope,
                                route_hash,
                                ip,
                                disc,
                                level,
                                score,
                                ttl_secs,
                            } => {
                                let ttl = Duration::from_secs(u64::from(ttl_secs).clamp(1, 86_400));
                                taint.apply_remote_record(
                                    scope, route_hash, ip, disc, level, score, ttl, now_inst,
                                );
                                sync_gauges();
                                inc("received", "ok");
                            }
                            GossipEvent::ClearIp { ip, route_hash } => {
                                taint.clear_ip_key_local(ip, route_hash);
                                sync_gauges();
                                inc("received", "ok");
                            }
                            GossipEvent::ClearAll => {
                                taint.clear_all_local();
                                sync_gauges();
                                inc("received", "ok");
                            }
                        }
                    }
                    Err(DecodeError::SelfOrigin) => {}
                    Err(_) => {
                        invalid_total = invalid_total.saturating_add(1);
                        if let Some(cnt) = invalid_by_src.get_mut(&src_ip) {
                            *cnt = cnt.saturating_add(1);
                        } else if invalid_by_src.len() < MAX_TRACKED_INVALID_SRCS {
                            invalid_by_src.insert(src_ip, 1);
                        }
                        inc("received", "invalid");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gossip_replay_cache_blocks_replayed_packets_until_window_expires() {
        let secret = [0x42u8; 32];
        let pkt = encode_packet(&secret, 1, 1_700_000_000, GossipEvent::ClearAll);
        let mut cache = GossipReplayCache::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(cache.check_and_insert(&pkt, t0));
        assert!(!cache.check_and_insert(&pkt, t0 + Duration::from_secs(5)));
        assert!(cache.check_and_insert(&pkt, t0 + Duration::from_secs(61)));

        // Capacity bound evicts oldest entries cleanly.
        for i in 1..=32u64 {
            let p = encode_packet(&secret, 1, 1_700_000_000 + i, GossipEvent::ClearAll);
            assert!(cache.check_and_insert(&p, t0 + Duration::from_secs(62)));
        }
        assert!(cache.seen.len() <= 16);
    }

    #[test]
    fn canary_token_rejects_plus_sign_hex_malleability() {
        let key = derive_canary_key(&[0x11u8; 32]);
        let now = 1_700_000_100;
        let tok = sign_canary_token(&key, "rgnix_canary", now);
        assert!(verify_canary_token(
            &key,
            "rgnix_canary",
            &tok,
            now + 5,
            3600
        ));
        // Mutating hex segment with leading `+` (accepted by `u64::from_str_radix`) must fail.
        let body = tok.strip_prefix(CANARY_PREFIX).unwrap();
        let parts: Vec<&str> = body.split('_').collect();
        let plus_ts = format!("{CANARY_PREFIX}+{}_{}_{}", parts[0], parts[1], parts[2]);
        assert!(!verify_canary_token(
            &key,
            "rgnix_canary",
            &plus_ts,
            now + 5,
            3600
        ));
    }
}
