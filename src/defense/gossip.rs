//! Zero-dependency HMAC-SHA256 primitives, stateless canary cookie tripwire,
//! and multi-replica UDP taint gossip sync across sibling Gateway Pods.

use super::taint::{IpKey, MAX_TAINT_TTL, TaintLevel, TaintScope, TaintTable};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::UdpSocket, sync::mpsc};

pub const DEFAULT_GOSSIP_PORT: u16 = 9443;
pub const GOSSIP_PACKET_LEN: usize = 96;
const GOSSIP_BODY_LEN: usize = 64;
const GOSSIP_MAGIC: [u8; 4] = *b"RGT2";
const MAX_CLOCK_SKEW_SECS: u64 = 60;
const REPLAY_WINDOW_SECS: u64 = MAX_CLOCK_SKEW_SECS * 2 + 5;
const MAX_REPLAY_ORIGINS: usize = 4096;
const REPLAY_SEQ_WINDOW: u64 = 256;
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
    encode_packet_with_seq(secret, origin_id, 1, ts_unix, event)
}

pub fn encode_packet_with_seq(
    secret: &[u8; 32],
    origin_id: u64,
    seq: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> [u8; GOSSIP_PACKET_LEN] {
    let mut buf = [0u8; GOSSIP_PACKET_LEN];
    buf[0..4].copy_from_slice(&GOSSIP_MAGIC);
    buf[4..12].copy_from_slice(&ts_unix.to_be_bytes());
    buf[12..20].copy_from_slice(&origin_id.to_be_bytes());
    buf[20..28].copy_from_slice(&seq.to_be_bytes());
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
    buf[28] = op;
    buf[29] = scope;
    buf[30] = level;
    if let Some(ip) = ip_opt {
        match ip {
            IpKey::V4(v4) => {
                buf[31] = 4;
                buf[48..52].copy_from_slice(&v4.to_be_bytes());
            }
            IpKey::V6Prefix64(p64) => {
                buf[31] = 6;
                buf[48..56].copy_from_slice(&p64.to_be_bytes());
            }
        }
    }
    buf[32..36].copy_from_slice(&score.to_be_bytes());
    buf[36..40].copy_from_slice(&ttl_secs.to_be_bytes());
    buf[40..48].copy_from_slice(&route_hash.to_be_bytes());
    buf[56..64].copy_from_slice(&disc.to_be_bytes());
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedPacket {
    pub origin_id: u64,
    pub seq: u64,
    pub ts_unix: u64,
    pub event: GossipEvent,
}

pub fn decode_packet(
    secret: &[u8; 32],
    local_origin: u64,
    now_unix: u64,
    raw: &[u8],
) -> std::result::Result<GossipEvent, DecodeError> {
    decode_packet_with_meta(secret, local_origin, now_unix, raw).map(|d| d.event)
}

pub fn decode_packet_with_meta(
    secret: &[u8; 32],
    local_origin: u64,
    now_unix: u64,
    raw: &[u8],
) -> std::result::Result<DecodedPacket, DecodeError> {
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
    let seq = u64::from_be_bytes(raw[20..28].try_into().unwrap());
    if seq == 0 {
        return Err(DecodeError::Malformed);
    }
    let op = raw[28];
    let scope = match raw[29] {
        0 => TaintScope::Gateway,
        1 => TaintScope::Route,
        _ => return Err(DecodeError::Malformed),
    };
    let level = match raw[30] {
        0 => TaintLevel::None,
        1 => TaintLevel::Suspicious,
        2 => TaintLevel::Trapped,
        3 => TaintLevel::Banned,
        _ => return Err(DecodeError::Malformed),
    };
    let ip = match raw[31] {
        0 => None,
        4 => Some(IpKey::V4(u32::from_be_bytes(
            raw[48..52].try_into().unwrap(),
        ))),
        6 => Some(IpKey::V6Prefix64(u64::from_be_bytes(
            raw[48..56].try_into().unwrap(),
        ))),
        _ => return Err(DecodeError::Malformed),
    };
    let score = u32::from_be_bytes(raw[32..36].try_into().unwrap());
    let ttl_secs = u32::from_be_bytes(raw[36..40].try_into().unwrap());
    let route_hash = u64::from_be_bytes(raw[40..48].try_into().unwrap());
    let disc = u64::from_be_bytes(raw[56..64].try_into().unwrap());
    let event = match op {
        1 => GossipEvent::Record {
            scope,
            route_hash,
            ip: ip.ok_or(DecodeError::Malformed)?,
            disc,
            level,
            score,
            ttl_secs,
        },
        2 => GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: None,
        },
        3 => GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: Some(route_hash),
        },
        4 => GossipEvent::ClearAll,
        _ => return Err(DecodeError::Malformed),
    };
    Ok(DecodedPacket {
        origin_id: origin,
        seq,
        ts_unix: ts,
        event,
    })
}

fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(crate::identity::canonical_ip(addr.ip()), addr.port())
}

fn parse_self_addrs(
    bind: SocketAddr,
    gossip_port: u16,
    pod_ip: Option<&str>,
    pod_ips: Option<&str>,
) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    if !bind.ip().is_unspecified() {
        out.insert(canonical_socket_addr(bind));
        out.insert(canonical_socket_addr(SocketAddr::new(
            bind.ip(),
            gossip_port,
        )));
    }
    if let Some(raw) = pod_ip
        && let Ok(ip) = raw.trim().parse::<IpAddr>()
    {
        out.insert(canonical_socket_addr(SocketAddr::new(ip, gossip_port)));
    }
    if let Some(raw) = pod_ips {
        for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                out.insert(canonical_socket_addr(SocketAddr::new(ip, gossip_port)));
            }
        }
    }
    out
}

/// Adapts or filters a peer address so it matches the bound UDP socket address family.
/// Avoids `EAFNOSUPPORT`/`EINVAL` spam on dual-stack clusters and maps IPv4 peers onto
/// dual-stack `[::]` sockets when `IPV6_V6ONLY == false`.
pub(crate) fn adapt_peer_for_socket(
    local: SocketAddr,
    v6_only: bool,
    peer: SocketAddr,
) -> Option<SocketAddr> {
    match (local, peer) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => Some(peer),
        (SocketAddr::V4(_), SocketAddr::V6(v6)) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|v4| SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => Some(peer),
        (SocketAddr::V6(lv6), SocketAddr::V4(v4)) if lv6.ip().is_unspecified() && !v6_only => Some(
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        ),
        (SocketAddr::V6(_), SocketAddr::V4(_)) => None,
    }
}

fn socket_is_v6_only(socket: &UdpSocket) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut val: libc::c_int = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                std::ptr::addr_of_mut!(val).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            return val != 0;
        }
    }
    #[cfg(not(unix))]
    let _ = socket;
    false
}

#[derive(Default)]
struct PeerSet {
    static_peers: Vec<SocketAddr>,
    k8s_peers: Vec<SocketAddr>,
    merged: Vec<SocketAddr>,
}
impl PeerSet {
    fn rebuild(&mut self, self_addrs: &BTreeSet<SocketAddr>) {
        let mut uniq = BTreeSet::new();
        for &a in self.static_peers.iter().chain(&self.k8s_peers) {
            let canon = canonical_socket_addr(a);
            if self_addrs.contains(&canon) {
                continue;
            }
            uniq.insert(canon);
        }
        self.merged = uniq.into_iter().collect();
    }
}

pub struct GossipPeers {
    port: u16,
    self_addrs: BTreeSet<SocketAddr>,
    inner: RwLock<PeerSet>,
}
impl GossipPeers {
    pub fn new(port: u16, static_peers: Vec<SocketAddr>, self_addr: Option<SocketAddr>) -> Self {
        let self_addrs = self_addr
            .into_iter()
            .map(canonical_socket_addr)
            .collect::<BTreeSet<_>>();
        Self::with_self_addrs(port, static_peers, self_addrs)
    }
    pub fn with_self_addrs(
        port: u16,
        static_peers: Vec<SocketAddr>,
        self_addrs: BTreeSet<SocketAddr>,
    ) -> Self {
        let mut set = PeerSet {
            static_peers,
            k8s_peers: Vec::new(),
            merged: Vec::new(),
        };
        set.rebuild(&self_addrs);
        Self {
            port,
            self_addrs,
            inner: RwLock::new(set),
        }
    }
    pub fn update_k8s_ips(&self, ips: &[IpAddr]) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.k8s_peers = ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, self.port))
            .collect();
        g.rebuild(&self.self_addrs);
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
        let target = crate::identity::canonical_ip(ip);
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .iter()
            .any(|a| crate::identity::canonical_ip(a.ip()) == target)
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
        let pod_ip = std::env::var("POD_IP").ok();
        let pod_ips = std::env::var("POD_IPS").ok();
        let self_addrs = parse_self_addrs(bind, gossip_port, pod_ip.as_deref(), pod_ips.as_deref());
        let peers = Arc::new(GossipPeers::with_self_addrs(
            gossip_port,
            static_peers,
            self_addrs,
        ));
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

struct OriginReplayWindow {
    max_seq: u64,
    bitmap: [u64; 4],
    last_seen: Instant,
}

impl OriginReplayWindow {
    fn new(seq: u64, now: Instant) -> Self {
        Self {
            max_seq: seq,
            bitmap: [1, 0, 0, 0],
            last_seen: now,
        }
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= REPLAY_SEQ_WINDOW {
            self.bitmap = [0; 4];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let mut next = [0u64; 4];
        for (i, slot) in next.iter_mut().enumerate().skip(word_shift) {
            let src = i - word_shift;
            let mut v = self.bitmap[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                v |= self.bitmap[src - 1] >> (64 - bit_shift);
            }
            *slot = v;
        }
        self.bitmap = next;
    }

    fn accept(&mut self, seq: u64, now: Instant) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.max_seq {
            self.shift_left(seq - self.max_seq);
            self.bitmap[0] |= 1;
            self.max_seq = seq;
            self.last_seen = now;
            return true;
        }
        let delta = self.max_seq - seq;
        if delta >= REPLAY_SEQ_WINDOW {
            return false;
        }
        let word = (delta / 64) as usize;
        let bit = 1u64 << (delta % 64);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        self.last_seen = now;
        true
    }
}

/// Per-origin monotonic sliding-window replay filter preventing captured `ClearAll`/`ClearIp`/`Record`
/// gossip datagrams from being replayed even under sustained high packet volume, while allowing
/// multiple distinct operations within the same second via monotonic per-origin sequence numbers.
pub struct GossipReplayCache {
    origins: HashMap<u64, OriginReplayWindow>,
    window: Duration,
    capacity: usize,
}
impl Default for GossipReplayCache {
    fn default() -> Self {
        Self::new(Duration::from_secs(REPLAY_WINDOW_SECS), MAX_REPLAY_ORIGINS)
    }
}
impl GossipReplayCache {
    pub fn new(window: Duration, capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            origins: HashMap::with_capacity(cap.min(64)),
            window,
            capacity: cap,
        }
    }

    /// Checks and records `(origin_id, seq)` against the per-origin 256-packet sliding window.
    pub fn check_and_insert_seq(&mut self, origin_id: u64, seq: u64, now: Instant) -> bool {
        if seq == 0 {
            return false;
        }
        if let Some(win) = self.origins.get_mut(&origin_id) {
            if now.saturating_duration_since(win.last_seen) >= self.window {
                *win = OriginReplayWindow::new(seq, now);
                return true;
            }
            return win.accept(seq, now);
        }
        self.origins
            .retain(|_, w| now.saturating_duration_since(w.last_seen) < self.window);
        if self.origins.len() >= self.capacity
            && let Some((&oldest_origin, _)) = self.origins.iter().min_by_key(|(_, w)| w.last_seen)
        {
            self.origins.remove(&oldest_origin);
        }
        self.origins
            .insert(origin_id, OriginReplayWindow::new(seq, now));
        true
    }

    /// Returns `true` if `packet` has not been observed within the replay window (and records it),
    /// or `false` if it is a replay.
    pub fn check_and_insert(&mut self, raw_packet: &[u8], now: Instant) -> bool {
        if raw_packet.len() != GOSSIP_PACKET_LEN || raw_packet[0..4] != GOSSIP_MAGIC {
            return false;
        }
        let origin_id = u64::from_be_bytes(raw_packet[12..20].try_into().unwrap());
        let seq = u64::from_be_bytes(raw_packet[20..28].try_into().unwrap());
        self.check_and_insert_seq(origin_id, seq, now)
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
    let local_addr = socket.local_addr().ok();
    let v6_only = local_addr.is_some_and(|a| a.is_ipv6()) && socket_is_v6_only(&socket);
    let mut recv_buf = [0u8; 256];
    let mut replay_cache = GossipReplayCache::default();
    let mut next_seq: u64 = 1;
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
                let seq = next_seq;
                next_seq = next_seq.wrapping_add(1).max(1);
                let pkt = encode_packet_with_seq(&secret, origin_id, seq, now_unix_secs(), ev);
                for addr in targets {
                    let Some(dest) = local_addr
                        .map_or(Some(addr), |la| adapt_peer_for_socket(la, v6_only, addr))
                    else {
                        continue;
                    };
                    match socket.send_to(&pkt, dest).await {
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
                match decode_packet_with_meta(&secret, origin_id, now_unix_secs(), &recv_buf[..n]) {
                    Ok(decoded) => {
                        if !replay_cache.check_and_insert_seq(decoded.origin_id, decoded.seq, now_inst) {
                            inc("received", "replay");
                            continue;
                        }
                        match decoded.event {
                            GossipEvent::Record {
                                scope,
                                route_hash,
                                ip,
                                disc,
                                level,
                                score,
                                ttl_secs,
                            } => {
                                let ttl = Duration::from_secs(
                                    u64::from(ttl_secs).clamp(1, MAX_TAINT_TTL.as_secs()),
                                );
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
        let pkt = encode_packet_with_seq(&secret, 1, 1, 1_700_000_000, GossipEvent::ClearAll);
        let mut cache = GossipReplayCache::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(cache.check_and_insert(&pkt, t0));
        assert!(!cache.check_and_insert(&pkt, t0 + Duration::from_secs(5)));
        assert!(cache.check_and_insert(&pkt, t0 + Duration::from_secs(61)));

        // Same-second distinct sequence numbers are NOT dropped as replays.
        let t1 = t0 + Duration::from_secs(62);
        let p2 = encode_packet_with_seq(&secret, 1, 2, 1_700_000_000, GossipEvent::ClearAll);
        let p3 = encode_packet_with_seq(&secret, 1, 3, 1_700_000_000, GossipEvent::ClearAll);
        assert!(cache.check_and_insert(&p2, t1));
        assert!(cache.check_and_insert(&p3, t1));

        // High-volume flood (>4096 packets) from origin 1 MUST NOT allow replaying earlier ClearAll (`seq = 2`).
        for seq in 4..=5_000u64 {
            let p = encode_packet_with_seq(&secret, 1, seq, 1_700_000_000, GossipEvent::ClearAll);
            assert!(cache.check_and_insert(&p, t1));
        }
        assert!(
            !cache.check_and_insert(&p2, t1),
            "captured ClearAll seq=2 must remain blocked after 5000 packets"
        );

        // Out-of-order delivery within the 256-seq sliding window succeeds once, then rejects replay.
        let p_hi = encode_packet_with_seq(&secret, 1, 5_010, 1_700_000_000, GossipEvent::ClearAll);
        let p_ooo = encode_packet_with_seq(&secret, 1, 5_005, 1_700_000_000, GossipEvent::ClearAll);
        assert!(cache.check_and_insert(&p_hi, t1));
        assert!(cache.check_and_insert(&p_ooo, t1));
        assert!(!cache.check_and_insert(&p_ooo, t1));

        // Origin capacity bound evicts oldest idle origins cleanly.
        for origin in 10..=40u64 {
            let p =
                encode_packet_with_seq(&secret, origin, 1, 1_700_000_000, GossipEvent::ClearAll);
            assert!(cache.check_and_insert(&p, t1 + Duration::from_secs(origin)));
        }
        assert!(cache.origins.len() <= 16);
    }

    #[test]
    fn gossip_dual_stack_self_filter_and_socket_family_adaptation() {
        let bind_v4: SocketAddr = "0.0.0.0:9443".parse().unwrap();
        let self_addrs = parse_self_addrs(
            bind_v4,
            9443,
            Some("10.244.0.5"),
            Some("10.244.0.5,fd00:10:244::5"),
        );
        let peers = GossipPeers::with_self_addrs(9443, vec![], self_addrs);
        peers.update_k8s_ips(&[
            "10.244.0.5".parse().unwrap(),
            "fd00:10:244::5".parse().unwrap(),
            "10.244.0.6".parse().unwrap(),
            "fd00:10:244::6".parse().unwrap(),
        ]);
        // Both self IPs from POD_IPS must be filtered out; peer v4 and v6 remain.
        assert!(!peers.contains_ip("10.244.0.5".parse().unwrap()));
        assert!(!peers.contains_ip("fd00:10:244::5".parse().unwrap()));
        assert!(peers.contains_ip("10.244.0.6".parse().unwrap()));
        assert!(peers.contains_ip("::ffff:10.244.0.6".parse().unwrap()));
        assert!(peers.contains_ip("fd00:10:244::6".parse().unwrap()));

        // IPv4 socket drops pure IPv6 peers and unmaps v4-mapped peers.
        let v4_peer: SocketAddr = "10.244.0.6:9443".parse().unwrap();
        let v6_peer: SocketAddr = "[fd00:10:244::6]:9443".parse().unwrap();
        let mapped_peer: SocketAddr = "[::ffff:10.244.0.6]:9443".parse().unwrap();
        assert_eq!(
            adapt_peer_for_socket(bind_v4, false, v4_peer),
            Some(v4_peer)
        );
        assert_eq!(adapt_peer_for_socket(bind_v4, false, v6_peer), None);
        assert_eq!(
            adapt_peer_for_socket(bind_v4, false, mapped_peer),
            Some(v4_peer)
        );

        // Dual-stack `[::]` socket maps IPv4 peers to v4-mapped IPv6; v6-only socket skips IPv4.
        let bind_v6: SocketAddr = "[::]:9443".parse().unwrap();
        assert_eq!(
            adapt_peer_for_socket(bind_v6, false, v4_peer),
            Some(mapped_peer)
        );
        assert_eq!(
            adapt_peer_for_socket(bind_v6, false, v6_peer),
            Some(v6_peer)
        );
        assert_eq!(adapt_peer_for_socket(bind_v6, true, v4_peer), None);
        assert_eq!(adapt_peer_for_socket(bind_v6, true, v6_peer), Some(v6_peer));
    }

    #[tokio::test]
    async fn gossip_preserves_multiday_taint_ttl_and_same_second_clear_re_taint_clear() {
        let secret = [0x33u8; 32];
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let taint_a = Arc::new(TaintTable::with_cluster_key(256, secret));
        let taint_b = Arc::new(TaintTable::with_cluster_key(256, secret));
        let (gossip_a, rx_a) = TaintGossip::prepare(addr_a, addr_a.port(), vec![addr_b], &taint_a);
        let (gossip_b, rx_b) = TaintGossip::prepare(addr_b, addr_b.port(), vec![addr_a], &taint_b);
        let (stop_tx, stop_rx_a) = tokio::sync::watch::channel(false);
        let stop_rx_b = stop_tx.subscribe();

        let task_a = tokio::spawn(run_gossip_loop(
            sock_a,
            secret,
            11,
            taint_a.clone(),
            gossip_a.peers.clone(),
            rx_a,
            None,
            stop_rx_a,
        ));
        let task_b = tokio::spawn(run_gossip_loop(
            sock_b,
            secret,
            22,
            taint_b.clone(),
            gossip_b.peers.clone(),
            rx_b,
            None,
            stop_rx_b,
        ));

        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let seven_days = Duration::from_secs(7 * 86_400);
        taint_a.record(
            ip,
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            10,
            30,
            seven_days,
            "multiday",
            Instant::now(),
        );
        let mut ttl_ok = false;
        for _ in 0..50 {
            let top = taint_b.list_top(10, Instant::now());
            if let Some(e) = top.iter().find(|e| e.ip == "198.51.100.77")
                && e.ttl_remaining_secs > 6 * 86_400
            {
                ttl_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            ttl_ok,
            "7-day replicated taint TTL must not be clamped to 24h"
        );

        // Same-second ClearIp -> re-taint -> ClearIp must NOT be dropped as replay on peer B.
        taint_a.clear_ip(ip, None);
        taint_a.record(
            ip,
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            10,
            30,
            Duration::from_secs(300),
            "re-taint",
            Instant::now(),
        );
        taint_a.clear_ip(ip, None);
        let mut cleared = false;
        for _ in 0..50 {
            if taint_b
                .lookup(ip, 0, TaintScope::Gateway, false, Instant::now())
                .is_none()
            {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cleared, "second same-second ClearIp must clear peer B");

        let _ = stop_tx.send(true);
        let _ = tokio::join!(task_a, task_b);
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
