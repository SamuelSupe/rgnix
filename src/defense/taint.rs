//! Dual-scope bounded sharded TTL taint table with lock-free per-shard atomic filters,
//! composite NAT-friendly keys, live inspection/clear, gossip sync hook, and response feedback.

use super::gossip::GossipEvent;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const SHARDS: usize = 64;
const MIN_FILTER_WORDS: usize = 8;
const FILTER_BITS_PER_ENTRY: usize = 16;
pub(crate) const MAX_TAINT_TTL: Duration = Duration::from_secs(30 * 86_400);
pub const DEFAULT_TAINT_CAPACITY: usize = 65_536;
pub const MIN_TAINT_CAPACITY: usize = 16;
pub const MAX_TAINT_CAPACITY: usize = 1_048_576;
const MAX_LIST_ENTRIES: usize = 500;

fn xdp_ban_cooldown() -> Duration {
    static COOLDOWN: OnceLock<Duration> = OnceLock::new();
    *COOLDOWN.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_DEFENSE_XDP_BAN_COOLDOWN_SECS",
            30u64,
            1,
            3600,
        ))
    })
}

pub fn taint_ipv6_prefix() -> u8 {
    static PREFIX: OnceLock<u8> = OnceLock::new();
    *PREFIX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_DEFENSE_TAINT_IPV6_PREFIX", 64u8, 48, 128)
    })
}

#[inline]
pub(crate) fn mask_v6_prefix(v: Ipv6Addr, prefix: u8) -> u128 {
    let prefix = prefix.clamp(48, 128);
    let bits = u128::from(v);
    if prefix == 128 {
        bits
    } else {
        bits & (!0u128 << (128 - prefix))
    }
}

#[cold]
#[inline(never)]
fn parse_ip_slow(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

/// Single-pass ASCII IPv4 parser matching `IpAddr::from_str`; falls back to std for IPv6 (BUG-10).
#[inline]
pub fn parse_ip_fast(s: &str) -> Option<IpAddr> {
    let b = s.as_bytes();
    if !(7..=15).contains(&b.len()) {
        return parse_ip_slow(s);
    }
    let fallback = || memchr::memchr(b':', b).and_then(|_| parse_ip_slow(s));
    let (mut oct, mut idx, mut val, mut dig) = ([0u8; 4], 0usize, 0u16, 0u8);
    for &c in b {
        if c == b'.' {
            if dig == 0 || idx >= 3 {
                return fallback();
            }
            (oct[idx], idx, val, dig) = (val as u8, idx + 1, 0, 0);
        } else if c.is_ascii_digit() {
            if dig > 0 && val == 0 {
                return fallback();
            }
            val = val * 10 + u16::from(c - b'0');
            if val > 255 {
                return fallback();
            }
            dig += 1;
        } else {
            return fallback();
        }
    }
    if idx == 3 && dig > 0 {
        oct[3] = val as u8;
        Some(IpAddr::V4(Ipv4Addr::from(oct)))
    } else {
        None
    }
}

#[inline]
pub fn route_hash(id: &str) -> u64 {
    id.as_bytes()
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

/// Non-zero FNV-1a discriminator hash for NAT-friendly composite taint keys (`ip_ua`, `ip_header`, `cookie`).
/// Dedicated non-zero discriminator for missing/empty UA or header under composite IP modes
/// (`ip_ua`, `ip_header`), preventing unauthenticated scanners omitting the header from polluting
/// the IP-wide `(ip, 0)` slot and collateral-trapping legitimate users behind the same shared NAT.
pub const DISC_MISSING_HEADER: u64 = 0x5247_4e49_584d_4953;

#[inline]
pub fn discriminator_hash(s: &str) -> u64 {
    let h = route_hash(s);
    if h == 0 || h == DISC_MISSING_HEADER {
        1
    } else {
        h
    }
}

/// Taint tracking key mode (`ip` default for zero-overhead compatibility; composite modes for shared NAT).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintKeyMode {
    #[default]
    Ip,
    IpUa,
    IpHeader,
    Cookie,
}
impl TaintKeyMode {
    pub const fn as_str(self) -> &'static str {
        ["ip", "ip_ua", "ip_header", "cookie"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpKey {
    V4(u32),
    V6Prefix64(u64),
    V6Masked(u128, u8),
}
impl IpKey {
    /// Sentinel used for pure cookie-keyed entries (`TaintKeyMode::Cookie`) independent of client IP.
    pub const COOKIE_SENTINEL: Self = Self::V4(0);

    #[inline]
    pub fn from_ip(ip: IpAddr) -> Self {
        match crate::identity::canonical_ip(ip) {
            IpAddr::V4(v) => Self::V4(u32::from(v)),
            IpAddr::V6(v) => Self::from_ip_with_v6_prefix(IpAddr::V6(v), taint_ipv6_prefix()),
        }
    }

    #[inline]
    pub fn from_ip_with_v6_prefix(ip: IpAddr, prefix: u8) -> Self {
        match crate::identity::canonical_ip(ip) {
            IpAddr::V4(v) => Self::V4(u32::from(v)),
            IpAddr::V6(v) => {
                let p = prefix.clamp(48, 128);
                if p == 64 {
                    Self::V6Prefix64((u128::from(v) >> 64) as u64)
                } else {
                    Self::V6Masked(mask_v6_prefix(v, p), p)
                }
            }
        }
    }

    pub fn display_str(self) -> String {
        match self {
            Self::V4(0) => "<cookie>".into(),
            Self::V4(v) => Ipv4Addr::from(v).to_string(),
            Self::V6Prefix64(p) => format!("{}/64", Ipv6Addr::from(u128::from(p) << 64)),
            Self::V6Masked(a, 128) => Ipv6Addr::from(a).to_string(),
            Self::V6Masked(a, p) => format!("{}/{p}", Ipv6Addr::from(a)),
        }
    }

    #[inline]
    pub fn v6_bits_prefix(self) -> Option<(u128, u8)> {
        match self {
            Self::V6Prefix64(p) => Some((u128::from(p) << 64, 64)),
            Self::V6Masked(a, p) => Some((a, p.clamp(48, 128))),
            Self::V4(_) => None,
        }
    }

    /// Returns true if `self` matches `target` exactly OR is an IPv6 entry contained within
    /// `target`'s IPv6 prefix (handles mixed-prefix gossip clears cleanly).
    #[inline]
    pub fn matches_clear_target(self, target: Self) -> bool {
        if self == target {
            return true;
        }
        if let (Some((self_bits, self_p)), Some((tgt_bits, tgt_p))) =
            (self.v6_bits_prefix(), target.v6_bits_prefix())
            && tgt_p <= self_p
        {
            let mask = if tgt_p == 128 {
                !0u128
            } else {
                !0u128 << (128 - tgt_p)
            };
            return (self_bits & mask) == (tgt_bits & mask);
        }
        false
    }
}

#[cold]
#[inline(never)]
fn canonical_taint_key_v6(ip: IpAddr) -> Option<IpKey> {
    match crate::identity::canonical_ip(ip) {
        IpAddr::V4(v) => canonical_taint_key(IpAddr::V4(v)),
        IpAddr::V6(v) => {
            let bad = v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (v.segments()[0] & 0xffc0) == 0xfe80;
            (!bad).then(|| IpKey::from_ip_with_v6_prefix(IpAddr::V6(v), taint_ipv6_prefix()))
        }
    }
}

#[inline]
fn canonical_taint_key(ip: IpAddr) -> Option<IpKey> {
    match ip {
        IpAddr::V4(v) => {
            let (b, u) = (v.octets(), u32::from(v));
            let bad = b[0] == 127
                || (b[0] & 0xf0) == 224
                || (b[0] == 169 && b[1] == 254)
                || u == 0
                || u == u32::MAX;
            (!bad).then_some(IpKey::V4(u))
        }
        IpAddr::V6(_) => canonical_taint_key_v6(ip),
    }
}
#[inline]
pub fn is_never_tainted_ip(ip: IpAddr) -> bool {
    canonical_taint_key(ip).is_none()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaintScope {
    #[default]
    Gateway,
    Route,
}
impl TaintScope {
    pub const fn as_str(self) -> &'static str {
        ["gateway", "route"][self as usize]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TaintKey {
    Gateway {
        ip: IpKey,
        disc: u64,
    },
    Route {
        route_hash: u64,
        ip: IpKey,
        disc: u64,
    },
}
impl TaintKey {
    #[inline]
    fn from_parts(scope: TaintScope, route_hash: u64, ip: IpKey, disc: u64) -> Self {
        match scope {
            TaintScope::Gateway => Self::Gateway { ip, disc },
            TaintScope::Route => Self::Route {
                route_hash,
                ip,
                disc,
            },
        }
    }
    #[inline]
    fn mix(self) -> u64 {
        let (rh, ip, disc) = match self {
            Self::Gateway { ip, disc } => (0u64, ip, disc),
            Self::Route {
                route_hash,
                ip,
                disc,
            } => (route_hash, ip, disc),
        };
        let base = if disc == 0 {
            rh
        } else {
            rh ^ disc.wrapping_mul(0x94d0_49bb_1331_11eb)
        };
        let mut z = match ip {
            IpKey::V4(v) => base ^ u64::from(v).wrapping_mul(0x9e37_79b9_7f4a_7c15),
            IpKey::V6Prefix64(v) => base ^ v.wrapping_mul(0x517c_c1b7_2722_0a95),
            IpKey::V6Masked(a, p) => {
                let hi = (a >> 64) as u64;
                let lo = a as u64;
                base ^ hi.wrapping_mul(0x517c_c1b7_2722_0a95)
                    ^ lo.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ u64::from(p)
            }
        };
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    #[inline]
    fn ip(self) -> IpKey {
        match self {
            Self::Gateway { ip, .. } | Self::Route { ip, .. } => ip,
        }
    }
    #[inline]
    fn disc(self) -> u64 {
        match self {
            Self::Gateway { disc, .. } | Self::Route { disc, .. } => disc,
        }
    }
    #[inline]
    fn rh(self) -> Option<u64> {
        match self {
            Self::Gateway { .. } => None,
            Self::Route { route_hash, .. } => Some(route_hash),
        }
    }
    #[inline]
    fn scope(self) -> TaintScope {
        if self.rh().is_some() {
            TaintScope::Route
        } else {
            TaintScope::Gateway
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaintLevel {
    #[default]
    None = 0,
    Suspicious = 1,
    Trapped = 2,
    Banned = 3,
}
impl TaintLevel {
    pub const fn as_str(self) -> &'static str {
        ["none", "suspicious", "trapped", "banned"][self as usize]
    }
}

#[derive(Clone, Copy)]
struct TaintEntry {
    hash: u64,
    level: TaintLevel,
    score: u32,
    hits: u32,
    ruleset_mask: u8,
    expires_at: Instant,
    last_seen: Instant,
    last_xdp_ban: Option<Instant>,
}

/// Compact Copy record returned by `lookup` (zero allocation, zero drop glue in `evaluate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaintRecord {
    pub level: TaintLevel,
    pub score: u32,
    pub hits: u32,
    pub source_scope: TaintScope,
    pub ruleset_mask: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaintUpdate {
    pub level: TaintLevel,
    pub score: u32,
    pub hits: u32,
    pub should_emit_xdp_ban: bool,
    pub evicted: Option<TaintScope>,
    pub multi_class_escalated: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintStats {
    pub gateway_entries: usize,
    pub route_entries: usize,
    pub gateway_evictions: u64,
    pub route_evictions: u64,
    pub capacity: usize,
}

/// Serializable snapshot of a single active taint entry for Admin API / CLI / MCP inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintEntryView {
    pub scope: TaintScope,
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_hash: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discriminator_hash: Option<u64>,
    pub level: TaintLevel,
    pub score: u32,
    pub hits: u32,
    pub ttl_remaining_secs: u64,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub ruleset_mask: u8,
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

#[repr(align(64))]
struct ShardFilter {
    words: OnceLock<Box<[AtomicU64]>>,
    count: usize,
    mask: usize,
}
impl ShardFilter {
    fn words_for_capacity(per_shard_cap: usize) -> usize {
        per_shard_cap
            .saturating_mul(FILTER_BITS_PER_ENTRY)
            .div_ceil(64)
            .max(MIN_FILTER_WORDS)
            .next_power_of_two()
    }
    fn new(per_shard_cap: usize) -> Self {
        let count = Self::words_for_capacity(per_shard_cap);
        Self {
            words: OnceLock::new(),
            count,
            mask: count - 1,
        }
    }
    #[inline]
    fn words_init(&self) -> &[AtomicU64] {
        self.words.get_or_init(|| {
            (0..self.count)
                .map(|_| AtomicU64::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        })
    }
    #[inline]
    fn word_index(&self, h: u64) -> usize {
        ((h >> 6) as usize) & self.mask
    }
    #[inline]
    fn probe_mask(h: u64) -> u64 {
        (1u64 << ((h >> 24) & 63))
            | (1u64 << ((h >> 30) & 63))
            | (1u64 << ((h >> 36) & 63))
            | (1u64 << ((h >> 42) & 63))
    }
    #[inline]
    fn wm(&self, h: u64) -> (usize, u64) {
        // Low 6 bits select shard; bits 6..18 select the 64-bit word (up to 4096 words);
        // bits 24..48 provide four independent 6-bit probes inside that single cache-line word.
        (self.word_index(h), Self::probe_mask(h))
    }
    #[inline]
    fn might_contain(&self, h: u64) -> bool {
        let Some(words) = self.words.get() else {
            return false;
        };
        let (w, m) = self.wm(h);
        (words[w].load(Ordering::Acquire) & m) == m
    }
    #[inline]
    fn insert(&self, h: u64) {
        let words = self.words_init();
        let (w, m) = self.wm(h);
        words[w].fetch_or(m, Ordering::Release);
    }
    #[inline]
    fn store_word_if_changed(&self, word_idx: usize, val: u64) {
        let Some(words) = self.words.get() else {
            return;
        };
        let dst = &words[word_idx];
        if dst.load(Ordering::Relaxed) != val {
            dst.store(val, Ordering::Release);
        }
    }
    fn rebuild_from_hashes(&self, scratch: &mut Vec<u64>, hashes: impl Iterator<Item = u64>) {
        if self.words.get().is_none() {
            return;
        }
        if scratch.len() != self.count {
            scratch.resize(self.count, 0);
        }
        scratch.fill(0);
        for h in hashes {
            let (i, m) = self.wm(h);
            scratch[i] |= m;
        }
        for (idx, &v) in scratch.iter().enumerate() {
            self.store_word_if_changed(idx, v);
        }
    }
    fn clear_all(&self) {
        let Some(words) = self.words.get() else {
            return;
        };
        for dst in words {
            if dst.load(Ordering::Relaxed) != 0 {
                dst.store(0, Ordering::Release);
            }
        }
    }
}

struct Shard {
    entries: HashMap<TaintKey, TaintEntry>,
    route_counts: HashMap<u64, usize>,
    filter_scratch: Vec<u64>,
    max_entries: usize,
    max_per_route: usize,
}
impl Shard {
    fn new(max: usize, _filter_words: usize) -> Self {
        let m = max.max(1);
        Self {
            entries: HashMap::new(),
            route_counts: HashMap::new(),
            filter_scratch: Vec::new(),
            max_entries: m,
            max_per_route: (m / 4).max(1),
        }
    }
    fn dec(rc: &mut HashMap<u64, usize>, k: TaintKey, cnt: &[AtomicUsize; 2]) {
        cnt[k.scope() as usize].fetch_sub(1, Ordering::Relaxed);
        if let Some(rh) = k.rh()
            && let Some(c) = rc.get_mut(&rh)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                rc.remove(&rh);
            }
        }
    }
    /// Removes a single key and updates ONLY its single 64-bit Bloom word in-place
    /// (zero heap allocation, at most 1 cache-line write instead of rebuilding all words).
    fn remove(&mut self, k: &TaintKey, cnt: &[AtomicUsize; 2], f: &ShardFilter) {
        if let Some(removed) = self.entries.remove(k) {
            Self::dec(&mut self.route_counts, *k, cnt);
            let target_w = f.word_index(removed.hash);
            let mut new_word = 0u64;
            for e in self.entries.values() {
                if f.word_index(e.hash) == target_w {
                    new_word |= ShardFilter::probe_mask(e.hash);
                }
            }
            f.store_word_if_changed(target_w, new_word);
        }
    }
    fn prune(&mut self, now: Instant, cnt: &[AtomicUsize; 2], f: &ShardFilter) {
        let (n0, rc) = (self.entries.len(), &mut self.route_counts);
        self.entries.retain(|k, v| {
            let keep = v.expires_at > now;
            if !keep {
                Self::dec(rc, *k, cnt);
            }
            keep
        });
        if self.entries.len() < n0 {
            f.rebuild_from_hashes(
                &mut self.filter_scratch,
                self.entries.values().map(|e| e.hash),
            );
        }
    }
    /// Always prefers evicting `Route` entries before `Gateway` entries (BUG-5c).
    fn evict(
        &mut self,
        rt: Option<u64>,
        cnt: &[AtomicUsize; 2],
        f: &ShardFilter,
    ) -> Option<TaintScope> {
        let oldest = |p: &dyn Fn(&TaintKey) -> bool| {
            let it = self.entries.iter().filter(|(k, _)| p(k));
            it.min_by_key(|(_, v)| v.last_seen).map(|(k, _)| *k)
        };
        let v = match rt {
            Some(rh) => oldest(&|k| k.rh() == Some(rh)),
            None => oldest(&|k| k.rh().is_some()).or_else(|| oldest(&|_| true)),
        }?;
        self.remove(&v, cnt, f);
        Some(v.scope())
    }
    fn ensure_cap(
        &mut self,
        k: TaintKey,
        now: Instant,
        cnt: &[AtomicUsize; 2],
        ev: &[AtomicU64; 2],
        f: &ShardFilter,
    ) -> Option<TaintScope> {
        let mut evicted = None;
        if let Some(rh) = k.rh()
            && self.route_counts.get(&rh).copied().unwrap_or(0) >= self.max_per_route
        {
            self.prune(now, cnt, f);
            if self.route_counts.get(&rh).copied().unwrap_or(0) >= self.max_per_route
                && let Some(sc) = self.evict(Some(rh), cnt, f)
            {
                ev[sc as usize].fetch_add(1, Ordering::Relaxed);
                evicted = Some(sc);
            }
        }
        if self.entries.len() >= self.max_entries {
            self.prune(now, cnt, f);
            if self.entries.len() >= self.max_entries
                && let Some(sc) = self.evict(None, cnt, f)
            {
                ev[sc as usize].fetch_add(1, Ordering::Relaxed);
                evicted = Some(sc);
            }
        }
        evicted
    }
}

pub struct TaintTable {
    shards: [Mutex<Shard>; SHARDS],
    filters: [ShardFilter; SHARDS],
    capacity: usize,
    entries: [AtomicUsize; 2],
    evictions: [AtomicU64; 2],
    cluster_key: [u8; 32],
    gossip_tx: OnceLock<tokio::sync::mpsc::Sender<GossipEvent>>,
}
impl Default for TaintTable {
    fn default() -> Self {
        Self::new(DEFAULT_TAINT_CAPACITY)
    }
}

impl TaintTable {
    pub fn new(capacity: usize) -> Self {
        let key: [u8; 32] = rand::random();
        Self::with_cluster_key(capacity, key)
    }

    /// Validates that a deserialized remote `IpKey` is not a reserved/never-tainted address
    /// (allowing `COOKIE_SENTINEL` strictly when paired with a non-zero discriminator).
    pub fn is_valid_remote_key(ipk: IpKey, disc: u64) -> bool {
        match ipk {
            IpKey::V4(0) => disc != 0,
            IpKey::V4(u) => canonical_taint_key(IpAddr::V4(Ipv4Addr::from(u))).is_some(),
            IpKey::V6Prefix64(p) => {
                canonical_taint_key(IpAddr::V6(Ipv6Addr::from(u128::from(p) << 64))).is_some()
            }
            IpKey::V6Masked(a, p) => {
                (48..=128).contains(&p)
                    && canonical_taint_key(IpAddr::V6(Ipv6Addr::from(a))).is_some()
            }
        }
    }

    pub fn with_cluster_key(capacity: usize, cluster_key: [u8; 32]) -> Self {
        let per = capacity
            .clamp(MIN_TAINT_CAPACITY, MAX_TAINT_CAPACITY)
            .div_ceil(SHARDS)
            .max(1);
        let filter_words = ShardFilter::words_for_capacity(per);
        let canary_key = super::gossip::derive_canary_key(&cluster_key);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(Shard::new(per, filter_words))),
            filters: std::array::from_fn(|_| ShardFilter::new(per)),
            capacity: per * SHARDS,
            entries: [AtomicUsize::new(0), AtomicUsize::new(0)],
            evictions: [AtomicU64::new(0), AtomicU64::new(0)],
            cluster_key: canary_key,
            gossip_tx: OnceLock::new(),
        }
    }

    #[inline]
    pub fn cluster_key(&self) -> &[u8; 32] {
        &self.cluster_key
    }

    pub fn attach_gossip(&self, tx: tokio::sync::mpsc::Sender<GossipEvent>) {
        let _ = self.gossip_tx.set(tx);
    }

    #[inline]
    fn emit_gossip(&self, ev: GossipEvent) {
        if let Some(tx) = self.gossip_tx.get() {
            let _ = tx.try_send(ev);
        }
    }

    #[inline(always)]
    pub fn is_empty_for(&self, scope: TaintScope, inh: bool) -> bool {
        if scope == TaintScope::Gateway {
            self.entries[0].load(Ordering::Relaxed) == 0
        } else {
            self.entries[1].load(Ordering::Relaxed) == 0
                && (!inh || self.entries[0].load(Ordering::Relaxed) == 0)
        }
    }

    /// Test-only invariant probe verifying every live shard entry tests positive in its shard's
    /// Bloom filter, per-shard and global capacities hold, and atomic counters match exact counts.
    #[cfg(test)]
    pub(crate) fn debug_check_invariants(&self) -> Result<(), String> {
        let mut total_gw = 0usize;
        let mut total_rt = 0usize;
        for idx in 0..SHARDS {
            let s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
            if s.entries.len() > s.max_entries {
                return Err(format!(
                    "shard {idx} len {} > max_entries {}",
                    s.entries.len(),
                    s.max_entries
                ));
            }
            let f = &self.filters[idx];
            let mut expected_words = vec![0u64; f.count];
            let mut route_tally: HashMap<u64, usize> = HashMap::new();
            for (&k, e) in &s.entries {
                let h = k.mix();
                if e.hash != h {
                    return Err(format!("shard {idx} cached hash mismatch for {k:?}"));
                }
                if ((h as usize) & (SHARDS - 1)) != idx {
                    return Err(format!("shard {idx} misplaced key {k:?}"));
                }
                if !f.might_contain(h) {
                    return Err(format!(
                        "BLOOM FALSE NEGATIVE in shard {idx} for live key {k:?}"
                    ));
                }
                let (wi, pm) = f.wm(h);
                expected_words[wi] |= pm;
                match k.scope() {
                    TaintScope::Gateway => total_gw += 1,
                    TaintScope::Route => {
                        total_rt += 1;
                        if let Some(rh) = k.rh() {
                            *route_tally.entry(rh).or_insert(0) += 1;
                        }
                    }
                }
            }
            for (wi, &exp) in expected_words.iter().enumerate() {
                let got = f
                    .words
                    .get()
                    .map_or(0, |words| words[wi].load(Ordering::Acquire));
                if got != exp {
                    return Err(format!(
                        "shard {idx} Bloom word {wi} drifted: got {got:#x}, expected {exp:#x}"
                    ));
                }
            }
            if route_tally != s.route_counts {
                return Err(format!(
                    "shard {idx} route_counts drift: {:?} != {:?}",
                    s.route_counts, route_tally
                ));
            }
        }
        let st = self.stats();
        if st.gateway_entries != total_gw || st.route_entries != total_rt {
            return Err(format!(
                "atomic counter drift: stats=({}, {}), actual=({total_gw}, {total_rt})",
                st.gateway_entries, st.route_entries
            ));
        }
        if total_gw + total_rt > self.capacity {
            return Err(format!(
                "total entries {} > capacity {}",
                total_gw + total_rt,
                self.capacity
            ));
        }
        Ok(())
    }

    pub fn stats(&self) -> TaintStats {
        TaintStats {
            gateway_entries: self.entries[0].load(Ordering::Relaxed),
            route_entries: self.entries[1].load(Ordering::Relaxed),
            gateway_evictions: self.evictions[0].load(Ordering::Relaxed),
            route_evictions: self.evictions[1].load(Ordering::Relaxed),
            capacity: self.capacity,
        }
    }

    #[cold]
    #[inline(never)]
    fn lookup_one_slow(&self, idx: usize, key: TaintKey, now: Instant) -> Option<TaintRecord> {
        let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        if s.entries.get(&key).is_some_and(|e| e.expires_at <= now) {
            s.remove(&key, &self.entries, &self.filters[idx]);
            return None;
        }
        let e = s.entries.get_mut(&key)?;
        e.last_seen = now;
        Some(TaintRecord {
            level: e.level,
            score: e.score,
            hits: e.hits,
            source_scope: key.scope(),
            ruleset_mask: e.ruleset_mask,
        })
    }

    #[inline]
    fn lookup_one(&self, key: TaintKey, now: Instant) -> Option<TaintRecord> {
        let h = key.mix();
        let idx = (h as usize) & (SHARDS - 1);
        if !self.filters[idx].might_contain(h) {
            return None;
        }
        self.lookup_one_slow(idx, key, now)
    }

    #[inline]
    pub fn lookup(
        &self,
        ip: IpAddr,
        rh: u64,
        scope: TaintScope,
        inh: bool,
        now: Instant,
    ) -> Option<TaintRecord> {
        if self.is_empty_for(scope, inh) {
            return None;
        }
        let ipk = canonical_taint_key(ip)?;
        self.lookup_by_parts(ipk, 0, rh, scope, inh, now)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn lookup_composite(
        &self,
        ip: Option<IpAddr>,
        disc: u64,
        cookie_only: bool,
        rh: u64,
        scope: TaintScope,
        inh: bool,
        now: Instant,
    ) -> Option<TaintRecord> {
        if self.is_empty_for(scope, inh) {
            return None;
        }
        let ipk = if cookie_only && disc != 0 {
            IpKey::COOKIE_SENTINEL
        } else {
            canonical_taint_key(ip?)?
        };
        let rec = self.lookup_by_parts(ipk, disc, rh, scope, inh, now);
        // If composite key missed, also honor hard IP-level `Banned` records (without letting
        // a non-Banned IP-wide or cookieless entry collateral-trap legitimate composite-keyed users
        // behind the same shared NAT IP).
        if rec.is_none()
            && disc != 0
            && let Some(raw_ip) = ip
            && let Some(base_ipk) = canonical_taint_key(raw_ip)
        {
            let fallback = self.lookup_by_parts(base_ipk, 0, rh, scope, inh, now);
            return fallback.filter(|r| r.level == TaintLevel::Banned);
        }
        rec
    }

    #[inline]
    fn lookup_by_parts(
        &self,
        ipk: IpKey,
        disc: u64,
        rh: u64,
        scope: TaintScope,
        inh: bool,
        now: Instant,
    ) -> Option<TaintRecord> {
        if scope == TaintScope::Gateway {
            return self.lookup_one(TaintKey::Gateway { ip: ipk, disc }, now);
        }
        let rt = (self.entries[1].load(Ordering::Relaxed) > 0)
            .then(|| {
                self.lookup_one(
                    TaintKey::Route {
                        route_hash: rh,
                        ip: ipk,
                        disc,
                    },
                    now,
                )
            })
            .flatten();
        if !inh || self.entries[0].load(Ordering::Relaxed) == 0 {
            return rt;
        }
        match (
            rt,
            self.lookup_one(TaintKey::Gateway { ip: ipk, disc }, now),
        ) {
            (Some(a), Some(b)) => Some(if (a.level, a.score) >= (b.level, b.score) {
                a
            } else {
                b
            }),
            (a, b) => a.or(b),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        ip: IpAddr,
        rh: u64,
        scope: TaintScope,
        add: u32,
        min_lvl: TaintLevel,
        trap: u32,
        ban: u32,
        ttl: Duration,
        reason: &str,
        now: Instant,
    ) -> TaintUpdate {
        self.record_composite(
            Some(ip),
            0,
            false,
            rh,
            scope,
            add,
            min_lvl,
            trap,
            ban,
            ttl,
            reason,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_composite(
        &self,
        ip: Option<IpAddr>,
        disc: u64,
        cookie_only: bool,
        rh: u64,
        scope: TaintScope,
        add: u32,
        min_lvl: TaintLevel,
        trap: u32,
        ban: u32,
        ttl: Duration,
        reason: &str,
        now: Instant,
    ) -> TaintUpdate {
        self.record_composite_with_rulesets(
            ip,
            disc,
            cookie_only,
            rh,
            scope,
            add,
            min_lvl,
            trap,
            ban,
            ttl,
            reason,
            0,
            0,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_composite_with_rulesets(
        &self,
        ip: Option<IpAddr>,
        disc: u64,
        cookie_only: bool,
        rh: u64,
        scope: TaintScope,
        add: u32,
        min_lvl: TaintLevel,
        trap: u32,
        ban: u32,
        ttl: Duration,
        _reason: &str,
        ruleset_bits: u8,
        multi_class_trap_threshold: u8,
        now: Instant,
    ) -> TaintUpdate {
        if ttl.is_zero() {
            return TaintUpdate::default();
        }
        let ttl = ttl.min(MAX_TAINT_TTL);
        let Some(ipk) = (if cookie_only && disc != 0 {
            Some(IpKey::COOKIE_SENTINEL)
        } else {
            ip.and_then(canonical_taint_key)
        }) else {
            return TaintUpdate::default();
        };
        let key = TaintKey::from_parts(scope, rh, ipk, disc);
        let h = key.mix();
        let idx = (h as usize) & (SHARDS - 1);
        let f = &self.filters[idx];
        let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        if s.entries.get(&key).is_some_and(|e| e.expires_at <= now) {
            s.remove(&key, &self.entries, f);
        }
        let evicted = (!s.entries.contains_key(&key))
            .then(|| s.ensure_cap(key, now, &self.entries, &self.evictions, f))
            .flatten();
        let (exp, sr) = (now + ttl, &mut *s);
        let e = sr.entries.entry(key).or_insert_with(|| {
            self.entries[key.scope() as usize].fetch_add(1, Ordering::Relaxed);
            if let Some(rh) = key.rh() {
                *sr.route_counts.entry(rh).or_insert(0) += 1;
            }
            f.insert(h);
            TaintEntry {
                hash: h,
                level: TaintLevel::None,
                score: 0,
                hits: 0,
                ruleset_mask: 0,
                expires_at: exp,
                last_seen: now,
                last_xdp_ban: None,
            }
        });
        e.score = e.score.saturating_add(add).min(100_000);
        e.hits = e.hits.saturating_add(1);
        e.ruleset_mask |= ruleset_bits;
        e.last_seen = now;
        e.expires_at = e.expires_at.max(exp);
        let multi_class_escalated = multi_class_trap_threshold > 0
            && e.ruleset_mask.count_ones() >= u32::from(multi_class_trap_threshold);
        let comp = if ban > 0 && e.score >= ban {
            TaintLevel::Banned
        } else if (trap > 0 && e.score >= trap) || multi_class_escalated {
            TaintLevel::Trapped
        } else if e.score > 0 {
            TaintLevel::Suspicious
        } else {
            TaintLevel::None
        };
        e.level = e.level.max(min_lvl).max(comp);
        let cooled = e
            .last_xdp_ban
            .is_none_or(|l| now.duration_since(l) >= xdp_ban_cooldown());
        let emit = e.level == TaintLevel::Banned && cooled;
        if emit {
            e.last_xdp_ban = Some(now);
        }
        let upd = TaintUpdate {
            level: e.level,
            score: e.score,
            hits: e.hits,
            should_emit_xdp_ban: emit,
            evicted,
            multi_class_escalated,
        };
        drop(s);
        if upd.level >= TaintLevel::Trapped {
            self.emit_gossip(GossipEvent::Record {
                scope,
                route_hash: if scope == TaintScope::Route { rh } else { 0 },
                ip: ipk,
                disc,
                level: upd.level,
                score: upd.score,
                ttl_secs: ttl.as_secs().min(u64::from(u32::MAX)) as u32,
            });
        }
        upd
    }

    /// Idempotent monotonic merge of a remote peer gossip update (never re-broadcasts).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_remote_record(
        &self,
        scope: TaintScope,
        route_hash: u64,
        ipk: IpKey,
        disc: u64,
        level: TaintLevel,
        score: u32,
        ttl: Duration,
        now: Instant,
    ) {
        if ttl.is_zero() || level == TaintLevel::None || !Self::is_valid_remote_key(ipk, disc) {
            return;
        }
        let ttl = ttl.min(MAX_TAINT_TTL);
        let key = TaintKey::from_parts(scope, route_hash, ipk, disc);
        let h = key.mix();
        let idx = (h as usize) & (SHARDS - 1);
        let f = &self.filters[idx];
        let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        if s.entries.get(&key).is_some_and(|e| e.expires_at <= now) {
            s.remove(&key, &self.entries, f);
        }
        if !s.entries.contains_key(&key) {
            s.ensure_cap(key, now, &self.entries, &self.evictions, f);
        }
        let (exp, sr) = (now + ttl, &mut *s);
        let e = sr.entries.entry(key).or_insert_with(|| {
            self.entries[key.scope() as usize].fetch_add(1, Ordering::Relaxed);
            if let Some(rh) = key.rh() {
                *sr.route_counts.entry(rh).or_insert(0) += 1;
            }
            f.insert(h);
            TaintEntry {
                hash: h,
                level: TaintLevel::None,
                score: 0,
                hits: 0,
                ruleset_mask: 0,
                expires_at: exp,
                last_seen: now,
                last_xdp_ban: None,
            }
        });
        e.level = e.level.max(level);
        e.score = e.score.max(score).min(100_000);
        e.hits = e.hits.max(1);
        e.last_seen = now;
        e.expires_at = e.expires_at.max(exp);
    }

    /// Lists top active taint entries in O(N log cap) with O(cap) memory (bounded min-heap; never allocates full table).
    pub fn list_top(&self, limit: usize, now: Instant) -> Vec<TaintEntryView> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct RankItem {
            level: TaintLevel,
            score: u32,
            hits: u32,
            ttl_rem: u64,
            ruleset_mask: u8,
            key: TaintKey,
        }
        impl Ord for RankItem {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                (self.level, self.score, self.hits, self.ttl_rem).cmp(&(
                    other.level,
                    other.score,
                    other.hits,
                    other.ttl_rem,
                ))
            }
        }
        impl PartialOrd for RankItem {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }
        let cap = limit.clamp(1, MAX_LIST_ENTRIES);
        let mut heap: BinaryHeap<Reverse<RankItem>> = BinaryHeap::with_capacity(cap + 1);
        for idx in 0..SHARDS {
            let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
            s.prune(now, &self.entries, &self.filters[idx]);
            for (&k, &v) in &s.entries {
                let item = RankItem {
                    level: v.level,
                    score: v.score,
                    hits: v.hits,
                    ttl_rem: v.expires_at.saturating_duration_since(now).as_secs(),
                    ruleset_mask: v.ruleset_mask,
                    key: k,
                };
                if heap.len() < cap {
                    heap.push(Reverse(item));
                } else if let Some(min_top) = heap.peek()
                    && item > min_top.0
                {
                    heap.pop();
                    heap.push(Reverse(item));
                }
            }
        }
        let mut out: Vec<TaintEntryView> = heap
            .into_iter()
            .map(|Reverse(it)| TaintEntryView {
                scope: it.key.scope(),
                ip: it.key.ip().display_str(),
                route_hash: it.key.rh(),
                discriminator_hash: (it.key.disc() != 0).then_some(it.key.disc()),
                level: it.level,
                score: it.score,
                hits: it.hits,
                ttl_remaining_secs: it.ttl_rem,
                ruleset_mask: it.ruleset_mask,
            })
            .collect();
        out.sort_by(|a, b| {
            b.level
                .cmp(&a.level)
                .then_with(|| b.score.cmp(&a.score))
                .then_with(|| b.hits.cmp(&a.hits))
                .then_with(|| a.ip.cmp(&b.ip))
        });
        out
    }

    pub fn clear_ip_key_local(&self, ipk: IpKey, route_hash: Option<u64>) -> usize {
        if ipk == IpKey::COOKIE_SENTINEL {
            return 0;
        }
        let mut removed = 0usize;
        for idx in 0..SHARDS {
            let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
            let sr = &mut *s;
            let before = sr.entries.len();
            let rc = &mut sr.route_counts;
            sr.entries.retain(|k, _| {
                let matched = k.ip().matches_clear_target(ipk)
                    && route_hash.is_none_or(|rh| k.rh() == Some(rh));
                if matched {
                    Shard::dec(rc, *k, &self.entries);
                }
                !matched
            });
            let delta = before - sr.entries.len();
            if delta > 0 {
                removed += delta;
                self.filters[idx].rebuild_from_hashes(
                    &mut sr.filter_scratch,
                    sr.entries.values().map(|e| e.hash),
                );
            }
        }
        removed
    }

    /// Removes taint entries for a specific composite/cookie `discriminator_hash` (optionally
    /// constrained to a single IP and/or `route_hash`) without clearing innocent peers sharing a NAT IP.
    pub fn clear_discriminator_local(
        &self,
        ip: Option<IpKey>,
        disc: u64,
        route_hash: Option<u64>,
    ) -> usize {
        if disc == 0 {
            return 0;
        }
        let mut removed = 0usize;
        for idx in 0..SHARDS {
            let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
            let sr = &mut *s;
            let before = sr.entries.len();
            let rc = &mut sr.route_counts;
            sr.entries.retain(|k, _| {
                let ip_ok = ip.is_none_or(|target| k.ip().matches_clear_target(target));
                let matched =
                    k.disc() == disc && ip_ok && route_hash.is_none_or(|rh| k.rh() == Some(rh));
                if matched {
                    Shard::dec(rc, *k, &self.entries);
                }
                !matched
            });
            let delta = before - sr.entries.len();
            if delta > 0 {
                removed += delta;
                self.filters[idx].rebuild_from_hashes(
                    &mut sr.filter_scratch,
                    sr.entries.values().map(|e| e.hash),
                );
            }
        }
        removed
    }

    /// Removes taint entries for a single composite/cookie actor by `disc` (and optional `ip`/`route_hash`)
    /// and broadcasts gossip clear across sibling replicas.
    pub fn clear_discriminator(
        &self,
        ip: Option<IpAddr>,
        disc: u64,
        route_hash: Option<u64>,
    ) -> usize {
        if disc == 0 {
            return 0;
        }
        let ipk = match ip {
            Some(addr) => match canonical_taint_key(addr) {
                Some(k) => Some(k),
                None => return 0,
            },
            None => None,
        };
        let removed = self.clear_discriminator_local(ipk, disc, route_hash);
        self.emit_gossip(GossipEvent::ClearDiscriminator {
            ip: ipk,
            disc,
            route_hash,
        });
        removed
    }

    /// Removes all taint entries for `ip` (optionally scoped to `route_hash`) and broadcasts gossip clear.
    pub fn clear_ip(&self, ip: IpAddr, route_hash: Option<u64>) -> usize {
        let Some(ipk) = canonical_taint_key(ip) else {
            return 0;
        };
        let removed = self.clear_ip_key_local(ipk, route_hash);
        self.emit_gossip(GossipEvent::ClearIp {
            ip: ipk,
            route_hash,
        });
        removed
    }

    pub fn clear_all_local(&self) -> usize {
        let mut removed = 0usize;
        for idx in 0..SHARDS {
            let mut s = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
            if s.entries.is_empty() {
                continue;
            }
            for &k in s.entries.keys() {
                self.entries[k.scope() as usize].fetch_sub(1, Ordering::Relaxed);
                removed += 1;
            }
            s.entries.clear();
            s.route_counts.clear();
            self.filters[idx].clear_all();
        }
        removed
    }

    /// Clears all taint entries across all shards and broadcasts gossip clear.
    pub fn clear_all(&self) -> usize {
        let removed = self.clear_all_local();
        self.emit_gossip(GossipEvent::ClearAll);
        removed
    }
}

// ---------------------------------------------------------------------------
// Response-Phase Taint Feedback Tracker (404 Scan & 401/403 Auth Bruteforce)
// ---------------------------------------------------------------------------

const RF_SHARDS: usize = 16;
const RF_MAX_PER_SHARD: usize = 1024;

#[derive(Clone, Copy)]
struct FeedbackBucket {
    window_start: Instant,
    not_found: u32,
    auth_fail: u32,
    validation_err: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedbackTrigger {
    NotFoundBurst,
    AuthFailBurst,
    ValidationErrorExplore,
}
impl FeedbackTrigger {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotFoundBurst => "resp_404_scan",
            Self::AuthFailBurst => "resp_auth_bruteforce",
            Self::ValidationErrorExplore => "resp_4xx_explore",
        }
    }
}

type FeedbackMap = HashMap<(u64, IpKey, u64), FeedbackBucket>;

pub struct ResponseFeedbackTracker {
    shards: [Mutex<FeedbackMap>; RF_SHARDS],
    max_per_shard: usize,
}
impl Default for ResponseFeedbackTracker {
    fn default() -> Self {
        Self::with_capacity(RF_SHARDS * RF_MAX_PER_SHARD)
    }
}
impl ResponseFeedbackTracker {
    pub fn with_capacity(total_capacity: usize) -> Self {
        let per_shard = total_capacity
            .clamp(RF_SHARDS, 2_097_152)
            .div_ceil(RF_SHARDS);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            max_per_shard: per_shard,
        }
    }
    /// Records a 404 or 401/403 response (IP-only key) and returns `Some(trigger)` when threshold is reached.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &self,
        scope: TaintScope,
        route_hash: u64,
        ip: IpAddr,
        status: u16,
        window: Duration,
        not_found_threshold: u32,
        auth_fail_threshold: u32,
        now: Instant,
    ) -> Option<FeedbackTrigger> {
        self.observe_composite(
            scope,
            route_hash,
            Some(ip),
            0,
            false,
            status,
            window,
            not_found_threshold,
            auth_fail_threshold,
            now,
        )
    }

    /// Composite-key-aware response feedback observer (`ip`, `ip_ua`, `ip_header`, `cookie`) so shared NATs never cross-contaminate.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_composite(
        &self,
        scope: TaintScope,
        route_hash: u64,
        ip: Option<IpAddr>,
        disc: u64,
        cookie_only: bool,
        status: u16,
        window: Duration,
        not_found_threshold: u32,
        auth_fail_threshold: u32,
        now: Instant,
    ) -> Option<FeedbackTrigger> {
        self.observe_composite_ext(
            scope,
            route_hash,
            ip,
            disc,
            cookie_only,
            status,
            window,
            not_found_threshold,
            auth_fail_threshold,
            0,
            now,
        )
    }

    /// Extended response feedback observer including `400`/`422` parameter exploration detection.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_composite_ext(
        &self,
        scope: TaintScope,
        route_hash: u64,
        ip: Option<IpAddr>,
        disc: u64,
        cookie_only: bool,
        status: u16,
        window: Duration,
        not_found_threshold: u32,
        auth_fail_threshold: u32,
        validation_error_threshold: u32,
        now: Instant,
    ) -> Option<FeedbackTrigger> {
        let is_404 = status == 404 && not_found_threshold > 0;
        let is_auth = matches!(status, 401 | 403) && auth_fail_threshold > 0;
        let is_val_err = matches!(status, 400 | 422) && validation_error_threshold > 0;
        if !is_404 && !is_auth && !is_val_err {
            return None;
        }
        let ipk = if cookie_only && disc != 0 {
            IpKey::COOKIE_SENTINEL
        } else {
            canonical_taint_key(ip?)?
        };
        let rh = if scope == TaintScope::Route {
            route_hash
        } else {
            0
        };
        let key = (rh, ipk, disc);
        let idx = (TaintKey::from_parts(scope, rh, ipk, disc).mix() as usize) & (RF_SHARDS - 1);
        let mut map = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_per_shard && !map.contains_key(&key) {
            map.retain(|_, b| now.duration_since(b.window_start) < window);
            if map.len() >= self.max_per_shard
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        let b = map.entry(key).or_insert(FeedbackBucket {
            window_start: now,
            not_found: 0,
            auth_fail: 0,
            validation_err: 0,
        });
        if now.duration_since(b.window_start) >= window {
            b.window_start = now;
            b.not_found = 0;
            b.auth_fail = 0;
            b.validation_err = 0;
        }
        if is_404 {
            b.not_found = b.not_found.saturating_add(1);
            if b.not_found >= not_found_threshold {
                b.not_found = 0;
                return Some(FeedbackTrigger::NotFoundBurst);
            }
        } else if is_auth {
            b.auth_fail = b.auth_fail.saturating_add(1);
            if b.auth_fail >= auth_fail_threshold {
                b.auth_fail = 0;
                return Some(FeedbackTrigger::AuthFailBurst);
            }
        } else if is_val_err {
            b.validation_err = b.validation_err.saturating_add(1);
            if b.validation_err >= validation_error_threshold {
                b.validation_err = 0;
                return Some(FeedbackTrigger::ValidationErrorExplore);
            }
        }
        None
    }

    /// Clears accumulated 404/401/403 response-feedback buckets for `ip` (optionally scoped to `route_hash`).
    pub fn clear_ip(&self, ip: IpAddr, route_hash: Option<u64>) -> usize {
        let Some(ipk) = canonical_taint_key(ip) else {
            return 0;
        };
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            let before = map.len();
            map.retain(|&(rh, k, _), _| {
                !(k.matches_clear_target(ipk) && route_hash.is_none_or(|target| rh == target))
            });
            removed += before - map.len();
        }
        removed
    }

    /// Clears response-feedback buckets for a single composite/cookie actor (`disc`, optional `ip`/`route_hash`).
    pub fn clear_discriminator(
        &self,
        ip: Option<IpAddr>,
        disc: u64,
        route_hash: Option<u64>,
    ) -> usize {
        if disc == 0 {
            return 0;
        }
        let ipk = match ip {
            Some(addr) => match canonical_taint_key(addr) {
                Some(k) => Some(k),
                None => return 0,
            },
            None => None,
        };
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            let before = map.len();
            map.retain(|&(rh, k, d), _| {
                let ip_ok = ipk.is_none_or(|target| k.matches_clear_target(target));
                !(d == disc && ip_ok && route_hash.is_none_or(|target| rh == target))
            });
            removed += before - map.len();
        }
        removed
    }

    /// Clears all accumulated response-feedback buckets across all shards.
    pub fn clear_all(&self) -> usize {
        let mut removed = 0usize;
        for shard in &self.shards {
            let mut map = shard.lock().unwrap_or_else(|e| e.into_inner());
            removed += map.len();
            map.clear();
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_composite_clamps_extreme_ttl_without_instant_overflow() {
        let tt = TaintTable::new(64);
        let now = Instant::now();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let upd = tt.record_composite(
            Some(ip),
            0,
            false,
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            15,
            30,
            Duration::MAX,
            "test",
            now,
        );
        assert_eq!(upd.level, TaintLevel::Trapped);
        assert!(tt.lookup(ip, 0, TaintScope::Gateway, true, now).is_some());
    }

    #[test]
    fn shard_bloom_filter_scales_with_capacity_and_keeps_low_fp_rate_at_default_65536() {
        let tt = TaintTable::new(DEFAULT_TAINT_CAPACITY);
        assert!(
            tt.filters[0].count >= 256 && tt.filters[0].count.is_power_of_two(),
            "expected >= 256 words (>= 16 bits/entry) per shard at default 65536 capacity, got {}",
            tt.filters[0].count
        );
        let max_tt = TaintTable::new(MAX_TAINT_CAPACITY);
        assert!(max_tt.filters[0].count >= 4096 && max_tt.filters[0].count.is_power_of_two());

        let now = Instant::now();
        // Fill 1024 entries directly into shards to test real saturation at default capacity.
        for i in 0..DEFAULT_TAINT_CAPACITY as u32 {
            // Use routable non-reserved 198.18.0.0/15 + 198.51.x.x -> actually 11.x.y.z (public range).
            let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0001u32 + i));
            tt.record(
                ip,
                0,
                TaintScope::Gateway,
                10,
                TaintLevel::Suspicious,
                10,
                25,
                Duration::from_secs(600),
                "bench",
                now,
            );
        }
        let mut fps = 0usize;
        let probes = 4_000u32;
        for i in 0..probes {
            let key = TaintKey::Gateway {
                ip: IpKey::V4(0x0c00_0001u32 + i),
                disc: 0,
            };
            let h = key.mix();
            let idx = (h as usize) & (SHARDS - 1);
            if tt.filters[idx].might_contain(h) {
                fps += 1;
            }
        }
        // Previously FP rate was ~96.4% (3856/4000); with >= 16 bits/entry blocked Bloom it stays < 3%.
        assert!(
            fps < 150,
            "Bloom filter FP rate too high at default capacity: {fps}/{probes}"
        );
    }

    #[test]
    fn ipv6_taint_prefix_supports_per_host_128_and_custom_masks() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        // Default /64 collapses both hosts into the same prefix key.
        assert_eq!(
            IpKey::from_ip_with_v6_prefix(a, 64),
            IpKey::from_ip_with_v6_prefix(b, 64)
        );
        // /128 keeps distinct IPv6 hosts isolated.
        assert_ne!(
            IpKey::from_ip_with_v6_prefix(a, 128),
            IpKey::from_ip_with_v6_prefix(b, 128)
        );
        // /56 masks both to the same /56 network while differing from another /56.
        let c: IpAddr = "2001:db8:1:ff00::1".parse().unwrap();
        assert_eq!(
            IpKey::from_ip_with_v6_prefix(a, 56),
            IpKey::from_ip_with_v6_prefix(b, 56)
        );
        assert_ne!(
            IpKey::from_ip_with_v6_prefix(a, 56),
            IpKey::from_ip_with_v6_prefix(c, 56)
        );
    }
}
