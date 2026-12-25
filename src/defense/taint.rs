//! Dual-scope bounded sharded TTL taint table with lock-free per-shard atomic filters.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const SHARDS: usize = 64;
const FILTER_WORDS: usize = 4;
const XDP_BAN_COOLDOWN: Duration = Duration::from_secs(30);
pub const DEFAULT_TAINT_CAPACITY: usize = 65_536;
pub const MIN_TAINT_CAPACITY: usize = 16;
pub const MAX_TAINT_CAPACITY: usize = 1_048_576;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpKey {
    V4(u32),
    V6Prefix64(u64),
}
impl IpKey {
    #[inline]
    pub fn from_ip(ip: IpAddr) -> Self {
        match crate::identity::canonical_ip(ip) {
            IpAddr::V4(v) => Self::V4(u32::from(v)),
            IpAddr::V6(v) => Self::V6Prefix64((u128::from(v) >> 64) as u64),
        }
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
            (!bad).then(|| IpKey::V6Prefix64((u128::from(v) >> 64) as u64))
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
    Gateway(IpKey),
    Route { route_hash: u64, ip: IpKey },
}
impl TaintKey {
    #[inline]
    fn mix(self) -> u64 {
        let (rh, ip) = match self {
            Self::Gateway(ip) => (0u64, ip),
            Self::Route { route_hash, ip } => (route_hash, ip),
        };
        let mut z = match ip {
            IpKey::V4(v) => rh ^ u64::from(v).wrapping_mul(0x9e37_79b9_7f4a_7c15),
            IpKey::V6Prefix64(v) => rh ^ v.wrapping_mul(0x517c_c1b7_2722_0a95),
        };
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    #[inline]
    fn rh(self) -> Option<u64> {
        match self {
            Self::Gateway(_) => None,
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
    level: TaintLevel,
    score: u32,
    hits: u32,
    expires_at: Instant,
    last_seen: Instant,
    last_xdp_ban: Option<Instant>,
}

/// 16-byte Copy record returned by `lookup` (zero allocation, zero drop glue in `evaluate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaintRecord {
    pub level: TaintLevel,
    pub score: u32,
    pub hits: u32,
    pub source_scope: TaintScope,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaintUpdate {
    pub level: TaintLevel,
    pub score: u32,
    pub hits: u32,
    pub should_emit_xdp_ban: bool,
    pub evicted: Option<TaintScope>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaintStats {
    pub gateway_entries: usize,
    pub route_entries: usize,
    pub gateway_evictions: u64,
    pub route_evictions: u64,
    pub capacity: usize,
}

struct ShardFilter([AtomicU64; FILTER_WORDS]);
impl ShardFilter {
    fn new() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
    #[inline]
    fn wm(h: u64) -> (usize, u64) {
        let w = ((h >> 6) as usize) & (FILTER_WORDS - 1);
        let m = (1u64 << ((h >> 8) & 63)) | (1u64 << ((h >> 14) & 63));
        (w, m)
    }
    #[inline]
    fn might_contain(&self, h: u64) -> bool {
        let (w, m) = Self::wm(h);
        (self.0[w].load(Ordering::Acquire) & m) == m
    }
    #[inline]
    fn insert(&self, h: u64) {
        let (w, m) = Self::wm(h);
        self.0[w].fetch_or(m, Ordering::Release);
    }
    fn rebuild(&self, keys: impl Iterator<Item = TaintKey>) {
        let mut w = [0u64; FILTER_WORDS];
        for k in keys {
            let (i, m) = Self::wm(k.mix());
            w[i] |= m;
        }
        for (dst, v) in self.0.iter().zip(w) {
            dst.store(v, Ordering::Release);
        }
    }
}

struct Shard {
    entries: HashMap<TaintKey, TaintEntry>,
    route_counts: HashMap<u64, usize>,
    max_entries: usize,
    max_per_route: usize,
}
impl Shard {
    fn new(max: usize) -> Self {
        let m = max.max(1);
        Self {
            entries: HashMap::new(),
            route_counts: HashMap::new(),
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
    fn remove(&mut self, k: &TaintKey, cnt: &[AtomicUsize; 2], f: &ShardFilter) {
        if self.entries.remove(k).is_some() {
            Self::dec(&mut self.route_counts, *k, cnt);
            f.rebuild(self.entries.keys().copied());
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
            f.rebuild(self.entries.keys().copied());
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
        for only_rt in [k.rh(), None] {
            let is_full = |s: &Self| match only_rt {
                Some(rh) => s.route_counts.get(&rh).copied().unwrap_or(0) >= s.max_per_route,
                None => s.entries.len() >= s.max_entries,
            };
            if is_full(self) {
                self.prune(now, cnt, f);
                if is_full(self)
                    && let Some(sc) = self.evict(only_rt, cnt, f)
                {
                    ev[sc as usize].fetch_add(1, Ordering::Relaxed);
                    evicted = Some(sc);
                }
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
}
impl Default for TaintTable {
    fn default() -> Self {
        Self::new(DEFAULT_TAINT_CAPACITY)
    }
}

impl TaintTable {
    pub fn new(capacity: usize) -> Self {
        let per = capacity
            .clamp(MIN_TAINT_CAPACITY, MAX_TAINT_CAPACITY)
            .div_ceil(SHARDS)
            .max(1);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(Shard::new(per))),
            filters: std::array::from_fn(|_| ShardFilter::new()),
            capacity: per * SHARDS,
            entries: [AtomicUsize::new(0), AtomicUsize::new(0)],
            evictions: [AtomicU64::new(0), AtomicU64::new(0)],
        }
    }
    #[inline]
    pub fn is_empty_for(&self, scope: TaintScope, inh: bool) -> bool {
        let gw = self.entries[0].load(Ordering::Relaxed) == 0;
        let rt = self.entries[1].load(Ordering::Relaxed) == 0;
        if scope == TaintScope::Gateway {
            gw
        } else {
            rt && (!inh || gw)
        }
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
        if scope == TaintScope::Gateway {
            return self.lookup_one(TaintKey::Gateway(ipk), now);
        }
        let rt = (self.entries[1].load(Ordering::Relaxed) > 0)
            .then(|| {
                self.lookup_one(
                    TaintKey::Route {
                        route_hash: rh,
                        ip: ipk,
                    },
                    now,
                )
            })
            .flatten();
        if !inh || self.entries[0].load(Ordering::Relaxed) == 0 {
            return rt;
        }
        match (rt, self.lookup_one(TaintKey::Gateway(ipk), now)) {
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
        _reason: &str,
        now: Instant,
    ) -> TaintUpdate {
        let (Some(ipk), false) = (canonical_taint_key(ip), ttl.is_zero()) else {
            return TaintUpdate::default();
        };
        let key = match scope {
            TaintScope::Gateway => TaintKey::Gateway(ipk),
            TaintScope::Route => TaintKey::Route {
                route_hash: rh,
                ip: ipk,
            },
        };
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
                level: TaintLevel::None,
                score: 0,
                hits: 0,
                expires_at: exp,
                last_seen: now,
                last_xdp_ban: None,
            }
        });
        e.score = e.score.saturating_add(add).min(100_000);
        e.hits = e.hits.saturating_add(1);
        e.last_seen = now;
        e.expires_at = e.expires_at.max(exp);
        let comp = if ban > 0 && e.score >= ban {
            TaintLevel::Banned
        } else if trap > 0 && e.score >= trap {
            TaintLevel::Trapped
        } else if e.score > 0 {
            TaintLevel::Suspicious
        } else {
            TaintLevel::None
        };
        e.level = e.level.max(min_lvl).max(comp);
        let cooled = e
            .last_xdp_ban
            .is_none_or(|l| now.duration_since(l) >= XDP_BAN_COOLDOWN);
        let emit = e.level == TaintLevel::Banned && cooled;
        if emit {
            e.last_xdp_ban = Some(now);
        }
        TaintUpdate {
            level: e.level,
            score: e.score,
            hits: e.hits,
            should_emit_xdp_ban: emit,
            evicted,
        }
    }
}
