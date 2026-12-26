pub mod rls;

use crate::script::RequestData;
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeSet, HashMap, hash_map::RandomState},
    hash::{BuildHasher, BuildHasherDefault, Hash, Hasher},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FailureMode {
    Open,
    Closed,
    #[default]
    Local,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ExternalRateLimit {
    pub endpoint: String,
    pub domain: String,
    pub timeout: Duration,
    pub failure: FailureMode,
    pub key: Key,
    pub descriptor_key: String,
    pub headers_passthrough: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

impl ExternalRateLimit {
    pub fn parse_args(args: &[&str]) -> Result<Self> {
        Self::parse_args_with_base(args, None)
    }

    pub fn parse_args_with_base(args: &[&str], base: Option<&std::path::Path>) -> Result<Self> {
        ensure!(
            args.len() >= 2,
            "external rate limit expects ENDPOINT[,ENDPOINT...] domain=NAME [timeout=50ms] [failure=open|closed|local] [key=...] [descriptor=...] [headers=on|off] [ca_file=PATH]"
        );
        let endpoint = args[0].to_owned();
        let mut domain = String::new();
        let mut timeout = Duration::from_millis(50);
        let mut failure = FailureMode::Local;
        let mut key = Key::Ip;
        let mut descriptor_key: Option<String> = None;
        let mut headers_passthrough = true;
        let mut ca_pem: Option<String> = None;
        for arg in &args[1..] {
            if let Some(v) = arg.strip_prefix("domain=") {
                domain = v.to_owned();
            } else if let Some(v) = arg.strip_prefix("timeout=") {
                timeout = crate::config::duration(v)?;
            } else if let Some(v) = arg.strip_prefix("failure=") {
                failure = match v {
                    "open" => FailureMode::Open,
                    "closed" => FailureMode::Closed,
                    "local" => FailureMode::Local,
                    _ => bail!("failure mode expects open, closed or local"),
                };
            } else if let Some(v) = arg.strip_prefix("key=") {
                key = Key::parse(v)?;
            } else if let Some(v) = arg.strip_prefix("descriptor=") {
                descriptor_key = Some(v.to_owned());
            } else if let Some(v) = arg.strip_prefix("headers=") {
                headers_passthrough = match v {
                    "on" | "true" => true,
                    "off" | "false" => false,
                    _ => bail!("headers expects on or off"),
                };
            } else if let Some(v) = arg.strip_prefix("ca_file=") {
                let Some(dir) = base else {
                    bail!(
                        "ca_file is only supported in standalone configuration; use RoutePolicy caSecret in Kubernetes"
                    );
                };
                let bytes = crate::controls::read_bounded(&dir.join(v), 1024 * 1024)?;
                let pem = String::from_utf8(bytes).map_err(|_| {
                    anyhow::anyhow!("external rate-limit CA file must be UTF-8 PEM")
                })?;
                ca_pem = Some(pem);
            } else {
                bail!("unknown external rate-limit option {arg}");
            }
        }
        let descriptor_key = descriptor_key.unwrap_or_else(|| key.default_descriptor_key());
        let policy = Self {
            endpoint,
            domain,
            timeout,
            failure,
            key,
            descriptor_key,
            headers_passthrough,
            ca_pem,
        };
        policy.validate()?;
        Ok(policy)
    }

    fn parse_endpoint_urls(&self) -> Result<Vec<(&str, url::Url)>> {
        self.endpoint
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let parsed = url::Url::parse(raw).map_err(|e| {
                    anyhow::anyhow!("invalid external rate-limit endpoint `{raw}`: {e}")
                })?;
                Ok((raw, parsed))
            })
            .collect()
    }

    pub fn endpoints(&self) -> Result<Vec<http::Uri>> {
        let raw_list = self.parse_endpoint_urls()?;
        ensure!(
            !raw_list.is_empty() && raw_list.len() <= 16,
            "external rate-limit requires 1..=16 endpoints"
        );
        let mut out = Vec::with_capacity(raw_list.len());
        let mut expected_scheme: Option<&str> = None;
        for (raw, parsed_url) in raw_list {
            ensure!(
                matches!(parsed_url.scheme(), "http" | "https")
                    && parsed_url.host_str().is_some()
                    && parsed_url.username().is_empty()
                    && parsed_url.password().is_none()
                    && parsed_url.fragment().is_none()
                    && parsed_url.query().is_none(),
                "external rate-limit endpoint must be an http(s)://host[:port] URL without credentials, query or fragment"
            );
            let uri: http::Uri = raw
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid external rate-limit URI `{raw}`: {e}"))?;
            let scheme: &'static str = match uri.scheme_str() {
                Some("http") => "http",
                Some("https") => "https",
                _ => bail!("external rate-limit endpoint must use http:// or https://"),
            };
            if let Some(prev) = expected_scheme {
                ensure!(
                    prev == scheme,
                    "all external rate-limit endpoints must use the same scheme"
                );
            } else {
                expected_scheme = Some(scheme);
            }
            out.push(uri);
        }
        Ok(out)
    }

    /// Rejects raw IP addresses and localhost/cloud-metadata hostnames when
    /// `ExternalRateLimit` is supplied by untrusted Kubernetes tenants (Ingress
    /// annotations or RoutePolicy CRDs), preventing SSRF against loopback,
    /// link-local IMDS, or arbitrary internal pod/node IPs.
    pub fn validate_kubernetes(&self) -> Result<()> {
        for (_, parsed_url) in self.parse_endpoint_urls()? {
            match parsed_url.host() {
                Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => {
                    bail!(
                        "external rate-limit endpoint in Kubernetes must use a DNS Service hostname, not a literal IP address"
                    );
                }
                Some(url::Host::Domain(domain)) => {
                    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
                    let labels: Vec<&str> = lower.split('.').collect();
                    // Reject single-label hostnames (expanded via controller pod's own search
                    // domain) and Kubernetes pod DNS records (`<ip-dashed>.<ns>.pod[.cluster.local]`).
                    ensure!(
                        labels.len() >= 2 && !labels.contains(&"pod"),
                        "external rate-limit endpoint hostname `{domain}` must be a qualified Service DNS name in Kubernetes"
                    );
                    let is_kube_system_svc = labels
                        .iter()
                        .position(|&l| l == "svc")
                        .is_some_and(|pos| pos == 2 && labels[1] == "kube-system")
                        || (labels.len() == 2 && labels[1] == "kube-system");
                    let is_k8s_apiserver = lower == "kubernetes.default"
                        || lower == "kubernetes.default.svc"
                        || lower.starts_with("kubernetes.default.svc.");
                    ensure!(
                        lower != "localhost"
                            && !lower.ends_with(".localhost")
                            && lower != "metadata"
                            && lower != "metadata.goog"
                            && lower != "metadata.google.internal"
                            && lower != "instance-data"
                            && !is_kube_system_svc
                            && !is_k8s_apiserver,
                        "external rate-limit endpoint hostname `{domain}` is forbidden in Kubernetes"
                    );
                }
                None => bail!("external rate-limit endpoint missing host"),
            }
        }
        Ok(())
    }

    /// Enforces strict same-namespace Kubernetes Service DNS isolation so a tenant in
    /// namespace `ns` cannot target another namespace's Service or an arbitrary external
    /// domain (which could resolve to internal ClusterIPs/pods) in multi-tenant mode.
    pub fn validate_kubernetes_namespace(&self, ns: &str) -> Result<()> {
        self.validate_kubernetes()?;
        for (_, parsed_url) in self.parse_endpoint_urls()? {
            let Some(url::Host::Domain(domain)) = parsed_url.host() else {
                bail!("external rate-limit endpoint must use a DNS Service hostname");
            };
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            let labels: Vec<&str> = lower.split('.').collect();
            let same_ns_svc = (labels.len() == 2 && labels[1] == ns)
                || (labels.len() >= 3 && labels[1] == ns && labels[2] == "svc");
            ensure!(
                same_ns_svc,
                "external rate-limit endpoint `{domain}` must target a Kubernetes Service in namespace `{ns}`"
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        let uris = self.endpoints()?;
        let is_https = uris
            .first()
            .is_some_and(|u| u.scheme_str() == Some("https"));
        if let Some(pem) = &self.ca_pem {
            ensure!(
                is_https,
                "external rate-limit CA certificate requires an https:// endpoint"
            );
            let certs = openssl::x509::X509::stack_from_pem(pem.as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid external rate-limit CA PEM: {e}"))?;
            ensure!(
                !certs.is_empty(),
                "external rate-limit CA bundle contains no certificates"
            );
        }
        ensure!(
            !self.domain.is_empty() && self.domain.len() <= 128,
            "external rate-limit domain must be 1..=128 bytes"
        );
        ensure!(
            !self.descriptor_key.is_empty() && self.descriptor_key.len() <= 128,
            "external rate-limit descriptor_key must be 1..=128 bytes"
        );
        ensure!(
            self.timeout >= Duration::from_millis(5) && self.timeout <= Duration::from_secs(5),
            "external rate-limit timeout must be 5ms..=5s"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Policy {
    pub rate: Option<Rate>,
    pub concurrency: Option<Concurrency>,
    #[serde(default)]
    pub external_rate: Option<ExternalRateLimit>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Rate {
    pub per_second: u32,
    pub burst: u32,
    pub key: Key,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Concurrency {
    pub limit: u32,
    pub key: Key,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Key {
    Route,
    Ip,
    Header(String),
    Cookie(String),
    Claim(String),
}

impl Key {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "route" => Ok(Self::Route),
            "ip" => Ok(Self::Ip),
            _ => {
                let (kind, value) = value.split_once(':').ok_or_else(|| {
                    anyhow::anyhow!("key expects route, ip, header:NAME, cookie:NAME or jwt:CLAIM")
                })?;
                ensure!(!value.is_empty() && value.len() <= 128, "invalid key name");
                Ok(match kind {
                    "header" => {
                        http::header::HeaderName::from_bytes(value.as_bytes())?;
                        Self::Header(value.to_ascii_lowercase())
                    }
                    "cookie" => Self::Cookie(value.into()),
                    "jwt" => Self::Claim(value.into()),
                    _ => bail!("unsupported key kind {kind}"),
                })
            }
        }
    }
    pub fn default_descriptor_key(&self) -> String {
        match self {
            Self::Route => "route_key".into(),
            Self::Ip => "remote_address".into(),
            Self::Header(name) => format!("header_{}", name.replace('-', "_")),
            Self::Cookie(name) => format!("cookie_{name}"),
            Self::Claim(name) => format!("jwt_{name}"),
        }
    }
    pub fn value(
        &self,
        request: &RequestData,
        claims: &std::collections::BTreeMap<String, String>,
    ) -> String {
        self.value_ref(request, claims).into_owned()
    }
    pub(crate) fn value_ref<'a>(
        &self,
        request: &'a RequestData,
        claims: &'a std::collections::BTreeMap<String, String>,
    ) -> Cow<'a, str> {
        match self {
            Self::Route => Cow::Borrowed(""),
            Self::Ip => Cow::Borrowed(&request.remote_addr),
            Self::Header(name) => Cow::Borrowed(request.headers.get(name).unwrap_or("")),
            Self::Claim(name) => Cow::Borrowed(claims.get(name).map_or("", String::as_str)),
            Self::Cookie(name) => Cow::Borrowed(request.headers.cookie(name).unwrap_or("")),
        }
    }
}
impl Policy {
    pub fn phase(&self, before_auth: bool) -> Self {
        let before = |key: &Key| matches!(key, Key::Ip | Key::Route);
        Self {
            rate: self.rate.clone().filter(|r| before(&r.key) == before_auth),
            concurrency: self
                .concurrency
                .clone()
                .filter(|c| before(&c.key) == before_auth),
            external_rate: self
                .external_rate
                .clone()
                .filter(|r| before(&r.key) == before_auth),
        }
    }
    pub fn local_only(&self) -> Self {
        Self {
            rate: self.rate.clone(),
            concurrency: self.concurrency.clone(),
            external_rate: None,
        }
    }
    pub fn concurrency_only(&self) -> Self {
        Self {
            rate: None,
            concurrency: self.concurrency.clone(),
            external_rate: None,
        }
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(r) = &self.rate {
            ensure!(
                (1..=1_000_000).contains(&r.per_second) && (1..=1_000_000).contains(&r.burst),
                "rate and burst must be 1..1000000"
            );
        }
        if let Some(c) = &self.concurrency {
            ensure!(
                (1..=1_000_000).contains(&c.limit),
                "concurrency must be 1..1000000"
            );
        }
        if let Some(ext) = &self.external_rate {
            ext.validate()?;
        }
        Ok(())
    }
}

type BucketKey = (u64, u64);

#[derive(Default)]
struct BucketKeyHasher(u64);
impl Hasher for BucketKeyHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x1000_0000_01b3) ^ u64::from(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 ^= i;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type BucketMap = HashMap<BucketKey, Bucket, BuildHasherDefault<BucketKeyHasher>>;

fn hash_bucket_key(route: &str, kind: u8, policy: &Policy, value: &str) -> BucketKey {
    static STATES: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (s1, s2) = STATES.get_or_init(|| (RandomState::new(), RandomState::new()));
    fn feed<H: Hasher>(h: &mut H, route: &str, kind: u8, policy: &Policy, value: &str) {
        route.hash(h);
        0u8.hash(h);
        kind.hash(h);
        // Key concurrency buckets (kind=1) strictly by concurrency policy and rate
        // buckets (kind=2) strictly by rate policy so RLS FailureMode::Local fallback
        // never splits concurrency tracking across two buckets.
        if kind == 2
            && let Some(r) = &policy.rate
        {
            1u8.hash(h);
            r.per_second.hash(h);
            r.burst.hash(h);
            hash_selector(&r.key, h);
        } else {
            0u8.hash(h);
        }
        if kind == 1
            && let Some(c) = &policy.concurrency
        {
            1u8.hash(h);
            c.limit.hash(h);
            hash_selector(&c.key, h);
        } else {
            0u8.hash(h);
        }
        0u8.hash(h);
        value.hash(h);
    }
    fn hash_selector<H: Hasher>(key: &Key, h: &mut H) {
        match key {
            Key::Route => 0u8.hash(h),
            Key::Ip => 1u8.hash(h),
            Key::Header(n) => {
                2u8.hash(h);
                n.hash(h);
            }
            Key::Cookie(n) => {
                3u8.hash(h);
                n.hash(h);
            }
            Key::Claim(n) => {
                4u8.hash(h);
                n.hash(h);
            }
        }
    }
    let mut h1 = s1.build_hasher();
    feed(&mut h1, route, kind, policy, value);
    let mut h2 = s2.build_hasher();
    feed(&mut h2, route, kind, policy, value);
    (h1.finish(), h2.finish())
}

const IDLE_BUCKET_MAX_TTL: Duration = Duration::from_secs(60);
const TOKEN_SCALE: u64 = 1_000_000_000;
const IDLE_BUCKET_MAX_TTL_NS: u64 = 60_000_000_000;

#[inline]
fn rate_evict_at(now: Instant, tokens_nano: u64, per_second: u32, burst: u32) -> Instant {
    let burst_nano = u64::from(burst).saturating_mul(TOKEN_SCALE);
    let deficit_nano = burst_nano.saturating_sub(tokens_nano);
    if deficit_nano == 0 {
        return now;
    }
    if per_second == 0 {
        return now + IDLE_BUCKET_MAX_TTL;
    }
    // Fast multiply-compare avoids integer division whenever capped at the 60s max TTL.
    let max_deficit_nano = u64::from(per_second).saturating_mul(IDLE_BUCKET_MAX_TTL_NS);
    if deficit_nano >= max_deficit_nano {
        return now + IDLE_BUCKET_MAX_TTL;
    }
    let refill_ns = deficit_nano.div_ceil(u64::from(per_second));
    now + Duration::from_nanos(refill_ns)
}

#[derive(Default)]
struct Table {
    buckets: BucketMap,
    // Ordered idle-bucket eviction index: only buckets with `active == 0` live here,
    // keyed by `(idle_evict_at, seq, key)` so full-refilled / expired buckets evict first.
    idle: BTreeSet<(Instant, u64, BucketKey)>,
    next_seq: u64,
}
impl Table {
    fn evict_expired(&mut self, now: Instant) -> usize {
        let mut removed = 0;
        while let Some(&(hint_evict_at, seq, key)) = self.idle.first() {
            if hint_evict_at > now {
                break;
            }
            self.idle.remove(&(hint_evict_at, seq, key));
            if let Some(bucket) = self.buckets.get_mut(&key)
                && bucket.active == 0
                && bucket.seq == seq
            {
                if bucket.evict_at <= now {
                    self.buckets.remove(&key);
                    removed += 1;
                } else {
                    // Bucket was touched while idle without retracking; re-insert lazily
                    // at its true future `evict_at` (which is strictly > `now`).
                    let next_at = bucket.evict_at;
                    bucket.idle_evict_at = next_at;
                    bucket.idle_touched = now;
                    self.idle.insert((next_at, seq, key));
                }
            }
        }
        removed
    }
}

const SHARDS: usize = 64;

#[repr(align(64))]
#[derive(Default)]
struct Shard(Mutex<Table>);

#[inline]
fn shard_idx(key: BucketKey) -> usize {
    (key.0 as usize) & (SHARDS - 1)
}

pub struct Limiter {
    capacity: AtomicUsize,
    total: AtomicUsize,
    shards: [Shard; SHARDS],
}
struct Bucket {
    tokens_nano: u64,
    active: u32,
    touched: Instant,
    idle_touched: Instant,
    evict_at: Instant,
    idle_evict_at: Instant,
    seq: u64,
}
pub struct Permit {
    limiter: Arc<Limiter>,
    key: BucketKey,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut table = self.limiter.shards[shard_idx(self.key)]
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let Table {
            buckets,
            idle,
            next_seq,
        } = &mut *table;
        if let Some(bucket) = buckets.get_mut(&self.key) {
            bucket.active = bucket.active.saturating_sub(1);
            bucket.touched = now;
            if bucket.active == 0 {
                let seq = *next_seq;
                *next_seq = seq.wrapping_add(1);
                // Idle concurrency buckets carry zero state once `active == 0`, so they are
                // immediately eligible for eviction under capacity pressure.
                bucket.evict_at = now;
                bucket.idle_evict_at = now;
                bucket.idle_touched = now;
                bucket.seq = seq;
                idle.insert((now, seq, self.key));
            }
        }
    }
}

impl Default for Limiter {
    fn default() -> Self {
        Self {
            capacity: AtomicUsize::new(16384),
            total: AtomicUsize::new(0),
            shards: std::array::from_fn(|_| Shard::default()),
        }
    }
}

struct Reservation<'a> {
    total: &'a AtomicUsize,
    remaining: usize,
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.remaining > 0 {
            self.total.fetch_sub(self.remaining, Ordering::AcqRel);
        }
    }
}

enum ShardLock<'a> {
    One(MutexGuard<'a, Table>),
    Two {
        low_idx: usize,
        low: MutexGuard<'a, Table>,
        high: MutexGuard<'a, Table>,
    },
}
impl<'a> ShardLock<'a> {
    fn lock(shards: &'a [Shard; SHARDS], a: Option<BucketKey>, b: Option<BucketKey>) -> Self {
        match (a.map(shard_idx), b.map(shard_idx)) {
            (Some(i), Some(j)) if i != j => {
                let (lo, hi) = if i < j { (i, j) } else { (j, i) };
                let g_lo = shards[lo].0.lock().unwrap_or_else(|e| e.into_inner());
                let g_hi = shards[hi].0.lock().unwrap_or_else(|e| e.into_inner());
                Self::Two {
                    low_idx: lo,
                    low: g_lo,
                    high: g_hi,
                }
            }
            (Some(i), _) | (None, Some(i)) => {
                Self::One(shards[i].0.lock().unwrap_or_else(|e| e.into_inner()))
            }
            (None, None) => unreachable!(),
        }
    }
    #[inline]
    fn contains(&self, key: BucketKey) -> bool {
        let idx = shard_idx(key);
        match self {
            Self::One(g) => g.buckets.contains_key(&key),
            Self::Two { low_idx, low, high } => {
                if idx == *low_idx {
                    low.buckets.contains_key(&key)
                } else {
                    high.buckets.contains_key(&key)
                }
            }
        }
    }
    #[inline]
    fn table_mut(&mut self, key: BucketKey) -> &mut Table {
        let idx = shard_idx(key);
        match self {
            Self::One(g) => g,
            Self::Two { low_idx, low, high } => {
                if idx == *low_idx {
                    low
                } else {
                    high
                }
            }
        }
    }
    fn evict_locked(&mut self, now: Instant) -> usize {
        match self {
            Self::One(g) => g.evict_expired(now),
            Self::Two { low, high, .. } => low.evict_expired(now) + high.evict_expired(now),
        }
    }
}

impl Limiter {
    pub(crate) fn observation(&self) -> (usize, usize) {
        (
            self.total.load(Ordering::Acquire),
            self.capacity.load(Ordering::Relaxed),
        )
    }
    pub fn set_capacity(&self, value: usize) {
        self.capacity.store(value, Ordering::Relaxed);
    }
    fn try_reserve_slots(&self, needed: usize, capacity: usize) -> bool {
        if needed == 0 {
            return true;
        }
        let mut cur = self.total.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(needed) > capacity {
                return false;
            }
            match self.total.compare_exchange_weak(
                cur,
                cur + needed,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }
    pub fn acquire(
        self: &Arc<Self>,
        route: &str,
        policy: &Policy,
        request: &RequestData,
        claims: &std::collections::BTreeMap<String, String>,
    ) -> std::result::Result<Option<Permit>, u16> {
        if policy.rate.is_none() && policy.concurrency.is_none() {
            return Ok(None);
        }
        let capacity = self.capacity.load(Ordering::Relaxed);
        let conc_id = policy
            .concurrency
            .as_ref()
            .map(|c| hash_bucket_key(route, 1, policy, &c.key.value_ref(request, claims)));
        let rate_id = policy
            .rate
            .as_ref()
            .map(|r| hash_bucket_key(route, 2, policy, &r.key.value_ref(request, claims)));
        let mut guards = ShardLock::lock(&self.shards, conc_id, rate_id);
        let mut now = Instant::now();
        let needed_for = |g: &ShardLock<'_>| {
            usize::from(conc_id.is_some_and(|id| !g.contains(id)))
                + usize::from(rate_id.is_some_and(|id| Some(id) != conc_id && !g.contains(id)))
        };
        let max_needed =
            usize::from(conc_id.is_some()) + usize::from(rate_id.is_some() && rate_id != conc_id);
        let mut needed = needed_for(&guards);
        if needed > 0 && !self.try_reserve_slots(needed, capacity) {
            let freed = guards.evict_locked(now);
            if freed > 0 {
                self.total.fetch_sub(freed, Ordering::AcqRel);
                // Recompute needed slots because evict_locked may have evicted conc_id/rate_id.
                needed = needed_for(&guards);
            }
            if !self.try_reserve_slots(needed, capacity) {
                // Drop held shard locks before sweeping other shards one-by-one to prevent
                // AB-BA deadlocks under concurrent capacity saturation.
                drop(guards);
                for idx in 0..SHARDS {
                    let removed = self.shards[idx]
                        .0
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .evict_expired(now);
                    if removed > 0 {
                        self.total.fetch_sub(removed, Ordering::AcqRel);
                        // Use `max_needed` as the early-break threshold so evicting our own
                        // idle `conc_id`/`rate_id` during the sweep never causes premature stop
                        // and a false 503 while other shards still hold expired buckets.
                        if self.total.load(Ordering::Acquire) + max_needed <= capacity {
                            break;
                        }
                    }
                }
                guards = ShardLock::lock(&self.shards, conc_id, rate_id);
                // Refresh `now` after re-acquiring shard locks so concurrent mutations during
                // the cross-shard sweep can never be rewound backwards in time.
                now = Instant::now();
                needed = needed_for(&guards);
                if needed > 0 && !self.try_reserve_slots(needed, capacity) {
                    return Err(503);
                }
            }
        }
        let mut reserved = Reservation {
            total: &self.total,
            remaining: needed,
        };
        if let (Some(c), Some(id)) = (&policy.concurrency, conc_id)
            && guards
                .table_mut(id)
                .buckets
                .get(&id)
                .is_some_and(|b| b.active >= c.limit)
        {
            return Err(503);
        }
        if let (Some(r), Some(id)) = (&policy.rate, rate_id) {
            let burst_nano = u64::from(r.burst).saturating_mul(TOKEN_SCALE);
            let Table {
                buckets,
                idle,
                next_seq,
            } = guards.table_mut(id);
            let (bucket, existed, old) = match buckets.entry(id) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let b = entry.into_mut();
                    let old = (b.active == 0).then_some((b.idle_evict_at, b.seq));
                    (b, true, old)
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    reserved.remaining -= 1;
                    let b = entry.insert(Bucket {
                        tokens_nano: burst_nano,
                        active: 0,
                        touched: now,
                        idle_touched: now,
                        evict_at: now,
                        idle_evict_at: now,
                        seq: 0,
                    });
                    (b, false, None)
                }
            };
            let now = now.max(bucket.touched);
            let elapsed_ns = now.duration_since(bucket.touched).as_nanos();
            let refill_nano = elapsed_ns
                .saturating_mul(u128::from(r.per_second))
                .min(u128::from(burst_nano)) as u64;
            bucket.tokens_nano = bucket
                .tokens_nano
                .saturating_add(refill_nano)
                .min(burst_nano);
            let should_retrack = bucket.active == 0
                && (!existed || now.duration_since(bucket.idle_touched) >= Duration::from_secs(1));
            let active_zero = bucket.active == 0;
            let retrack = |b: &mut Bucket,
                           idle: &mut BTreeSet<(Instant, u64, BucketKey)>,
                           next_seq: &mut u64| {
                if let Some((prev_at, prev_seq)) = old {
                    idle.remove(&(prev_at, prev_seq, id));
                }
                let seq = *next_seq;
                *next_seq = seq.wrapping_add(1);
                let evict_at = b.evict_at;
                idle.insert((evict_at, seq, id));
                b.idle_evict_at = evict_at;
                b.idle_touched = now;
                b.seq = seq;
            };
            if bucket.tokens_nano < TOKEN_SCALE {
                bucket.touched = now;
                bucket.evict_at = rate_evict_at(now, bucket.tokens_nano, r.per_second, r.burst);
                if !existed || should_retrack {
                    retrack(bucket, idle, next_seq);
                }
                return Err(429);
            }
            bucket.tokens_nano -= TOKEN_SCALE;
            bucket.touched = now;
            bucket.evict_at = rate_evict_at(now, bucket.tokens_nano, r.per_second, r.burst);
            if active_zero && should_retrack {
                retrack(bucket, idle, next_seq);
            }
        }
        Ok(conc_id.map(|key| {
            let Table { buckets, idle, .. } = guards.table_mut(key);
            let bucket = match buckets.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    let b = entry.into_mut();
                    if b.active == 0 {
                        idle.remove(&(b.idle_evict_at, b.seq, key));
                    }
                    b
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    reserved.remaining -= 1;
                    entry.insert(Bucket {
                        tokens_nano: 0,
                        active: 0,
                        touched: now,
                        idle_touched: now,
                        evict_at: now,
                        idle_evict_at: now,
                        seq: 0,
                    })
                }
            };
            let now = now.max(bucket.touched);
            bucket.active += 1;
            bucket.touched = now;
            Permit {
                limiter: self.clone(),
                key,
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn req_ip(ip: impl Into<String>) -> RequestData {
        RequestData {
            remote_addr: ip.into(),
            ..Default::default()
        }
    }

    #[test]
    fn evicts_full_refilled_rate_buckets_under_capacity_pressure_without_503() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(32);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 200,
                burst: 10,
                key: Key::Ip,
            }),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        // Saturate capacity with 32 distinct IPs (1 token consumed each -> refills to burst in 5ms).
        for i in 0..32 {
            assert!(
                limiter
                    .acquire("r1", &policy, &req_ip(format!("10.1.0.{i}")), &claims)
                    .is_ok()
            );
        }
        assert_eq!(limiter.observation(), (32, 32));

        // Wait 25ms (well below the 60s max idle TTL, long enough for 1 token to refill at 200 rps).
        std::thread::sleep(Duration::from_millis(25));

        // New unique clients must evict the full-refilled idle buckets instead of returning 503.
        for i in 32..64 {
            assert_eq!(
                limiter
                    .acquire("r1", &policy, &req_ip(format!("10.1.0.{i}")), &claims)
                    .err(),
                None,
                "new IP {i} should evict refilled bucket rather than failing closed with 503"
            );
        }
        assert!(limiter.observation().0 <= 32);
    }

    #[test]
    fn unrefilled_rate_limited_bucket_is_not_evicted_early_under_pressure() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(2);
        let slow_policy = Policy {
            rate: Some(Rate {
                per_second: 1,
                burst: 1,
                key: Key::Ip,
            }),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let abuser = req_ip("198.51.100.1");
        let peer2 = req_ip("198.51.100.2");
        let peer3 = req_ip("198.51.100.3");
        assert!(
            limiter
                .acquire("r1", &slow_policy, &abuser, &claims)
                .is_ok()
        );
        assert!(limiter.acquire("r1", &slow_policy, &peer2, &claims).is_ok());
        // Neither bucket has refilled (needs 1s), so capacity pressure returns 503 and preserves state.
        assert_eq!(
            limiter.acquire("r1", &slow_policy, &peer3, &claims).err(),
            Some(503)
        );
        assert_eq!(
            limiter.acquire("r1", &slow_policy, &abuser, &claims).err(),
            Some(429)
        );
    }

    #[test]
    fn idle_concurrency_buckets_evict_under_pressure_while_active_stay_pinned() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(2);
        let policy = Policy {
            rate: None,
            concurrency: Some(Concurrency {
                limit: 1,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let p1 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.1"), &claims)
            .unwrap();
        let p2 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.2"), &claims)
            .unwrap();
        // Both active -> 3rd IP must fail 503.
        assert_eq!(
            limiter
                .acquire("r1", &policy, &req_ip("10.2.0.3"), &claims)
                .err(),
            Some(503)
        );
        // Drop p2 -> its idle concurrency bucket carries zero state and is immediately evictable.
        drop(p2);
        let p3 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.3"), &claims)
            .unwrap();
        // Active p1 must still enforce its concurrency limit of 1.
        assert_eq!(
            limiter
                .acquire("r1", &policy, &req_ip("10.2.0.1"), &claims)
                .err(),
            Some(503)
        );
        drop((p1, p3));
    }

    #[test]
    fn cross_shard_sweep_does_not_false_503_when_evicting_own_idle_concurrency_bucket() {
        // Regression for Z3 CE-PROXY-5: when `conc_id` exists (idle, expired) and `rate_id`
        // does not exist (`needed = 1`), evicting `conc_id` during the cross-shard sweep
        // raises post-sweep `needed` to 2; early-breaking at `total + 1 <= cap` previously
        // left other shards' expired buckets un-swept and returned false 503.
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(4);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 1000,
                burst: 10,
                key: Key::Ip,
            }),
            concurrency: Some(Concurrency {
                limit: 2,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let conc_only = policy.concurrency_only();
        let claims = BTreeMap::new();
        // Create 4 idle (immediately expired) concurrency buckets filling capacity = 4.
        let p0 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.1"), &claims)
            .unwrap();
        let p1 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.2"), &claims)
            .unwrap();
        let p2 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.3"), &claims)
            .unwrap();
        let p3 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.4"), &claims)
            .unwrap();
        drop((p0, p1, p2, p3));
        assert_eq!(limiter.observation(), (4, 4));
        // Now acquire BOTH conc+rate for 10.9.0.1 (whose conc_id already exists and is expired!).
        // Must sweep enough idle buckets across shards to fit both conc_id and rate_id (no 503).
        let permit = limiter
            .acquire("r1", &policy, &req_ip("10.9.0.1"), &claims)
            .expect("sweep must reclaim enough expired buckets for both conc and rate");
        assert!(limiter.observation().0 <= 4);
        drop(permit);
    }

    #[test]
    fn prop_rate_evict_at_monotonicity_and_zero_state_loss_and_capacity_conservation() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        #[derive(Clone, Debug)]
        struct Step {
            dt_ms: u64,
            request: bool,
        }
        impl Shrink for Step {}

        #[derive(Clone, Debug)]
        struct RateTrace {
            per_second: u32,
            burst: u32,
            steps: Vec<Step>,
        }
        impl Shrink for RateTrace {
            fn shrink(&self) -> Vec<Self> {
                self.steps
                    .shrink()
                    .into_iter()
                    .map(|steps| Self {
                        steps,
                        ..self.clone()
                    })
                    .collect()
            }
        }

        // Formal state-machine check of exact token-bucket arithmetic & rate_evict_at invariants
        // under arbitrary bursts and virtual clock steps.
        forall(
            "traffic_rate_evict_monotonicity_and_conservation",
            cases(512),
            |rng: &mut Rng| {
                let per_second = rng.range_u64(1, 10_000) as u32;
                let burst = rng.range_u64(1, 500) as u32;
                let n = rng.range_usize(1, 40);
                let steps = (0..n)
                    .map(|_| Step {
                        dt_ms: if rng.chance(1, 3) {
                            0
                        } else {
                            rng.range_u64(1, 2500)
                        },
                        request: rng.chance(4, 5),
                    })
                    .collect();
                RateTrace {
                    per_second,
                    burst,
                    steps,
                }
            },
            |trace| {
                let origin = Instant::now();
                let burst_nano = u64::from(trace.burst).saturating_mul(TOKEN_SCALE);
                let mut now = origin;
                let mut tokens_nano = burst_nano;
                let mut touched = origin;
                let mut evict_at =
                    rate_evict_at(origin, tokens_nano, trace.per_second, trace.burst);
                let mut idle_evict_at = evict_at;
                let mut idle_touched = origin;

                for step in &trace.steps {
                    now += Duration::from_millis(step.dt_ms);
                    // Simulate lazy eviction check at `now`:
                    if idle_evict_at <= now {
                        if evict_at <= now {
                            // Verify exact zero semantic state loss: if not capped by 60s max TTL,
                            // bucket must be 100% full-refilled (exact integer equality).
                            let refill = now
                                .duration_since(touched)
                                .as_nanos()
                                .saturating_mul(u128::from(trace.per_second))
                                .min(u128::from(burst_nano))
                                as u64;
                            let refilled = tokens_nano.saturating_add(refill).min(burst_nano);
                            let capped_by_max_ttl =
                                now.duration_since(touched) >= IDLE_BUCKET_MAX_TTL;
                            if !capped_by_max_ttl && refilled != burst_nano {
                                return Err(format!(
                                    "early eviction lost token state: refilled={refilled} != burst_nano={burst_nano}"
                                ));
                            }
                            // Evicted bucket resets to full on next arrival.
                            tokens_nano = burst_nano;
                            touched = now;
                            evict_at = now;
                            idle_evict_at = now;
                            idle_touched = now;
                        } else {
                            idle_evict_at = evict_at;
                            idle_touched = now;
                        }
                    }
                    if step.request {
                        let refill =
                            now.duration_since(touched)
                                .as_nanos()
                                .saturating_mul(u128::from(trace.per_second))
                                .min(u128::from(burst_nano)) as u64;
                        let refilled = tokens_nano.saturating_add(refill).min(burst_nano);
                        if refilled > burst_nano {
                            return Err(format!(
                                "token conservation violated: {refilled} > {burst_nano}"
                            ));
                        }
                        let new_tokens = if refilled >= TOKEN_SCALE {
                            refilled - TOKEN_SCALE
                        } else {
                            refilled
                        };
                        let new_evict =
                            rate_evict_at(now, new_tokens, trace.per_second, trace.burst);
                        // Exact integer monotonicity: `new_evict >= idle_evict_at` with zero tolerance.
                        if new_evict < idle_evict_at {
                            return Err(format!(
                                "evict_at regressed below idle_evict_at: new={new_evict:?} < idle={idle_evict_at:?}"
                            ));
                        }
                        tokens_nano = new_tokens;
                        touched = now;
                        evict_at = new_evict;
                        if now.duration_since(idle_touched) >= Duration::from_secs(1) {
                            idle_evict_at = evict_at;
                            idle_touched = now;
                        }
                    }
                }
                Ok(())
            },
        );

        // Live Limiter capacity-bound & exact total==sum(shards) invariant across mixed
        // rate + concurrency acquire/drop sequences under tight capacity pressure.
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(6);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 1000,
                burst: 2,
                key: Key::Ip,
            }),
            concurrency: Some(Concurrency {
                limit: 2,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let mut rng = Rng::from_env(0x7472_6166);
        let mut permits = Vec::new();
        for _ in 0..200 {
            if !permits.is_empty() && rng.chance(1, 3) {
                let idx = rng.next_usize(permits.len());
                permits.swap_remove(idx);
            } else {
                let ip = format!("10.77.0.{}", rng.next_usize(12));
                if let Ok(Some(p)) = limiter.acquire("r", &policy, &req_ip(ip), &claims) {
                    permits.push(p);
                }
            }
            let (total, cap) = limiter.observation();
            assert!(total <= cap, "capacity violated: total={total} > cap={cap}");
            let shard_sum: usize = limiter
                .shards
                .iter()
                .map(|s| s.0.lock().unwrap().buckets.len())
                .sum();
            assert_eq!(
                total, shard_sum,
                "Limiter::total ({total}) drifted from exact shard bucket sum ({shard_sum})"
            );
        }
        drop(permits);
    }
}
