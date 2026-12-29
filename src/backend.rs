use crate::{model::Endpoint, traffic::Key};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{SocketAddr, ToSocketAddrs},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

mod selection;
use selection::Selection;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub enum Balance {
    #[default]
    RoundRobin,
    LeastConnections,
    Hash(Key),
    Sticky(String),
}
impl Balance {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "round_robin" => Ok(Self::RoundRobin),
            "least_conn" => Ok(Self::LeastConnections),
            _ if let Some(cookie) = value.strip_prefix("sticky ") => {
                http::header::HeaderName::from_bytes(cookie.as_bytes())?;
                ensure!(cookie.len() <= 64, "affinity cookie name exceeds 64 bytes");
                Ok(Self::Sticky(cookie.into()))
            }
            _ => Ok(Self::Hash(Key::parse(
                value.strip_prefix("hash ").ok_or_else(|| {
                    anyhow::anyhow!(
                        "balance expects round_robin, least_conn, sticky COOKIE or hash KEY"
                    )
                })?,
            )?)),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HealthCheck {
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub status: u16,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Options {
    pub balance: Balance,
    pub max_inflight: usize,
    pub health: Option<HealthCheck>,
}
impl Options {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_inflight <= 1_000_000,
            "backend concurrency must be 0..1000000"
        );
        if let Some(h) = &self.health {
            ensure!(
                h.path.starts_with('/')
                    && h.path.len() <= 1024
                    && !h.path.starts_with("//")
                    && !h.path.contains(['\r', '\n', '#']),
                "invalid health check path"
            );
            ensure!(
                (1..=3600).contains(&h.interval.as_secs())
                    && !h.timeout.is_zero()
                    && h.timeout <= Duration::from_secs(30),
                "health interval must be 1s..1h and timeout 1ms..30s"
            );
            ensure!(
                (200..=399).contains(&h.status),
                "health check expected status must be 200..399"
            );
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Origin {
    pub host: String,
    pub port: u16,
    pub weight: u32,
}

fn distinct_addresses(addresses: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    addresses.filter(|address| seen.insert(*address)).collect()
}

const COUNTER_SHARDS: usize = 64;
const STATE_SHARDS: usize = 16;

#[repr(align(128))]
#[derive(Debug, Default)]
struct ActiveShard(std::sync::atomic::AtomicIsize);

#[derive(Debug)]
struct ActiveCounter<const N: usize> {
    shards: [ActiveShard; N],
}

impl<const N: usize> Default for ActiveCounter<N> {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| ActiveShard::default()),
        }
    }
}

impl<const N: usize> ActiveCounter<N> {
    #[inline]
    fn inc(&self) -> usize {
        self.inc_slot(crate::telemetry::sharded::worker_slot())
    }

    #[inline]
    fn inc_slot(&self, slot: usize) -> usize {
        let slot = slot & (N - 1);
        self.shards[slot].0.fetch_add(1, Ordering::Relaxed);
        slot
    }

    #[inline]
    fn dec(&self, slot: usize) {
        self.shards[slot & (N - 1)]
            .0
            .fetch_sub(1, Ordering::Relaxed);
    }

    #[inline]
    fn load(&self) -> usize {
        let total: isize = self
            .shards
            .iter()
            .map(|s| s.0.load(Ordering::Relaxed))
            .sum();
        total.max(0) as usize
    }
}

#[derive(Debug, Default)]
struct BackendCounters {
    active: ActiveCounter<COUNTER_SHARDS>,
    inflight_gate: Mutex<()>,
    health_revision: AtomicU64,
}

#[repr(align(128))]
#[derive(Debug)]
struct WorkerLeaseHandle {
    state: Arc<State>,
    counters: Arc<BackendCounters>,
}

#[derive(Debug)]
struct FixedEndpoint {
    endpoint: Endpoint,
    state: Arc<State>,
    handles: [Arc<WorkerLeaseHandle>; COUNTER_SHARDS],
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendTags {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

fn dns_stale_grace() -> Duration {
    static GRACE: OnceLock<Duration> = OnceLock::new();
    *GRACE.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_DNS_STALE_GRACE_SECS",
            60u64,
            0,
            86_400,
        ))
    })
}

fn dns_lookup_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_millis(crate::runtime::env_parse_clamped(
            "RGNIX_DNS_TIMEOUT_MS",
            2000u64,
            100,
            30_000,
        ))
    })
}

fn dns_min_ttl() -> Duration {
    static TTL: OnceLock<Duration> = OnceLock::new();
    *TTL.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_DNS_MIN_TTL_SECS",
            1u64,
            1,
            3600,
        ))
    })
}

fn dns_retry_interval() -> Duration {
    static RETRY: OnceLock<Duration> = OnceLock::new();
    *RETRY.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_DNS_RETRY_SECS",
            5u64,
            1,
            300,
        ))
    })
}

fn mirror_pool_max_idle_per_host() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MIRROR_POOL_MAX_IDLE_PER_HOST", 16usize, 0, 4096)
    })
}

fn mirror_connect_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_MIRROR_CONNECT_TIMEOUT_SECS",
            5u64,
            1,
            120,
        ))
    })
}

fn tls_mirror_client_cache_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_TLS_MIRROR_CLIENT_CACHE_CAP", 64usize, 1, 1024)
    })
}

#[inline]
pub(crate) fn dns_stale_expired(
    valid_until: Instant,
    first_failure: Instant,
    finished: Instant,
) -> bool {
    let grace_start = valid_until.max(first_failure);
    finished.saturating_duration_since(grace_start) > dns_stale_grace()
}

#[derive(Clone, Debug)]
struct DnsOriginCache {
    addrs: Vec<SocketAddr>,
    valid_until: Instant,
    first_failure_at: Option<Instant>,
}

type H2cMirrorClient = hyper_util::client::legacy::Client<
    crate::proxy::hyper::upstream::Connector,
    http_body_util::Full<bytes::Bytes>,
>;

#[derive(Debug)]
pub struct Backend {
    pub endpoints: Vec<Endpoint>,
    pub tls: bool,
    pub hostname: String,
    pub host_header: String,
    pub options: Options,
    pub origins: Vec<Origin>,
    pub ca_pem: Option<String>,
    pub profile: crate::upstream::Transport,
    pub tags: BackendTags,
    cursor: AtomicU64,
    counters: Arc<BackendCounters>,
    endpoint_count: AtomicUsize,
    cached_health: AtomicU64,
    pool: Mutex<Pool>,
    fast_selection: arc_swap::ArcSwapOption<Selection>,
    fixed_endpoint: OnceLock<Option<FixedEndpoint>>,
    http_probe_client: OnceLock<reqwest::Client>,
    http_mirror_client: OnceLock<reqwest::Client>,
    h2c_mirror_client: OnceLock<H2cMirrorClient>,
    tls_mirror_clients: Mutex<HashMap<(String, SocketAddr), reqwest::Client>>,
}
#[derive(Debug)]
struct Pool {
    endpoints: Arc<[(Endpoint, Arc<State>)]>,
    selection: Option<Arc<Selection>>,
    swrr_primary: Vec<i128>,
    swrr_subsets: VecDeque<(Vec<usize>, Vec<i128>)>,
    swrr_revision: u64,
    dns_origins: BTreeMap<usize, DnsOriginCache>,
    next_dns: Instant,
    dns_success: Instant,
    next_health: Instant,
}
#[derive(Debug)]
struct State {
    hash_address: String,
    active: ActiveCounter<STATE_SHARDS>,
    // False implies no passive failures or cooldown; transitions hold the health lock.
    has_failures: AtomicBool,
    health: Mutex<Health>,
}
#[derive(Debug, Default)]
struct Health {
    failures: usize,
    blocked_until: Option<Instant>,
    active_ok: Option<bool>,
}
enum LeaseInner {
    Fixed(Arc<WorkerLeaseHandle>),
    Dynamic {
        state: Arc<State>,
        counters: Arc<BackendCounters>,
    },
}

pub struct Lease {
    pub address: SocketAddr,
    slot: usize,
    inner: LeaseInner,
}
impl Lease {
    #[inline]
    pub fn record_result(&self, failed: bool, max_fails: usize, cooldown: Duration) -> bool {
        match &self.inner {
            LeaseInner::Fixed(h) => {
                h.state
                    .record_result(failed, max_fails, cooldown, &h.counters.health_revision)
            }
            LeaseInner::Dynamic { state, counters } => {
                state.record_result(failed, max_fails, cooldown, &counters.health_revision)
            }
        }
    }
}

impl State {
    fn new(address: SocketAddr) -> Self {
        Self {
            hash_address: address.to_string(),
            active: ActiveCounter::default(),
            has_failures: AtomicBool::new(false),
            health: Mutex::new(Health::default()),
        }
    }

    fn record_result(
        &self,
        failed: bool,
        max_fails: usize,
        cooldown: Duration,
        revision: &AtomicU64,
    ) -> bool {
        if (!failed && !self.has_failures.load(Ordering::Acquire)) || (failed && max_fails == 0) {
            return false;
        }
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if !failed {
            health.failures = 0;
            if health.blocked_until.take().is_some() {
                revision.fetch_add(1, Ordering::Release);
            }
            self.has_failures.store(false, Ordering::Release);
            return false;
        }
        health.failures = health.failures.saturating_add(1);
        self.has_failures.store(true, Ordering::Release);
        if health.failures >= max_fails && health.blocked_until.is_none() {
            health.blocked_until = Some(Instant::now() + cooldown);
            revision.fetch_add(1, Ordering::Release);
            return true;
        }
        false
    }

    fn set_active_health(&self, ok: bool, revision: &AtomicU64) {
        let mut health = self.health.lock().unwrap_or_else(|e| e.into_inner());
        if health.active_ok != Some(ok) {
            health.active_ok = Some(ok);
            revision.fetch_add(1, Ordering::Release);
        }
    }
}
pub(crate) struct Observation {
    pub endpoints: usize,
    pub eligible: usize,
    pub ejected: usize,
    pub unready: usize,
    pub active: usize,
    pub dns_age: Option<f64>,
}
impl Drop for Lease {
    #[inline]
    fn drop(&mut self) {
        match &self.inner {
            LeaseInner::Fixed(h) => {
                h.state.active.dec(self.slot);
                h.counters.active.dec(self.slot);
            }
            LeaseInner::Dynamic { state, counters } => {
                state.active.dec(self.slot);
                counters.active.dec(self.slot);
            }
        }
    }
}

impl Backend {
    pub fn new(endpoints: Vec<Endpoint>, tls: bool, hostname: String, host_header: String) -> Self {
        let now = Instant::now();
        let pool = Pool {
            endpoints: endpoints
                .iter()
                .cloned()
                .map(|e| {
                    let state = Arc::new(State::new(e.address));
                    (e, state)
                })
                .collect(),
            selection: None,
            swrr_primary: Vec::new(),
            swrr_subsets: VecDeque::new(),
            swrr_revision: 0,
            dns_origins: BTreeMap::new(),
            next_dns: now,
            dns_success: now,
            next_health: now,
        };
        Self {
            endpoints,
            tls,
            hostname,
            host_header,
            options: Options::default(),
            origins: vec![],
            ca_pem: None,
            profile: Default::default(),
            tags: BackendTags::default(),
            cursor: AtomicU64::new(0),
            counters: Arc::new(BackendCounters::default()),
            endpoint_count: AtomicUsize::new(pool.endpoints.len()),
            cached_health: AtomicU64::new(u64::MAX),
            pool: Mutex::new(pool),
            fast_selection: arc_swap::ArcSwapOption::empty(),
            fixed_endpoint: OnceLock::new(),
            http_probe_client: OnceLock::new(),
            http_mirror_client: OnceLock::new(),
            h2c_mirror_client: OnceLock::new(),
            tls_mirror_clients: Mutex::new(HashMap::new()),
        }
    }
    pub(crate) fn resolve_origins(
        origins: Vec<Origin>,
        tls: bool,
        hostname: String,
        host_header: String,
    ) -> Result<Self> {
        let mut endpoints: Vec<Endpoint> = Vec::new();
        let mut positions = HashMap::new();
        let mut dns_origins = BTreeMap::new();
        let now = Instant::now();
        for (idx, origin) in origins.iter().enumerate() {
            let addresses =
                distinct_addresses((origin.host.as_str(), origin.port).to_socket_addrs()?);
            // Keep declaration order, with a single health state per address.
            for &address in &addresses {
                let pos = positions.entry(address).or_insert_with(|| {
                    endpoints.push(Endpoint { address, weight: 0 });
                    endpoints.len() - 1
                });
                endpoints[*pos].weight = endpoints[*pos].weight.saturating_add(origin.weight);
            }
            if origin.host.parse::<std::net::IpAddr>().is_err() {
                dns_origins.insert(
                    idx,
                    DnsOriginCache {
                        addrs: addresses,
                        valid_until: now,
                        first_failure_at: None,
                    },
                );
            }
        }
        ensure!(!endpoints.is_empty(), "upstream has no resolved addresses");
        let mut backend = Self::new(endpoints, tls, hostname, host_header);
        backend.origins = origins;
        backend.pool.get_mut().unwrap().dns_origins = dns_origins;
        Ok(backend)
    }
    pub fn transport(&self, tls: bool, hostname: String, host_header: String) -> Self {
        let mut result = Self::new(self.endpoints.clone(), tls, hostname, host_header);
        result.options = self.options.clone();
        result.origins = self.origins.clone();
        result.pool.get_mut().unwrap().dns_origins = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dns_origins
            .clone();
        result.ca_pem = self.ca_pem.clone();
        result.profile = self.profile.clone();
        result.tags = self.tags.clone();
        result
    }
    pub(crate) fn transport_shared_limits(
        &self,
        tls: bool,
        hostname: String,
        host_header: String,
    ) -> Self {
        let mut result = self.transport(tls, hostname, host_header);
        result.counters = self.counters.clone();
        result
    }
    pub(crate) fn reuse_on_reload(
        next: &mut BTreeMap<String, Arc<Self>>,
        current: &BTreeMap<String, Arc<Self>>,
    ) {
        // A named upstream can have aliases and multiple transport-specific pools.
        // Resolve the previous budget for the whole group before replacing any alias.
        let mut budgets = HashMap::new();
        let mut pools = HashMap::new();
        for (key, backend) in next.iter() {
            let Some(previous) = current.get(key) else {
                continue;
            };
            // Even unlimited groups may acquire a limit on a subsequent reload.
            budgets.insert(Arc::as_ptr(&backend.counters), previous.counters.clone());
            if backend.same_config(previous) {
                pools.insert(Arc::as_ptr(backend), previous.clone());
            }
        }
        for backend in next.values_mut() {
            let id = Arc::as_ptr(backend);
            if let Some(previous) = pools.get(&id) {
                *backend = previous.clone();
            } else if let Some(counters) = budgets.get(&Arc::as_ptr(&backend.counters)) {
                if let Some(fresh) = Arc::get_mut(backend)
                    && fresh.fixed_endpoint.get().is_none()
                {
                    fresh.counters = counters.clone();
                    continue;
                }
                let mut refreshed = backend.transport(
                    backend.tls,
                    backend.hostname.clone(),
                    backend.host_header.clone(),
                );
                refreshed.counters = counters.clone();
                *backend = Arc::new(refreshed);
                pools.insert(id, backend.clone());
            }
        }
    }
    pub fn same_config(&self, previous: &Self) -> bool {
        self.endpoints == previous.endpoints
            && self.tls == previous.tls
            && self.hostname == previous.hostname
            && self.host_header == previous.host_header
            && self.options == previous.options
            && self.origins == previous.origins
            && self.ca_pem == previous.ca_pem
            && self.profile.pool_key() == previous.profile.pool_key()
            && self.tags == previous.tags
    }
    pub fn record_result(
        &self,
        address: SocketAddr,
        failed: bool,
        max_fails: usize,
        cooldown: Duration,
    ) -> bool {
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let Some((_, state)) = pool.endpoints.iter().find(|(e, _)| e.address == address) else {
            return false;
        };
        state.record_result(failed, max_fails, cooldown, &self.counters.health_revision)
    }
    pub fn diagnostic(&self) -> serde_json::Value {
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        serde_json::json!({"tls":self.tls,"hostname":self.hostname,"options":self.options,"origins":self.origins,"tags":self.tags,"active":self.counters.active.load(),
            "endpoints":pool.endpoints.iter().map(|(e,s)| { let h=s.health.lock().unwrap_or_else(|e|e.into_inner()); serde_json::json!({"address":e.address,"weight":e.weight,"active":s.active.load(),"failures":h.failures,"active_health":h.active_ok,"ejected":h.blocked_until.is_some_and(|t|t>Instant::now())}) }).collect::<Vec<_>>()})
    }
    /// Exact lock-free O(1) routing-health check backed by a revision-stamped
    /// single-word atomic cache. Falls back to `observation()` only on cache miss
    /// or while any endpoint has an active wall-clock passive cooldown.
    #[inline]
    pub fn is_healthy_for_routing(&self) -> bool {
        if self.options.max_inflight > 0 && self.counters.active.load() >= self.options.max_inflight
        {
            return false;
        }
        let rev = self.counters.health_revision.load(Ordering::Acquire);
        let packed = self.cached_health.load(Ordering::Acquire);
        if (packed >> 2) == rev && (packed & 2) == 0 {
            return (packed & 1) == 1;
        }
        self.is_healthy_for_routing_slow()
    }

    #[cold]
    fn is_healthy_for_routing_slow(&self) -> bool {
        let rev_before = self.counters.health_revision.load(Ordering::Acquire);
        let obs = self.observation();
        let rev_after = self.counters.health_revision.load(Ordering::Acquire);
        if rev_before == rev_after {
            let state = if obs.ejected > 0 {
                2
            } else {
                u64::from(obs.eligible > 0)
            };
            self.cached_health
                .store((rev_after << 2) | state, Ordering::Release);
        }
        obs.eligible > 0
            && (self.options.max_inflight == 0 || obs.active < self.options.max_inflight)
    }

    /// Returns a pooled `reqwest::Client` suitable for async traffic mirroring to `address`,
    /// caching plain HTTP clients lock-free in `OnceLock` and TLS clients by `(server_name, addr)`.
    pub(crate) fn mirror_client(
        &self,
        transport: &crate::upstream::Transport,
        server_name: Option<&str>,
        address: SocketAddr,
    ) -> Result<reqwest::Client> {
        let same_profile = transport.pool_key() == self.profile.pool_key();
        if !self.tls && same_profile {
            if let Some(client) = self.http_mirror_client.get() {
                return Ok(client.clone());
            }
            let mut builder = transport
                .client_builder_for(false)?
                .pool_max_idle_per_host(mirror_pool_max_idle_per_host());
            if transport.protocol == crate::upstream::Protocol::Http2 {
                builder = builder.http2_prior_knowledge();
                if let Some(interval) = crate::proxy::hyper::upstream_h2_keepalive_interval() {
                    builder = builder
                        .http2_keep_alive_interval(interval)
                        .http2_keep_alive_timeout(
                            crate::proxy::hyper::upstream_h2_keepalive_timeout(),
                        )
                        .http2_keep_alive_while_idle(
                            crate::proxy::hyper::upstream_h2_keepalive_while_idle(),
                        );
                }
            }
            let client = builder.build()?;
            let _ = self.http_mirror_client.set(client.clone());
            return Ok(client);
        }
        if self.tls
            && same_profile
            && let Some(sni) = server_name
        {
            let guard = self
                .tls_mirror_clients
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(client) = guard.get(&(sni.to_owned(), address)) {
                return Ok(client.clone());
            }
        }
        let mut builder = transport
            .client_builder_for(self.tls)?
            .pool_max_idle_per_host(if same_profile {
                mirror_pool_max_idle_per_host()
            } else {
                0
            });
        if self.tls
            && let Some(sni) = server_name
            && sni.parse::<std::net::IpAddr>().is_err()
        {
            builder = builder.resolve(sni, address);
        }
        if transport.protocol == crate::upstream::Protocol::Http2 {
            builder = builder.http2_prior_knowledge();
            if let Some(interval) = crate::proxy::hyper::upstream_h2_keepalive_interval() {
                builder = builder
                    .http2_keep_alive_interval(interval)
                    .http2_keep_alive_timeout(crate::proxy::hyper::upstream_h2_keepalive_timeout())
                    .http2_keep_alive_while_idle(
                        crate::proxy::hyper::upstream_h2_keepalive_while_idle(),
                    );
            }
        }
        let client = builder.build()?;
        if self.tls
            && same_profile
            && let Some(sni) = server_name
        {
            let mut guard = self
                .tls_mirror_clients
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let cap = tls_mirror_client_cache_cap();
            if guard.len() >= cap && !guard.contains_key(&(sni.to_owned(), address)) {
                guard.clear();
            }
            guard.insert((sni.to_owned(), address), client.clone());
        }
        Ok(client)
    }

    /// Returns a pooled `h2c` (cleartext HTTP/2 prior-knowledge) client for async traffic
    /// mirroring so callers can connect to `lease.address` while setting the logical `:authority`
    /// via `hyper_util::client::legacy::RequestAuthority`.
    pub(crate) fn h2c_mirror_client(
        &self,
        transport: &crate::upstream::Transport,
        timeout: Duration,
    ) -> Result<H2cMirrorClient> {
        let same_profile = transport.pool_key() == self.profile.pool_key();
        if same_profile && let Some(client) = self.h2c_mirror_client.get() {
            return Ok(client.clone());
        }
        let io_timeout = timeout.max(Duration::from_secs(30));
        let connector = crate::proxy::hyper::upstream::Connector::new(
            mirror_connect_timeout().min(io_timeout),
            io_timeout,
            io_timeout,
            transport,
            self,
            None,
        )?;
        let max_hdr = crate::proxy::hyper::upstream_max_header_buf_size(0);
        let mut builder =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new());
        builder
            .pool_timer(hyper_util::rt::TokioTimer::new())
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(if same_profile {
                mirror_pool_max_idle_per_host()
            } else {
                0
            })
            .retry_canceled_requests(false)
            .http2_only(true)
            .http2_max_header_list_size(max_hdr.min(u32::MAX as usize) as u32);
        if let Some(interval) = crate::proxy::hyper::upstream_h2_keepalive_interval() {
            builder
                .http2_keep_alive_interval(interval)
                .http2_keep_alive_timeout(crate::proxy::hyper::upstream_h2_keepalive_timeout())
                .http2_keep_alive_while_idle(
                    crate::proxy::hyper::upstream_h2_keepalive_while_idle(),
                );
        }
        let client = builder.build(connector);
        if same_profile {
            let _ = self.h2c_mirror_client.set(client.clone());
        }
        Ok(client)
    }
    #[cfg(test)]
    pub(crate) fn active(&self) -> usize {
        self.counters.active.load()
    }
    pub(crate) fn endpoint_count(&self) -> usize {
        self.endpoint_count.load(Ordering::Relaxed)
    }
    pub(crate) fn observation(&self) -> Observation {
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let mut result = Observation {
            endpoints: pool.endpoints.len(),
            eligible: 0,
            ejected: 0,
            unready: 0,
            active: self.counters.active.load(),
            dns_age: self
                .origins
                .iter()
                .any(|o| o.host.parse::<std::net::IpAddr>().is_err())
                .then(|| pool.dns_success.elapsed().as_secs_f64()),
        };
        for (endpoint, state) in pool.endpoints.iter() {
            let health = state.health.lock().unwrap_or_else(|e| e.into_inner());
            let ejected = health.blocked_until.is_some_and(|until| until > now);
            let unready = self.options.health.is_some() && health.active_ok != Some(true);
            result.ejected += usize::from(ejected);
            result.unready += usize::from(unready);
            result.eligible += usize::from(!ejected && !unready && endpoint.weight > 0);
        }
        result
    }
    pub(crate) fn needs_dns(&self, has_resolver: bool) -> bool {
        if !has_resolver
            || !self
                .origins
                .iter()
                .any(|origin| origin.host.parse::<std::net::IpAddr>().is_err())
        {
            return false;
        }
        let now = Instant::now();
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        now >= pool.next_dns
    }
    pub(crate) fn needs_health(&self) -> bool {
        if self.options.health.is_none() {
            return false;
        }
        let now = Instant::now();
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        now >= pool.next_health
    }
    pub async fn maintain(&self, resolver: Option<&hickory_resolver::TokioResolver>) {
        if let Some(resolver) = resolver {
            self.maintain_dns(resolver, None, 16).await;
        }
        self.maintain_health(None, 8).await;
    }
    pub(crate) async fn maintain_dns(
        &self,
        resolver: &hickory_resolver::TokioResolver,
        budget: Option<Arc<tokio::sync::Semaphore>>,
        max_concurrency: usize,
    ) {
        let now = Instant::now();
        let dns = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let dns = self
                .origins
                .iter()
                .any(|origin| origin.host.parse::<std::net::IpAddr>().is_err())
                && now >= pool.next_dns;
            if dns {
                pool.next_dns = now + dns_retry_interval();
            }
            dns
        };
        if !dns {
            return;
        }
        use futures::{StreamExt, stream};
        let origins: Vec<(usize, Origin)> = self.origins.iter().cloned().enumerate().collect();
        let mut lookups = stream::iter(origins.into_iter().map(|(idx, origin)| {
            let budget = budget.clone();
            async move {
                if let Ok(ip) = origin.host.parse() {
                    return (
                        idx,
                        origin.weight,
                        Some(vec![SocketAddr::new(ip, origin.port)]),
                        false,
                        None,
                    );
                }
                let _permit = match &budget {
                    Some(sem) => match sem.acquire().await {
                        Ok(permit) => Some(permit),
                        Err(_) => return (idx, origin.weight, None, true, None),
                    },
                    None => None,
                };
                let outcome =
                    tokio::time::timeout(dns_lookup_timeout(), resolver.lookup_ip(&origin.host))
                        .await;
                drop(_permit);
                match outcome {
                    Ok(Ok(lookup)) => {
                        let valid_until = lookup.valid_until();
                        let addrs = distinct_addresses(
                            lookup.iter().map(|ip| SocketAddr::new(ip, origin.port)),
                        );
                        if addrs.is_empty() {
                            (idx, origin.weight, None, true, None)
                        } else {
                            (idx, origin.weight, Some(addrs), true, Some(valid_until))
                        }
                    }
                    _ => (idx, origin.weight, None, true, None),
                }
            }
        }))
        .buffer_unordered(max_concurrency.max(1));
        let mut results = Vec::with_capacity(self.origins.len());
        let mut until = now + Duration::from_secs(3600);
        let mut any_failed = false;
        while let Some((idx, weight, resolved, is_dns, valid_until)) = lookups.next().await {
            if let Some(valid_until) = valid_until {
                until = until.min(valid_until);
            }
            if resolved.is_none() {
                any_failed = true;
            }
            results.push((idx, weight, resolved, is_dns, valid_until));
        }
        let finished = Instant::now();
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let mut endpoints = BTreeMap::new();
        for (idx, weight, resolved, is_dns, valid_until) in results {
            let addresses = if !is_dns {
                resolved.as_deref().unwrap_or_default()
            } else if let Some(addrs) = resolved {
                let valid_until = valid_until.map_or(finished, |t| t.max(finished));
                pool.dns_origins.insert(
                    idx,
                    DnsOriginCache {
                        addrs,
                        valid_until,
                        first_failure_at: None,
                    },
                );
                pool.dns_origins[&idx].addrs.as_slice()
            } else {
                let Some(entry) = pool.dns_origins.get_mut(&idx) else {
                    continue;
                };
                let first_failure = *entry.first_failure_at.get_or_insert(finished);
                // Measure the 60s stale grace window from `max(valid_until, first_failure)` so:
                // (a) a record is never evicted before its valid DNS TTL expires (e.g. when a
                //     co-located short-TTL origin triggers early refreshes), and
                // (b) a first-time failure after startup or delayed maintenance always gets
                //     a full 60s recovery grace window instead of wiping endpoints immediately.
                if dns_stale_expired(entry.valid_until, first_failure, finished) {
                    pool.dns_origins.remove(&idx);
                    continue;
                }
                entry.addrs.as_slice()
            };
            // Different origins can resolve to the same peer. Completion order
            // must not decide its weight, including during DNS failure fallback.
            for &addr in addresses {
                let total = endpoints.entry(addr).or_insert(0u32);
                *total = total.saturating_add(weight);
            }
        }
        let previous: BTreeMap<_, _> = pool
            .endpoints
            .iter()
            .map(|(e, s)| (e.address, s.clone()))
            .collect();
        let unchanged = pool.endpoints.len() == endpoints.len()
            && pool
                .endpoints
                .iter()
                .all(|(e, _)| endpoints.get(&e.address) == Some(&e.weight));
        if !unchanged {
            if self.options.health.is_some()
                && endpoints.keys().any(|addr| !previous.contains_key(addr))
            {
                pool.next_health = finished;
            }
            pool.endpoints = endpoints
                .into_iter()
                .map(|(address, weight)| {
                    (
                        Endpoint { address, weight },
                        previous
                            .get(&address)
                            .cloned()
                            .unwrap_or_else(|| Arc::new(State::new(address))),
                    )
                })
                .collect();
            self.endpoint_count
                .store(pool.endpoints.len(), Ordering::Relaxed);
            self.counters
                .health_revision
                .fetch_add(1, Ordering::Release);
            pool.selection = None;
            self.fast_selection.store(None);
            pool.swrr_primary.clear();
            pool.swrr_subsets.clear();
        }
        let min_ttl = dns_min_ttl();
        if !any_failed {
            pool.next_dns = until.max(finished + min_ttl);
            pool.dns_success = finished;
        } else {
            pool.next_dns = (finished + dns_retry_interval()).min(until.max(finished + min_ttl));
        }
    }
    pub(crate) async fn maintain_health(
        &self,
        budget: Option<Arc<tokio::sync::Semaphore>>,
        max_concurrency: usize,
    ) {
        let now = Instant::now();
        let (check, endpoints) = {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            let Some(check) = self
                .options
                .health
                .as_ref()
                .filter(|_| now >= pool.next_health)
                .cloned()
            else {
                return;
            };
            pool.next_health = now + check.interval;
            (check, pool.endpoints.to_vec())
        };
        use futures::{StreamExt, stream};
        let mut checks = stream::iter(endpoints.into_iter().map(|(endpoint, state)| {
            let check = &check;
            let budget = budget.clone();
            async move {
                let _permit = match &budget {
                    Some(sem) => match sem.acquire().await {
                        Ok(permit) => Some(permit),
                        Err(_) => return,
                    },
                    None => None,
                };
                let ok = self.probe(endpoint.address, check).await;
                drop(_permit);
                state.set_active_health(ok, &self.counters.health_revision);
            }
        }))
        .buffer_unordered(max_concurrency.max(1));
        while checks.next().await.is_some() {}
        if now.elapsed() >= check.interval {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            // A DNS refresh may have scheduled an immediate check for new peers.
            if pool.next_health == now + check.interval {
                pool.next_health = Instant::now() + check.interval;
            }
        }
    }
    async fn probe(&self, address: SocketAddr, check: &HealthCheck) -> bool {
        let name = self
            .profile
            .server_name
            .as_deref()
            .unwrap_or(&self.hostname);
        let Ok(url) = crate::upstream::endpoint_url(self.tls, name, address, &check.path) else {
            return false;
        };
        let Some(client) = self.probe_client(name, address) else {
            return false;
        };
        let mut req = client.get(url).timeout(check.timeout);
        if self.profile.protocol != crate::upstream::Protocol::Http2 {
            req = req.header("Host", &self.host_header);
        }
        req.send()
            .await
            .is_ok_and(|r| r.status().as_u16() == check.status)
    }

    fn probe_client(&self, name: &str, address: SocketAddr) -> Option<reqwest::Client> {
        if !self.tls
            && let Some(client) = self.http_probe_client.get()
        {
            return Some(client.clone());
        }
        let Ok(client) = self.profile.client_builder_for(self.tls) else {
            return None;
        };
        let mut client = client.pool_max_idle_per_host(0);
        if self.tls && name.parse::<std::net::IpAddr>().is_err() {
            // HTTPS needs the configured DNS name for SNI and verification, while
            // the resolver override keeps this probe pinned on the selected endpoint.
            client = client.resolve(name, address);
        }
        if !self.tls && self.profile.protocol == crate::upstream::Protocol::Http2 {
            client = client.http2_prior_knowledge();
        }
        let client = client.build().ok()?;
        if !self.tls {
            // HTTP URLs carry the target IP, so one client can probe every
            // endpoint without pinning future DNS generations to an old address.
            let _ = self.http_probe_client.set(client.clone());
        };
        Some(client)
    }
}

#[cfg(test)]
mod tests;
