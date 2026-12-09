use crate::{model::Endpoint, traffic::Key};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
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

const ACTIVE_SHARDS: usize = 8;

#[repr(align(128))]
#[derive(Debug, Default)]
struct ActiveShard(std::sync::atomic::AtomicIsize);

#[derive(Debug, Default)]
struct ActiveCounter {
    shards: [ActiveShard; ACTIVE_SHARDS],
}

impl ActiveCounter {
    #[inline]
    fn inc(&self) -> usize {
        self.inc_slot(crate::telemetry::sharded::worker_slot())
    }

    #[inline]
    fn inc_slot(&self, slot: usize) -> usize {
        let slot = slot % ACTIVE_SHARDS;
        self.shards[slot].0.fetch_add(1, Ordering::Relaxed);
        slot
    }

    #[inline]
    fn dec(&self, slot: usize) {
        self.shards[slot].0.fetch_sub(1, Ordering::Relaxed);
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
    active: ActiveCounter,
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
    handles: [Arc<WorkerLeaseHandle>; ACTIVE_SHARDS],
}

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
    cursor: AtomicU64,
    counters: Arc<BackendCounters>,
    inflight_gate: Arc<Mutex<()>>,
    endpoint_count: AtomicUsize,
    pool: Mutex<Pool>,
    fixed_endpoint: OnceLock<Option<FixedEndpoint>>,
    http_probe_client: OnceLock<reqwest::Client>,
}
#[derive(Debug)]
struct Pool {
    endpoints: Arc<[(Endpoint, Arc<State>)]>,
    selection: Option<Arc<Selection>>,
    swrr_primary: Vec<i128>,
    swrr_subsets: VecDeque<(Vec<usize>, Vec<i128>)>,
    swrr_revision: u64,
    dns_origins: BTreeMap<usize, (Vec<SocketAddr>, Instant)>,
    next_dns: Instant,
    dns_success: Instant,
    next_health: Instant,
}
#[derive(Debug)]
struct State {
    hash_address: String,
    active: ActiveCounter,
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
            cursor: AtomicU64::new(0),
            counters: Arc::new(BackendCounters::default()),
            inflight_gate: Arc::new(Mutex::new(())),
            endpoint_count: AtomicUsize::new(pool.endpoints.len()),
            pool: Mutex::new(pool),
            fixed_endpoint: OnceLock::new(),
            http_probe_client: OnceLock::new(),
        }
    }
    pub fn transport(&self, tls: bool, hostname: String, host_header: String) -> Self {
        let mut result = Self::new(self.endpoints.clone(), tls, hostname, host_header);
        result.options = self.options.clone();
        result.origins = self.origins.clone();
        result.ca_pem = self.ca_pem.clone();
        result.profile = self.profile.clone();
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
        result.inflight_gate = self.inflight_gate.clone();
        result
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
        serde_json::json!({"tls":self.tls,"hostname":self.hostname,"options":self.options,"origins":self.origins,"active":self.counters.active.load(),
            "endpoints":pool.endpoints.iter().map(|(e,s)| { let h=s.health.lock().unwrap_or_else(|e|e.into_inner()); serde_json::json!({"address":e.address,"weight":e.weight,"active":s.active.load(),"failures":h.failures,"active_health":h.active_ok,"ejected":h.blocked_until.is_some_and(|t|t>Instant::now())}) }).collect::<Vec<_>>()})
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
                pool.next_dns = now + Duration::from_secs(5);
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
                    tokio::time::timeout(Duration::from_secs(2), resolver.lookup_ip(&origin.host))
                        .await;
                drop(_permit);
                match outcome {
                    Ok(Ok(lookup)) => {
                        let valid_until = lookup.valid_until();
                        let addrs: Vec<_> = lookup
                            .iter()
                            .map(|ip| SocketAddr::new(ip, origin.port))
                            .collect();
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
            results.push((idx, weight, resolved, is_dns));
        }
        let finished = Instant::now();
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let mut endpoints = BTreeMap::new();
        let mut preserve_untracked_initial = false;
        for (idx, weight, resolved, is_dns) in results {
            match resolved {
                Some(addrs) => {
                    if is_dns {
                        pool.dns_origins.insert(idx, (addrs.clone(), finished));
                    }
                    for addr in addrs {
                        endpoints.insert(addr, weight);
                    }
                }
                None => {
                    if let Some((prev_addrs, prev_success)) = pool.dns_origins.get(&idx) {
                        if finished.duration_since(*prev_success) <= Duration::from_secs(60) {
                            for &addr in prev_addrs {
                                endpoints.insert(addr, weight);
                            }
                        } else {
                            pool.dns_origins.remove(&idx);
                        }
                    } else if finished.duration_since(pool.dns_success) <= Duration::from_secs(60) {
                        preserve_untracked_initial = true;
                    }
                }
            }
        }
        if preserve_untracked_initial {
            // Startup-resolved DNS endpoints have not been observed per-origin yet; keep
            // them alive during the initial 60s stale-while-error grace window.
            for (endpoint, _) in pool.endpoints.iter() {
                endpoints.entry(endpoint.address).or_insert(endpoint.weight);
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
            pool.selection = None;
            pool.swrr_primary.clear();
            pool.swrr_subsets.clear();
        }
        if !any_failed {
            pool.next_dns = until.max(finished + Duration::from_secs(1));
            pool.dns_success = finished;
        } else {
            pool.next_dns = (finished + Duration::from_secs(5))
                .min(until.max(finished + Duration::from_secs(1)));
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
            pool.next_health = pool.next_health.max(Instant::now() + check.interval);
        }
    }
    async fn probe(&self, address: SocketAddr, check: &HealthCheck) -> bool {
        let name = self
            .profile
            .server_name
            .as_deref()
            .unwrap_or(&self.hostname);
        let host = if name.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{name}]")
        } else {
            name.into()
        };
        let url = if self.tls {
            format!("https://{host}:{}{}", address.port(), check.path)
        } else {
            format!("http://{address}{}", check.path)
        };
        let Some(client) = self.probe_client(name, address) else {
            return false;
        };
        client
            .get(url)
            .header("Host", &self.host_header)
            .timeout(check.timeout)
            .send()
            .await
            .is_ok_and(|r| r.status().as_u16() == check.status)
    }

    fn probe_client(&self, name: &str, address: SocketAddr) -> Option<reqwest::Client> {
        if !self.tls
            && let Some(client) = self.http_probe_client.get()
        {
            return Some(client.clone());
        }
        let Ok(client) = self.profile.client_builder() else {
            return None;
        };
        let mut client = client.pool_max_idle_per_host(0);
        if self.tls {
            // HTTPS needs the configured name for SNI and verification, while
            // the resolver override keeps this probe on the selected endpoint.
            client = client.resolve(name, address);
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
