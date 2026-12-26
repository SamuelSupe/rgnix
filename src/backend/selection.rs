use super::*;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::RwLock};

const HASH_CACHE_SHARDS: usize = 64;
const HASH_CACHE_SHARD_CAP: usize = 256;
const SWRR_SUBSET_CACHE_CAP: usize = 64;

#[repr(align(64))]
#[derive(Debug, Default)]
struct HashCacheShard(RwLock<HashMap<String, usize>>);

#[derive(Debug)]
pub(super) struct Selection {
    endpoints: Vec<(Endpoint, Arc<State>)>,
    equal_weights: bool,
    // Cache-line-padded sharded RwLock assignment cache per Selection generation; cleared
    // automatically whenever `health_revision` or endpoint membership rebuilds `Selection`.
    hash_cache: [HashCacheShard; HASH_CACHE_SHARDS],
    revision: u64,
    expires: Option<Instant>,
}

impl Selection {
    fn new(backend: &Backend, endpoints: &[(Endpoint, Arc<State>)], revision: u64) -> Self {
        let mut ready = Vec::with_capacity(endpoints.len());
        let mut expires = None;
        for entry in endpoints {
            if backend.ready(entry, &mut expires) {
                ready.push(entry.clone());
            }
        }
        let equal_weights = ready.first().is_some_and(|(first, _)| {
            first.weight > 0 && ready.iter().all(|(e, _)| e.weight == first.weight)
        });
        Self {
            endpoints: ready,
            equal_weights,
            hash_cache: std::array::from_fn(|_| HashCacheShard::default()),
            revision,
            expires,
        }
    }
}

#[inline]
fn hash_cache_shard(key: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x1000_0000_01b3);
    }
    ((h >> 32) as usize) & (HASH_CACHE_SHARDS - 1)
}

fn swrr_choose_vec<'a>(
    current: &mut Vec<i128>,
    eligible: &'a [(Endpoint, Arc<State>)],
) -> Option<&'a (Endpoint, Arc<State>)> {
    if eligible.is_empty() {
        return None;
    }
    if current.len() != eligible.len() {
        current.clear();
        current.resize(eligible.len(), 0);
    }
    let mut total = 0i128;
    let mut best_idx = 0usize;
    let mut best_weight = i128::MIN;
    for (idx, ((endpoint, _), weight_state)) in eligible.iter().zip(current.iter_mut()).enumerate()
    {
        let weight = i128::from(endpoint.weight);
        total += weight;
        *weight_state += weight;
        if *weight_state > best_weight {
            best_weight = *weight_state;
            best_idx = idx;
        }
    }
    if total <= 0 {
        return None;
    }
    current[best_idx] -= total;
    Some(&eligible[best_idx])
}

impl Backend {
    fn swrr_choose_subset<'a>(
        &self,
        pool: &mut Pool,
        eligible: &'a [(Endpoint, Arc<State>)],
        revision: u64,
    ) -> Option<&'a (Endpoint, Arc<State>)> {
        if eligible.is_empty() {
            return None;
        }
        if pool.swrr_revision != revision {
            pool.swrr_subsets.clear();
            pool.swrr_revision = revision;
        }
        // Maintain smooth weighted round-robin state per excluded-peer eligible subset so
        // retries neither reset cumulative progress nor inherit full-pool weight scale skew.
        if let Some(pos) = pool.swrr_subsets.iter().position(|(keys, _)| {
            keys.len() == eligible.len()
                && keys
                    .iter()
                    .zip(eligible)
                    .all(|(&ptr, (_, state))| ptr == Arc::as_ptr(state) as usize)
        }) {
            if pos != 0
                && let Some(entry) = pool.swrr_subsets.remove(pos)
            {
                pool.swrr_subsets.push_front(entry);
            }
            return swrr_choose_vec(&mut pool.swrr_subsets[0].1, eligible);
        }
        if pool.swrr_subsets.len() >= SWRR_SUBSET_CACHE_CAP {
            pool.swrr_subsets.pop_back();
        }
        let keys = eligible
            .iter()
            .map(|(_, state)| Arc::as_ptr(state) as usize)
            .collect();
        pool.swrr_subsets
            .push_front((keys, vec![0i128; eligible.len()]));
        swrr_choose_vec(&mut pool.swrr_subsets[0].1, eligible)
    }

    fn ready_excluding(
        &self,
        pool: &Pool,
        excluded: &[SocketAddr],
    ) -> (Vec<(Endpoint, Arc<State>)>, bool) {
        let mut ready = Vec::with_capacity(pool.endpoints.len());
        let mut expires = None;
        for entry in pool.endpoints.iter() {
            if !excluded.contains(&entry.0.address) && self.ready(entry, &mut expires) {
                ready.push(entry.clone());
            }
        }
        let equal_weights = ready.first().is_some_and(|(first, _)| {
            first.weight > 0 && ready.iter().all(|(e, _)| e.weight == first.weight)
        });
        (ready, equal_weights)
    }

    fn choose_excluding<'a>(
        &self,
        pool: &mut Pool,
        eligible: &'a [(Endpoint, Arc<State>)],
        equal_weights: bool,
        key: &str,
    ) -> Option<&'a (Endpoint, Arc<State>)> {
        let revision = self.counters.health_revision.load(Ordering::Acquire);
        if matches!(self.options.balance, Balance::RoundRobin) {
            self.swrr_choose_subset(pool, eligible, revision)
        } else {
            self.choose_eligible(eligible, equal_weights, None, key)
        }
    }

    pub fn replace_lease_excluding(
        self: &Arc<Self>,
        mut current: Lease,
        key: &str,
        excluded: &[SocketAddr],
    ) -> std::result::Result<Lease, Lease> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let (eligible, equal_weights) = self.ready_excluding(&pool, excluded);
        let Some(chosen) = self.choose_excluding(&mut pool, &eligible, equal_weights, key) else {
            return Err(current);
        };
        chosen.1.active.inc_slot(current.slot);
        match &mut current.inner {
            super::LeaseInner::Fixed(h) => {
                h.state.active.dec(current.slot);
                let counters = h.counters.clone();
                current.inner = super::LeaseInner::Dynamic {
                    state: chosen.1.clone(),
                    counters,
                };
            }
            super::LeaseInner::Dynamic { state, .. } => {
                state.active.dec(current.slot);
                *state = chosen.1.clone();
            }
        }
        current.address = chosen.0.address;
        Ok(current)
    }
    pub fn select_excluding(self: &Arc<Self>, key: &str, excluded: &[SocketAddr]) -> Option<Lease> {
        if excluded.is_empty() {
            return self.select(key);
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let (eligible, equal_weights) = self.ready_excluding(&pool, excluded);
        let chosen = self.choose_excluding(&mut pool, &eligible, equal_weights, key)?;
        self.lease(chosen)
    }
    pub fn select(self: &Arc<Self>, key: &str) -> Option<Lease> {
        self.select_slot(key, None)
    }

    #[inline]
    pub fn select_for_worker(self: &Arc<Self>, worker: usize, key: &str) -> Option<Lease> {
        self.select_slot(key, Some(worker))
    }

    #[inline]
    fn select_slot(self: &Arc<Self>, key: &str, worker_slot: Option<usize>) -> Option<Lease> {
        let fixed = self.fixed_endpoint.get_or_init(|| {
            // Numeric origins never change membership. Reuse the pool's health
            // state so active checks, passive cooldowns and leases stay shared.
            if self.endpoints.len() != 1
                || self
                    .origins
                    .iter()
                    .any(|origin| origin.host.parse::<std::net::IpAddr>().is_err())
            {
                return None;
            }
            let (endpoint, state) = self
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .endpoints
                .first()
                .cloned()?;
            let handles = std::array::from_fn(|_| {
                Arc::new(super::WorkerLeaseHandle {
                    state: state.clone(),
                    counters: self.counters.clone(),
                })
            });
            Some(super::FixedEndpoint {
                endpoint,
                state,
                handles,
            })
        });
        if let Some(fixed) = fixed {
            if !self.ready_parts(&fixed.endpoint, &fixed.state, &mut None) {
                return None;
            }
            return self.lease_fixed(fixed, worker_slot);
        }
        // P24: Lock-free O(1) equal-weight RoundRobin, Hash/Sticky, and unbounded LeastConnections.
        if matches!(
            self.options.balance,
            Balance::RoundRobin | Balance::Hash(_) | Balance::Sticky(_)
        ) || (matches!(self.options.balance, Balance::LeastConnections)
            && self.options.max_inflight == 0)
        {
            let revision = self.counters.health_revision.load(Ordering::Acquire);
            let guard = self.fast_selection.load();
            if let Some(selection) = guard.as_ref()
                && selection.revision == revision
                && !selection
                    .expires
                    .is_some_and(|until| until <= Instant::now())
            {
                if matches!(self.options.balance, Balance::RoundRobin) {
                    if selection.equal_weights && !selection.endpoints.is_empty() {
                        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) as usize
                            % selection.endpoints.len();
                        return self.lease_slot(&selection.endpoints[idx], worker_slot);
                    }
                } else {
                    return self.select_from_slot(selection, key, worker_slot);
                }
            }
        }
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if self.options.max_inflight > 0 && self.counters.active.load() >= self.options.max_inflight
        {
            return None;
        }
        if let [entry] = pool.endpoints.as_ref() {
            if !self.ready(entry, &mut None) {
                return None;
            }
            return self.lease_slot(entry, worker_slot);
        }
        let revision = self.counters.health_revision.load(Ordering::Acquire);
        if pool.selection.as_ref().is_none_or(|selection| {
            selection.revision != revision
                || selection
                    .expires
                    .is_some_and(|until| until <= Instant::now())
        }) {
            // Read the revision before scanning. A concurrent health change must
            // invalidate this snapshot, even if the scan has already visited its endpoint.
            let built = Arc::new(Selection::new(self, &pool.endpoints, revision));
            pool.selection = Some(built.clone());
            self.fast_selection.store(Some(built));
            pool.swrr_primary.clear();
            if pool.swrr_revision != revision {
                pool.swrr_subsets.clear();
                pool.swrr_revision = revision;
            }
        }
        let selection = pool.selection.as_ref().unwrap().clone();
        if matches!(self.options.balance, Balance::RoundRobin) {
            if selection.equal_weights && !selection.endpoints.is_empty() {
                drop(pool);
                let idx = self.cursor.fetch_add(1, Ordering::Relaxed) as usize
                    % selection.endpoints.len();
                return self.lease_slot(&selection.endpoints[idx], worker_slot);
            }
            let chosen = swrr_choose_vec(&mut pool.swrr_primary, &selection.endpoints)?;
            self.lease_slot(chosen, worker_slot)
        } else if matches!(self.options.balance, Balance::Hash(_) | Balance::Sticky(_))
            || self.options.max_inflight == 0
        {
            drop(pool);
            self.select_from_slot(&selection, key, worker_slot)
        } else {
            // Bounded max_inflight LeastConnections stays under pool lock for exact distribution.
            self.select_from_slot(&selection, key, worker_slot)
        }
    }

    fn choose<'a>(
        &self,
        selection: &'a Selection,
        key: &str,
    ) -> Option<&'a (Endpoint, Arc<State>)> {
        self.choose_eligible(
            &selection.endpoints,
            selection.equal_weights,
            Some(&selection.hash_cache),
            key,
        )
    }

    fn choose_eligible<'a>(
        &self,
        eligible: &'a [(Endpoint, Arc<State>)],
        equal_weights: bool,
        hash_cache: Option<&[HashCacheShard; HASH_CACHE_SHARDS]>,
        key: &str,
    ) -> Option<&'a (Endpoint, Arc<State>)> {
        if eligible.is_empty() {
            return None;
        }
        match &self.options.balance {
            Balance::RoundRobin => unreachable!("RoundRobin uses pool SWRR state"),
            Balance::LeastConnections => {
                // Rotate ties to avoid concentrating fresh requests on one endpoint.
                // Read each endpoint's sharded active counter once instead of per comparison.
                let offset = self.cursor.fetch_add(1, Ordering::Relaxed) as usize % eligible.len();
                let mut best_entry = &eligible[offset];
                let mut best_load = best_entry.1.active.load() as u64;
                let mut best_weight = u64::from(best_entry.0.weight);
                for i in 1..eligible.len() {
                    let entry = &eligible[(i + offset) % eligible.len()];
                    let load = entry.1.active.load() as u64;
                    let weight = u64::from(entry.0.weight);
                    if u128::from(load) * u128::from(best_weight)
                        < u128::from(best_load) * u128::from(weight)
                    {
                        best_entry = entry;
                        best_load = load;
                        best_weight = weight;
                    }
                }
                Some(best_entry)
            }
            Balance::Hash(_) | Balance::Sticky(_) => {
                let shard = hash_cache_shard(key);
                if let Some(cache_shards) = hash_cache
                    && eligible.len() > 1
                    && key.len() <= 256
                    && let Some(&idx) = cache_shards[shard]
                        .0
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(key)
                {
                    return Some(&eligible[idx]);
                }
                let mut prefix = Sha256::new();
                prefix.update(key.as_bytes());
                prefix.update([0]);
                let chosen_idx = if equal_weights {
                    // For equal positive weights, -ln((u + 1) / (2^64 + 1)) / w is strictly
                    // decreasing in u, so minimizing score is identical to maximizing u.
                    eligible
                        .iter()
                        .enumerate()
                        .map(|(idx, (_, state))| (idx, hash_u64(&prefix, state)))
                        .max_by(|(idx_a, a), (idx_b, b)| a.cmp(b).then_with(|| idx_b.cmp(idx_a)))
                        .map(|(idx, _)| idx)?
                } else {
                    eligible
                        .iter()
                        .enumerate()
                        .map(|(idx, entry)| (idx, hash_score(&prefix, entry)))
                        .min_by(|(_, a), (_, b)| a.total_cmp(b))
                        .map(|(idx, _)| idx)?
                };
                if let Some(cache_shards) = hash_cache
                    && eligible.len() > 1
                    && key.len() <= 256
                {
                    let mut cache = cache_shards[shard]
                        .0
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    if cache.len() >= HASH_CACHE_SHARD_CAP {
                        cache.clear();
                    }
                    cache.insert(key.to_owned(), chosen_idx);
                }
                Some(&eligible[chosen_idx])
            }
        }
    }

    pub(super) fn select_from_slot(
        self: &Arc<Self>,
        selection: &Selection,
        key: &str,
        worker_slot: Option<usize>,
    ) -> Option<Lease> {
        let chosen = self.choose(selection, key)?;
        self.lease_slot(chosen, worker_slot)
    }

    #[cfg(test)]
    pub(super) fn select_from(self: &Arc<Self>, selection: &Selection, key: &str) -> Option<Lease> {
        self.select_from_slot(selection, key, None)
    }

    fn ready(
        &self,
        (endpoint, state): &(Endpoint, Arc<State>),
        expires: &mut Option<Instant>,
    ) -> bool {
        self.ready_parts(endpoint, state, expires)
    }

    #[inline]
    fn ready_parts(
        &self,
        endpoint: &Endpoint,
        state: &State,
        expires: &mut Option<Instant>,
    ) -> bool {
        if endpoint.weight == 0 {
            return false;
        }
        if self.options.health.is_none() && !state.has_failures.load(Ordering::Acquire) {
            return true;
        }
        let mut health = state.health.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(until) = health.blocked_until {
            if until <= Instant::now() {
                health.blocked_until = None;
                health.failures = 0;
                state.has_failures.store(false, Ordering::Release);
            } else {
                *expires = Some(expires.map_or(until, |current| current.min(until)));
            }
        }
        health.blocked_until.is_none()
            && (self.options.health.is_none() || health.active_ok == Some(true))
    }

    #[inline]
    fn acquire_slot(&self, worker_slot: Option<usize>) -> Option<usize> {
        if self.options.max_inflight == 0 {
            Some(match worker_slot {
                Some(slot) => self.counters.active.inc_slot(slot),
                None => self.counters.active.inc(),
            })
        } else {
            let _gate = self
                .counters
                .inflight_gate
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if self.counters.active.load() >= self.options.max_inflight {
                return None;
            }
            Some(match worker_slot {
                Some(slot) => self.counters.active.inc_slot(slot),
                None => self.counters.active.inc(),
            })
        }
    }

    #[inline]
    fn lease_fixed(
        &self,
        fixed: &super::FixedEndpoint,
        worker_slot: Option<usize>,
    ) -> Option<Lease> {
        let slot = self.acquire_slot(worker_slot)?;
        fixed.state.active.inc_slot(slot);
        Some(Lease {
            address: fixed.endpoint.address,
            slot,
            inner: super::LeaseInner::Fixed(fixed.handles[slot].clone()),
        })
    }

    #[inline]
    fn lease(self: &Arc<Self>, chosen: &(Endpoint, Arc<State>)) -> Option<Lease> {
        self.lease_slot(chosen, None)
    }

    #[inline]
    fn lease_slot(
        self: &Arc<Self>,
        chosen: &(Endpoint, Arc<State>),
        worker_slot: Option<usize>,
    ) -> Option<Lease> {
        let slot = self.acquire_slot(worker_slot)?;
        chosen.1.active.inc_slot(slot);
        Some(Lease {
            address: chosen.0.address,
            slot,
            inner: super::LeaseInner::Dynamic {
                state: chosen.1.clone(),
                counters: self.counters.clone(),
            },
        })
    }
}

#[inline]
fn hash_u64(prefix: &Sha256, state: &State) -> u64 {
    // Preserve the key\0textual-address digest so existing sticky sessions keep their backend.
    let mut hash = prefix.clone();
    hash.update(state.hash_address.as_bytes());
    let bytes = hash.finalize();
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
}

fn hash_score(prefix: &Sha256, (endpoint, state): &(Endpoint, Arc<State>)) -> f64 {
    let value = hash_u64(prefix, state);
    let uniform = (value as f64 + 1.0) / (u64::MAX as f64 + 2.0);
    -uniform.ln() / f64::from(endpoint.weight)
}
