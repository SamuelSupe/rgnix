use super::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const HASH_CACHE_CAP: usize = 4096;

#[derive(Debug)]
pub(super) struct Selection {
    endpoints: Vec<(Endpoint, Arc<State>)>,
    cumulative_weights: Vec<u64>,
    // Bounded exact-assignment cache per Selection generation; cleared automatically
    // whenever `health_revision` or endpoint membership rebuilds `Selection`.
    hash_cache: Mutex<HashMap<String, usize>>,
    revision: u64,
    expires: Option<Instant>,
}

impl Selection {
    fn new(backend: &Backend, endpoints: &[(Endpoint, Arc<State>)], revision: u64) -> Self {
        let mut result = Self {
            endpoints: Vec::with_capacity(endpoints.len()),
            cumulative_weights: Vec::with_capacity(endpoints.len()),
            hash_cache: Mutex::new(HashMap::new()),
            revision,
            expires: None,
        };
        let mut total = 0;
        for entry in endpoints {
            if backend.ready(entry, &mut result.expires) {
                total += u64::from(entry.0.weight);
                result.cumulative_weights.push(total);
                result.endpoints.push(entry.clone());
            }
        }
        result
    }
}

impl Backend {
    pub fn replace_lease_excluding(
        self: &Arc<Self>,
        mut current: Lease,
        key: &str,
        excluded: &[SocketAddr],
    ) -> std::result::Result<Lease, Lease> {
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let endpoints = pool
            .endpoints
            .iter()
            .filter(|(e, _)| !excluded.contains(&e.address))
            .cloned()
            .collect::<Vec<_>>();
        let selection = Selection::new(
            self,
            &endpoints,
            self.counters.health_revision.load(Ordering::Acquire),
        );
        let Some(chosen) = self.choose(&selection, key) else {
            return Err(current);
        };
        chosen.1.active.shards[current.slot]
            .0
            .fetch_add(1, Ordering::Relaxed);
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
        let pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let endpoints = pool
            .endpoints
            .iter()
            .filter(|(e, _)| !excluded.contains(&e.address))
            .cloned()
            .collect::<Vec<_>>();
        let selection = Selection::new(
            self,
            &endpoints,
            self.counters.health_revision.load(Ordering::Acquire),
        );
        self.select_from(&selection, key)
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
            pool.selection = Some(Arc::new(Selection::new(self, &pool.endpoints, revision)));
        }
        let selection = pool.selection.as_ref().unwrap();
        if matches!(self.options.balance, Balance::Hash(_) | Balance::Sticky(_)) {
            let selection = selection.clone();
            drop(pool);
            self.select_from(&selection, key)
        } else {
            // Least-connections selection and reservation stay under the same lock.
            self.select_from(selection, key)
        }
    }

    fn choose<'a>(
        &self,
        selection: &'a Selection,
        key: &str,
    ) -> Option<&'a (Endpoint, Arc<State>)> {
        let total = selection.cumulative_weights.last()?;
        let eligible = &selection.endpoints;
        match &self.options.balance {
            Balance::RoundRobin => {
                let n = self.cursor.fetch_add(1, Ordering::Relaxed) % total;
                let index = selection
                    .cumulative_weights
                    .partition_point(|end| *end <= n);
                Some(&eligible[index])
            }
            Balance::LeastConnections => {
                // Rotate ties to avoid concentrating fresh requests on one endpoint.
                let offset = self.cursor.fetch_add(1, Ordering::Relaxed) as usize % eligible.len();
                (0..eligible.len())
                    .map(|i| &eligible[(i + offset) % eligible.len()])
                    .min_by(|(a, sa), (b, sb)| {
                        (sa.active.load() as u64 * u64::from(b.weight))
                            .cmp(&(sb.active.load() as u64 * u64::from(a.weight)))
                    })
            }
            Balance::Hash(_) | Balance::Sticky(_) => {
                if eligible.len() > 1
                    && key.len() <= 256
                    && let Some(&idx) = selection
                        .hash_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(key)
                {
                    return Some(&eligible[idx]);
                }
                let mut prefix = Sha256::new();
                prefix.update(key.as_bytes());
                prefix.update([0]);
                let chosen_idx = eligible
                    .iter()
                    .enumerate()
                    .map(|(idx, entry)| (idx, hash_score(&prefix, entry)))
                    .min_by(|(_, a), (_, b)| a.total_cmp(b))
                    .map(|(idx, _)| idx)?;
                if eligible.len() > 1 && key.len() <= 256 {
                    let mut cache = selection
                        .hash_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if cache.len() >= HASH_CACHE_CAP {
                        cache.clear();
                    }
                    cache.insert(key.to_owned(), chosen_idx);
                }
                Some(&eligible[chosen_idx])
            }
        }
    }

    pub(super) fn select_from(self: &Arc<Self>, selection: &Selection, key: &str) -> Option<Lease> {
        let chosen = self.choose(selection, key)?;
        self.lease(chosen)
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
            let _gate = self.inflight_gate.lock().unwrap_or_else(|e| e.into_inner());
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
        fixed.state.active.shards[slot]
            .0
            .fetch_add(1, Ordering::Relaxed);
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
        chosen.1.active.shards[slot]
            .0
            .fetch_add(1, Ordering::Relaxed);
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

fn hash_score(prefix: &Sha256, (endpoint, state): &(Endpoint, Arc<State>)) -> f64 {
    // Preserve the key\0textual-address digest so existing sticky sessions keep their backend.
    let mut hash = prefix.clone();
    hash.update(state.hash_address.as_bytes());
    let bytes = hash.finalize();
    let value = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let uniform = (value as f64 + 1.0) / (u64::MAX as f64 + 2.0);
    -uniform.ln() / f64::from(endpoint.weight)
}
