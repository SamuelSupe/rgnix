use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const SHARDS: usize = 64;

#[repr(align(128))]
struct Shard(AtomicUsize);

/// A process-wide request limit partitioned across cache-line-padded shards with work-stealing.
pub struct RequestBudget {
    shards: [Shard; SHARDS],
    active_shards: usize,
}

/// Holds one request slot until completion or cancellation.
pub struct RequestPermit {
    budget: Arc<RequestBudget>,
    shard: usize,
}

impl RequestBudget {
    pub fn new(limit: usize) -> Self {
        let active_shards = limit.clamp(1, SHARDS);
        let base = limit / active_shards;
        let rem = limit % active_shards;
        let shards = std::array::from_fn(|i| {
            let n = if i < active_shards {
                base + usize::from(i < rem)
            } else {
                0
            };
            Shard(AtomicUsize::new(n))
        });
        Self {
            shards,
            active_shards,
        }
    }

    pub fn available_permits(&self) -> usize {
        self.shards[..self.active_shards]
            .iter()
            .map(|s| s.0.load(Ordering::Acquire))
            .sum()
    }

    pub fn try_acquire_owned(
        self: Arc<Self>,
    ) -> Result<RequestPermit, tokio::sync::TryAcquireError> {
        self.try_acquire_worker(0)
    }

    #[inline]
    pub(crate) fn try_acquire_worker_shard(&self, worker: usize) -> Option<usize> {
        let active = self.active_shards;
        let start = if active.is_power_of_two() {
            worker & (active - 1)
        } else {
            worker % active
        };
        for offset in 0..active {
            let idx = if active.is_power_of_two() {
                (start + offset) & (active - 1)
            } else {
                (start + offset) % active
            };
            let shard = &self.shards[idx].0;
            let mut cur = shard.load(Ordering::Relaxed);
            while let Some(next) = cur.checked_sub(1) {
                match shard.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_) => return Some(idx),
                    Err(actual) => cur = actual,
                }
            }
        }
        None
    }

    #[inline]
    pub(crate) fn release_shard(&self, shard: usize) {
        self.shards[shard].0.fetch_add(1, Ordering::Release);
    }

    pub fn try_acquire_worker(
        self: Arc<Self>,
        worker: usize,
    ) -> Result<RequestPermit, tokio::sync::TryAcquireError> {
        match self.try_acquire_worker_shard(worker) {
            Some(shard) => Ok(RequestPermit {
                budget: self,
                shard,
            }),
            None => Err(tokio::sync::TryAcquireError::NoPermits),
        }
    }
}

impl Drop for RequestPermit {
    fn drop(&mut self) {
        self.budget.shards[self.shard]
            .0
            .fetch_add(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_requests_preserve_the_global_limit_and_restore_slots() {
        let budget = Arc::new(RequestBudget::new(4));
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let budget = budget.clone();
                let active = &active;
                scope.spawn(move || {
                    for _ in 0..1000 {
                        let permit = loop {
                            if let Ok(permit) = budget.clone().try_acquire_owned() {
                                break permit;
                            }
                            std::thread::yield_now();
                        };
                        assert!(active.fetch_add(1, Ordering::SeqCst) < 4);
                        std::thread::yield_now();
                        active.fetch_sub(1, Ordering::SeqCst);
                        drop(permit);
                    }
                });
            }
        });
        assert_eq!(active.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), 4);
        let permits: Vec<_> = (0..4)
            .map(|_| budget.clone().try_acquire_owned().ok().unwrap())
            .collect();
        assert!(budget.clone().try_acquire_owned().is_err());
        drop(permits);
        assert_eq!(budget.available_permits(), 4);
    }
}
