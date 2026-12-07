use std::{
    any::Any,
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub struct WorkerSlot {
    active: AtomicBool,
    seen_epoch: AtomicU64,
}

pub struct RcuRegistration {
    domain: Arc<RcuDomain>,
    slot: Arc<WorkerSlot>,
}

impl RcuRegistration {
    #[inline]
    pub fn quiescent(&self) {
        let epoch = self.domain.epoch.load(Ordering::Acquire);
        if self.slot.seen_epoch.load(Ordering::Relaxed) != epoch {
            self.slot.seen_epoch.store(epoch, Ordering::Release);
            self.domain.try_reclaim();
        }
    }
}

impl Drop for RcuRegistration {
    fn drop(&mut self) {
        self.slot.active.store(false, Ordering::Release);
        self.domain.try_reclaim();
    }
}

struct RetiredItem {
    epoch: u64,
    _payload: Box<dyn Any + Send + Sync>,
}

pub struct RcuDomain {
    epoch: AtomicU64,
    workers: Mutex<Vec<Arc<WorkerSlot>>>,
    retired: Mutex<VecDeque<RetiredItem>>,
}

impl Default for RcuDomain {
    fn default() -> Self {
        Self::new()
    }
}

impl RcuDomain {
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            workers: Mutex::new(Vec::new()),
            retired: Mutex::new(VecDeque::new()),
        }
    }

    #[allow(dead_code)]
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn register_worker(self: &Arc<Self>) -> RcuRegistration {
        let epoch = self.epoch.load(Ordering::Acquire);
        let slot = Arc::new(WorkerSlot {
            active: AtomicBool::new(true),
            seen_epoch: AtomicU64::new(epoch),
        });
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        workers.retain(|w| w.active.load(Ordering::Acquire));
        workers.push(slot.clone());
        RcuRegistration {
            domain: self.clone(),
            slot,
        }
    }

    pub fn advance_and_retire<T: Send + Sync + 'static>(&self, item: T) -> u64 {
        let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        {
            let mut retired = self.retired.lock().unwrap_or_else(|e| e.into_inner());
            retired.push_back(RetiredItem {
                epoch: new_epoch,
                _payload: Box::new(item),
            });
        }
        self.try_reclaim();
        new_epoch
    }

    pub fn min_active_epoch(&self) -> u64 {
        let current = self.epoch.load(Ordering::Acquire);
        let mut workers = self.workers.lock().unwrap_or_else(|e| e.into_inner());
        workers.retain(|w| w.active.load(Ordering::Acquire));
        workers
            .iter()
            .map(|w| w.seen_epoch.load(Ordering::Acquire))
            .min()
            .unwrap_or(current)
    }

    pub fn try_reclaim(&self) -> usize {
        let min_seen = self.min_active_epoch();
        let mut to_drop = Vec::new();
        {
            let mut retired = self.retired.lock().unwrap_or_else(|e| e.into_inner());
            while let Some(front) = retired.front() {
                if front.epoch <= min_seen {
                    to_drop.push(retired.pop_front().unwrap());
                } else {
                    break;
                }
            }
        }
        let count = to_drop.len();
        drop(to_drop);
        count
    }

    #[allow(dead_code)]
    pub fn retired_len(&self) -> usize {
        self.retired.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[allow(dead_code)]
    pub fn synchronize(&self, timeout: Duration) -> bool {
        let target = self.epoch.load(Ordering::Acquire);
        let deadline = Instant::now() + timeout;
        loop {
            self.try_reclaim();
            if self.min_active_epoch() >= target && self.retired_len() == 0 {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn qsbr_grace_period_reclaims_retired_items_after_quiescent_ticks() {
        let domain = Arc::new(RcuDomain::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        struct DropCounter(Arc<AtomicUsize>);
        impl Drop for DropCounter {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let w0 = domain.register_worker();
        let w1 = domain.register_worker();

        for _ in 0..50 {
            domain.advance_and_retire(DropCounter(dropped.clone()));
            w0.quiescent();
        }
        // w1 has not crossed the quiescent boundary yet; items stay buffered safely.
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(domain.retired_len(), 50);

        // Once w1 passes one quiescent tick, all 50 retired generations drop cleanly.
        w1.quiescent();
        assert_eq!(domain.retired_len(), 0);
        assert_eq!(dropped.load(Ordering::Relaxed), 50);

        // Dropping w1 removes it from active tracking so w0 advances alone.
        drop(w1);
        domain.advance_and_retire(DropCounter(dropped.clone()));
        w0.quiescent();
        assert_eq!(dropped.load(Ordering::Relaxed), 51);
        assert_eq!(domain.retired_len(), 0);
    }
}
