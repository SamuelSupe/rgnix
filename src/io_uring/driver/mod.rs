mod buf_ring;
mod ops;
mod probe;
mod ring;

#[cfg(test)]
pub(crate) use buf_ring::BufRing;
#[cfg(not(test))]
use buf_ring::BufRing;
pub(crate) use ops::OwnedOp;
pub(crate) use probe::probe_kernel;

use super::RuntimeConfig;
use crate::telemetry::IoUringMetrics;
use anyhow::{Result, bail};
use ops::{MultiEvent, MultiState, PostActions, RingFd, Slot, SlotState, SlotTable};
use probe::build_ring;
use ring::{ReactorState, RingCore};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{Interest, ReadBuf, unix::AsyncFd};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

static NEXT_RING_ID: AtomicU64 = AtomicU64::new(1);

const CANCEL_FLAG: u64 = 1u64 << 63;
const SUBMIT_BATCH: usize = 32;
fn max_drain_wait() -> Duration {
    static WAIT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *WAIT.get_or_init(|| {
        Duration::from_millis(crate::runtime::env_parse_clamped(
            "RGNIX_IO_URING_DRAIN_WAIT_MS",
            500u64,
            50,
            30_000,
        ))
    })
}
pub(crate) const BUF_GROUP_ID: u16 = 0;
pub(crate) const BUF_SIZE: usize = 16 * 1024;
pub(crate) const MAX_CONN_RX_BUFFERS: usize = 4;
const MIN_CONN_RX_OWNED_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_ACCEPT_QUEUE: usize = 64;
pub(crate) const MAX_ACCEPT_HARD_CAP: usize = 4096;

thread_local! {
    static WORKER_RING: RefCell<Option<Arc<WorkerRing>>> = const { RefCell::new(None) };
    static OWNER_RING_ID: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn current() -> Option<Arc<WorkerRing>> {
    WORKER_RING
        .try_with(|c| c.borrow().as_ref().filter(|r| !r.is_closed()).cloned())
        .ok()
        .flatten()
}
pub(crate) fn is_active() -> bool {
    current().is_some()
}
pub(crate) fn net_is_active() -> bool {
    current().is_some_and(|r| r.net_enabled)
}
pub(crate) fn decode_res(r: i32) -> io::Result<i32> {
    if r < 0 {
        Err(io::Error::from_raw_os_error(-r))
    } else {
        Ok(r)
    }
}
fn closed_err() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}
fn set_waker(slot: &mut Option<Waker>, cx: &Context<'_>) {
    if !slot.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
        *slot = Some(cx.waker().clone());
    }
}

pub(crate) struct WorkerRing {
    core: Mutex<Option<RingCore>>,
    ring_id: u64,
    notify: Notify,
    closed: AtomicBool,
    net_enabled: bool,
    pub(crate) openat2_enabled: bool,
    pub(crate) send_zc_enabled: bool,
    pub(crate) buf_ring_bgid: Option<u16>,
    pub(crate) metrics: Arc<IoUringMetrics>,
}

impl WorkerRing {
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    #[inline(always)]
    fn on_owner(&self) -> bool {
        OWNER_RING_ID
            .try_with(|id| id.get() == self.ring_id)
            .unwrap_or(false)
    }

    fn with_core<T>(&self, f: impl FnOnce(&mut RingCore, &mut PostActions) -> T) -> Option<T> {
        let mut post = PostActions::default();
        let out = self
            .core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .map(|c| f(c, &mut post));
        post.execute(&self.notify);
        out
    }

    pub(crate) fn submit(self: &Arc<Self>, op: OwnedOp) -> io::Result<SlotHandle> {
        if self.is_closed() {
            return Err(closed_err());
        }
        let on_owner = self.on_owner();
        let id = self
            .with_core(|core, post| {
                let id = if on_owner {
                    let id = core.submit_on_owner(op, &self.metrics)?;
                    if core.sq_len() >= SUBMIT_BATCH {
                        let _ = core.flush_and_reap(&self.metrics, post);
                    }
                    id
                } else {
                    let is_multi = op.is_multi();
                    let id = core.slots.insert(op)?;
                    core.enqueue_pending(id, is_multi);
                    id
                };
                core.maybe_wake_reactor(post);
                io::Result::Ok(id)
            })
            .ok_or_else(closed_err)??;
        Ok(SlotHandle {
            ring: self.clone(),
            op_id: Some(id),
        })
    }

    pub(crate) async fn run_batch(self: &Arc<Self>, ops: Vec<OwnedOp>) {
        if ops.is_empty() || self.is_closed() {
            return;
        }
        let on_owner = self.on_owner();
        let Some(ids) = self.with_core(|core, post| {
            let mut ids = Vec::with_capacity(ops.len());
            for op in ops {
                let is_multi = op.is_multi();
                if let Ok(id) = core.slots.insert(op) {
                    core.enqueue_pending(id, is_multi);
                    ids.push(id);
                }
            }
            if on_owner {
                let _ = core.flush_and_reap(&self.metrics, post);
            }
            core.maybe_wake_reactor(post);
            ids
        }) else {
            return;
        };
        BatchHandle {
            ring: self.clone(),
            ids,
        }
        .await;
    }

    fn drain_and_teardown(&self) {
        self.closed.store(true, Ordering::Release);
        let mut post = PostActions::default();
        if let Some(mut core) = self.core.lock().unwrap_or_else(|e| e.into_inner()).take() {
            core.pending_multi_sq.clear();
            core.pending_oneshot_sq.clear();
            let mut drained = Vec::new();
            for (i, (g, slot)) in core.slots.entries.iter_mut().enumerate() {
                let clear = if let Some(s) = slot.as_mut() {
                    match &mut s.state {
                        SlotState::Completed(r) => {
                            if *r >= 0 && s.op.returns_fd() {
                                post.fds.push(*r);
                            }
                            true
                        }
                        SlotState::SendZcNotif(_) => {
                            s.state = SlotState::Cancelled;
                            false
                        }
                        SlotState::Waiting(w) => {
                            post.wakers.extend(w.take());
                            if s.submitted {
                                // Mark Cancelled BEFORE drain loop so late OpenAt/OpenAt2 FDs close!
                                s.state = SlotState::Cancelled;
                                core.deferred_cancels
                                    .push_back(SlotTable::pack(i as u32, *g));
                                false
                            } else {
                                true
                            }
                        }
                        SlotState::Multi(ms) => {
                            drained.push(std::mem::take(&mut ms.events));
                            ms.owned_bytes = 0;
                            post.wakers.extend(ms.waker.take());
                            if s.submitted {
                                s.state = SlotState::Cancelled;
                                core.deferred_cancels
                                    .push_back(SlotTable::pack(i as u32, *g));
                                false
                            } else {
                                true
                            }
                        }
                        SlotState::Cancelled => false,
                    }
                } else {
                    false
                };
                if clear {
                    *slot = None;
                    core.slots.live = core.slots.live.saturating_sub(1);
                }
            }
            for evs in drained {
                core.discard_events(evs, &mut post);
            }
            let mut errs = 0u32;
            let deadline = Instant::now() + max_drain_wait();
            loop {
                let fatal = core.flush_and_reap(&self.metrics, &mut post);
                if core.total_inflight() == 0 || fatal {
                    break;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd: core.ring.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // Bounded poll on the io_uring fd so MAX_DRAIN_WAIT is strictly enforced
                // even when a SendZc NOTIF or slow fs op never completes.
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if rc == 0 {
                    let _ = core.reap_cqes(&self.metrics, &mut post);
                    break;
                } else if rc < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    errs += 1;
                    log::warn!("io_uring teardown poll error: {e}");
                    if errs >= 3 {
                        break;
                    }
                } else {
                    errs = 0;
                }
            }
            if core.total_inflight() > 0 {
                // Invariant I1/I2/I10: NEVER drop heap buffers or munmap BufRing while kernel I/O
                // or SendZc DMA is still active — leak RingCore to strictly prevent UAF.
                log::error!(
                    "io_uring teardown timed out/errored with {} inflight ops; leaking ring buffers to prevent UAF",
                    core.total_inflight()
                );
                std::mem::forget(core);
            } else if let Some(br) = core.buf_ring.as_mut() {
                br.unregister(&core.ring.submitter());
            }
        }
        post.execute(&self.notify);
    }

    #[cfg(test)]
    pub(crate) fn live_slots(&self) -> usize {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |c| c.slots.live)
    }

    #[cfg(test)]
    pub(crate) fn buf_ring_in_userspace(&self) -> usize {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|c| c.buf_ring.as_ref())
            .map_or(0, BufRing::in_userspace)
    }

    #[cfg(test)]
    pub(crate) fn inflight_counts(&self) -> (usize, usize, usize, usize) {
        self.core
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or((0, 0, 0, 0), |c| {
                (
                    c.inflight_oneshot,
                    c.inflight_multi,
                    c.inflight_cancels,
                    c.inflight_zc_notifs,
                )
            })
    }
}

pub(crate) struct SlotHandle {
    ring: Arc<WorkerRing>,
    op_id: Option<u64>,
}

impl SlotHandle {
    fn poll_slot<T>(
        &mut self,
        closed: T,
        f: impl FnOnce(&mut RingCore, u64) -> Option<(T, bool)>,
    ) -> Poll<T> {
        let Some(id) = self.op_id else {
            return Poll::Ready(closed);
        };
        let on_owner = self.ring.on_owner();
        let Some(out) = self.ring.with_core(|core, post| {
            if on_owner {
                if core.sq_len() >= SUBMIT_BATCH / 2 {
                    let _ = core.flush_and_reap(&self.ring.metrics, post);
                } else if !core.ring.completion().is_empty() {
                    core.reap_cqes(&self.ring.metrics, post);
                } else if core.ring.submission().taskrun() {
                    let _ = probe::submit_and_wait_eintr(&core.ring, 0);
                    core.reap_cqes(&self.ring.metrics, post);
                }
            }
            let res = f(core, id);
            if res.is_none() {
                core.maybe_wake_reactor(post);
            }
            res
        }) else {
            self.op_id = None;
            return Poll::Ready(closed);
        };
        match out {
            Some((v, done)) => {
                if done {
                    self.op_id = None;
                }
                Poll::Ready(v)
            }
            None => Poll::Pending,
        }
    }

    fn poll_multi<T>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut MultiState, Option<&mut BufRing>, bool) -> Option<T>,
    ) -> Poll<Option<T>> {
        self.poll_slot(None, |core, id| {
            let RingCore {
                slots,
                buf_ring,
                deferred_cancels,
                ..
            } = core;
            let can_publish_tail = deferred_cancels.is_empty();
            let Some(slot) = slots.get_mut(id) else {
                return Some((None, true));
            };
            let SlotState::Multi(ms) = &mut slot.state else {
                return Some((None, true));
            };
            if let Some(v) = f(ms, buf_ring.as_mut(), can_publish_tail) {
                let done = ms.finished && ms.events.is_empty() && !slot.submitted;
                if done {
                    let _ = slots.remove(id);
                }
                Some((Some(v), done))
            } else if ms.finished && ms.events.is_empty() {
                if !slot.submitted {
                    let _ = slots.remove(id);
                }
                Some((None, true))
            } else {
                set_waker(&mut ms.waker, cx);
                None
            }
        })
    }

    pub(crate) fn poll_accept(&mut self, cx: &mut Context<'_>) -> Poll<Option<i32>> {
        self.poll_multi(cx, |ms, _, _| match ms.events.pop_front()? {
            MultiEvent::Accept(r) => Some(r),
            _ => None,
        })
    }

    /// Returns `Ok(Some(n > 0))` for data, `Ok(Some(0))` for EOF, `Ok(None)` when multishot ended, `Err(e)` on error.
    pub(crate) fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<Option<usize>>> {
        self.poll_multi(cx, |ms, mut br, can_publish_tail| {
            let (mut copied, mut rec) = (0usize, false);
            while dst.remaining() > 0 {
                match ms.events.front_mut() {
                    Some(MultiEvent::RecvRing { bid, off, len }) => {
                        let (b, o, l) = (*bid, *off as usize, *len as usize);
                        let t = (l - o).min(dst.remaining());
                        if let Some(r) = br.as_deref() {
                            dst.put_slice(r.slice(b, o, o + t));
                        }
                        *off += t as u16;
                        copied += t;
                        if (*off as usize) >= l {
                            ms.events.pop_front();
                            ms.pinned = ms.pinned.saturating_sub(1);
                            if let Some(r) = br.as_deref_mut() {
                                r.recycle(b);
                                rec = true;
                            }
                        }
                    }
                    Some(MultiEvent::RecvOwned { data, off }) => {
                        let t = (data.len() - *off).min(dst.remaining());
                        dst.put_slice(&data[*off..*off + t]);
                        *off += t;
                        copied += t;
                        if *off >= data.len() {
                            ms.owned_bytes = ms.owned_bytes.saturating_sub(data.len());
                            ms.events.pop_front();
                        }
                    }
                    _ => break,
                }
            }
            if rec
                && can_publish_tail
                && let Some(r) = br
            {
                r.publish_tail_if_dirty();
            }
            if copied > 0 {
                return Some(Ok(copied));
            }
            match ms.events.front() {
                Some(MultiEvent::RecvErr(_)) => match ms.events.pop_front().unwrap() {
                    MultiEvent::RecvErr(0) => Some(Ok(0)),
                    MultiEvent::RecvErr(e) => Some(Err(io::Error::from_raw_os_error(e))),
                    _ => unreachable!(),
                },
                _ => None,
            }
        })
        .map(Option::transpose)
    }
}

impl Future for SlotHandle {
    type Output = io::Result<(i32, Option<OwnedOp>)>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_slot(Err(closed_err()), |core, id| match core.slots.get_mut(id) {
            None => Some((Err(closed_err()), true)),
            Some(slot) => match &mut slot.state {
                SlotState::Completed(r) => {
                    let r = *r;
                    Some((Ok((r, Some(core.slots.remove(id).unwrap().op))), true))
                }
                SlotState::SendZcNotif(r) => {
                    let r = *r;
                    slot.state = SlotState::Cancelled;
                    Some((Ok((r, None)), true))
                }
                SlotState::Waiting(w) => {
                    set_waker(w, cx);
                    None
                }
                _ => Some((Err(io::Error::from_raw_os_error(libc::ECANCELED)), true)),
            },
        })
    }
}

impl Drop for SlotHandle {
    fn drop(&mut self) {
        let Some(id) = self.op_id.take() else { return };
        let on_owner = self.ring.on_owner();
        self.ring
            .with_core(|core, post| core.cancel_slot(id, on_owner, &self.ring.metrics, post));
    }
}

struct BatchHandle {
    ring: Arc<WorkerRing>,
    ids: Vec<u64>,
}

impl Future for BatchHandle {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.ids.is_empty() {
            return Poll::Ready(());
        }
        let on_owner = this.ring.on_owner();
        let done = this
            .ring
            .with_core(|core, post| {
                if on_owner && !core.ring.completion().is_empty() {
                    core.reap_cqes(&this.ring.metrics, post);
                }
                let mut unexpected = Vec::new();
                this.ids.retain(|&id| match core.slots.get_mut(id) {
                    Some(slot) => match slot.state {
                        SlotState::Completed(res) => {
                            if res >= 0 && slot.op.returns_fd() {
                                post.fds.push(res);
                            }
                            post.slots.extend(core.slots.remove(id));
                            false
                        }
                        SlotState::Waiting(_) => true,
                        SlotState::SendZcNotif(_) | SlotState::Multi(_) => {
                            unexpected.push(id);
                            false
                        }
                        SlotState::Cancelled => false,
                    },
                    None => false,
                });
                for id in unexpected {
                    core.cancel_slot(id, on_owner, &this.ring.metrics, post);
                }
                if let Some(&first) = this.ids.first()
                    && let Some(Slot {
                        state: SlotState::Waiting(w),
                        ..
                    }) = core.slots.get_mut(first)
                {
                    set_waker(w, cx);
                    core.maybe_wake_reactor(post);
                    false
                } else {
                    true
                }
            })
            .unwrap_or(true);
        if done {
            this.ids.clear();
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for BatchHandle {
    fn drop(&mut self) {
        if self.ids.is_empty() {
            return;
        }
        let on_owner = self.ring.on_owner();
        self.ring.with_core(|core, post| {
            for id in self.ids.drain(..) {
                core.cancel_slot(id, on_owner, &self.ring.metrics, post);
            }
        });
    }
}

struct ReactorCleanup {
    async_fd: Option<AsyncFd<RingFd>>,
    ring: Arc<WorkerRing>,
}

impl Drop for ReactorCleanup {
    fn drop(&mut self) {
        // Mark ring closed immediately so callers fall back instead of hitting BrokenPipe forever.
        self.ring.closed.store(true, Ordering::Release);
        self.async_fd.take();
        self.ring.drain_and_teardown();
    }
}

async fn run_reactor(cleanup: ReactorCleanup) {
    while let Some((fatal, more, inflight, cq)) = cleanup.ring.with_core(|core, post| {
        core.reactor_state = ReactorState::Running;
        let fatal = core.flush_and_reap(&cleanup.ring.metrics, post);
        let more = !core.deferred_cancels.is_empty()
            || core.has_submittable_pending()
            || core.sq_len() > 0;
        let inflight = core.total_inflight() > 0;
        let cq = !core.ring.completion().is_empty();
        if !fatal && !more && !cq {
            core.reactor_state = if inflight {
                ReactorState::PollingSleep
            } else {
                ReactorState::IdleSleep
            };
        }
        (fatal, more, inflight, cq)
    }) {
        if fatal || cleanup.ring.is_closed() {
            break;
        }
        if more || cq {
            tokio::task::yield_now().await;
            continue;
        }
        if inflight {
            let Some(afd) = cleanup.async_fd.as_ref() else {
                break;
            };
            tokio::select! {
                biased;
                _ = cleanup.ring.notify.notified() => {}
                r = afd.readable() => match r {
                    Ok(mut g) => g.clear_ready(),
                    Err(e) => { log::warn!("io_uring AsyncFd error: {e}"); break; }
                }
            }
        } else {
            cleanup.ring.notify.notified().await;
        }
    }
    drop(cleanup);
}

pub(crate) struct WorkerGuard {
    ring: Arc<WorkerRing>,
    previous: Option<Arc<WorkerRing>>,
    previous_owner_id: u64,
    reactor: Option<JoinHandle<()>>,
    uninstalled: bool,
}

impl WorkerGuard {
    pub(crate) fn install(cfg: &RuntimeConfig, metrics: Arc<IoUringMetrics>) -> Result<Self> {
        super::validate_entries(cfg.entries)?;
        super::validate_buf_ring_entries(cfg.buf_ring_entries)?;
        let (ring, _) = build_ring(cfg.entries, cfg.probe.single_issuer, cfg.probe.coop_taskrun)?;
        let buf_ring = if cfg.net_active {
            match BufRing::register(&ring.submitter(), cfg.buf_ring_entries, BUF_GROUP_ID) {
                Ok(br) => Some(br),
                Err(e) if cfg.net_required => {
                    bail!(
                        "io_uring network buf ring registration ({} entries) failed under required mode: {e}",
                        cfg.buf_ring_entries
                    );
                }
                Err(e) => {
                    log::warn!("io_uring buf ring failed ({e}); disabling net");
                    None
                }
            }
        } else {
            None
        };
        let (net_enabled, buf_ring_bgid) =
            (buf_ring.is_some(), buf_ring.as_ref().map(|br| br.bgid));
        let max_conn_rx_owned_bytes = (cfg.buf_ring_entries as usize)
            .saturating_mul(BUF_SIZE)
            .max(MIN_CONN_RX_OWNED_BYTES);
        let afd = unsafe {
            AsyncFd::register_with_interest(RingFd(ring.as_raw_fd()), Interest::READABLE)
        }
        .map_err(|e| e.into_parts().1)?;
        let ring_id = NEXT_RING_ID.fetch_add(1, Ordering::Relaxed);
        let shared = Arc::new(WorkerRing {
            core: Mutex::new(Some(RingCore {
                ring,
                buf_ring,
                slots: SlotTable::default(),
                max_inflight: (cfg.entries as usize).saturating_mul(2).max(64),
                max_conn_rx_owned_bytes,
                inflight_oneshot: 0,
                inflight_multi: 0,
                inflight_cancels: 0,
                inflight_zc_notifs: 0,
                pending_multi_sq: VecDeque::new(),
                pending_oneshot_sq: VecDeque::new(),
                deferred_cancels: VecDeque::new(),
                reactor_state: ReactorState::Running,
            })),
            ring_id,
            notify: Notify::new(),
            closed: AtomicBool::new(false),
            net_enabled,
            openat2_enabled: cfg.probe.op_openat2,
            send_zc_enabled: net_enabled && cfg.send_zc,
            buf_ring_bgid,
            metrics,
        });
        let reactor = tokio::spawn(run_reactor(ReactorCleanup {
            async_fd: Some(afd),
            ring: shared.clone(),
        }));
        let previous = WORKER_RING.with(|c| c.borrow_mut().replace(shared.clone()));
        let previous_owner_id = OWNER_RING_ID.with(|c| c.replace(ring_id));
        Ok(Self {
            ring: shared,
            previous,
            previous_owner_id,
            reactor: Some(reactor),
            uninstalled: false,
        })
    }

    fn uninstall_tls(&mut self) {
        if !std::mem::replace(&mut self.uninstalled, true) {
            let prev = self.previous.take();
            let prev_id = self.previous_owner_id;
            let my_id = self.ring.ring_id;
            let _ = WORKER_RING.try_with(|c| {
                let mut cell = c.borrow_mut();
                if cell
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.ring))
                {
                    let restored = prev.filter(|p| !p.is_closed());
                    let restored_id = restored.as_ref().map_or(0, |p| {
                        if p.ring_id == prev_id {
                            prev_id
                        } else {
                            p.ring_id
                        }
                    });
                    *cell = restored;
                    let _ = OWNER_RING_ID.try_with(|id| {
                        if id.get() == my_id {
                            id.set(restored_id);
                        }
                    });
                }
            });
            self.ring.closed.store(true, Ordering::Release);
            self.ring.notify.notify_one();
        }
    }

    pub(crate) async fn shutdown(mut self) {
        self.uninstall_tls();
        if let Some(r) = self.reactor.take() {
            let _ = r.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn ring(&self) -> Arc<WorkerRing> {
        self.ring.clone()
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.uninstall_tls();
    }
}
