use super::CANCEL_FLAG;
use super::buf_ring::{BufRing, recycle_buf};
use super::ops::{MultiEvent, OwnedOp, PostActions, SlotState, SlotTable};
use super::probe::submit_and_wait_eintr;
use crate::telemetry::IoUringMetrics;
use io_uring::{IoUring, cqueue, opcode, squeue};
use std::collections::VecDeque;
use std::io;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReactorState {
    Running,
    IdleSleep,
    PollingSleep,
}

pub(super) struct RingCore {
    pub(super) ring: IoUring, // Invariant I10: drops BEFORE `buf_ring` (munmap after close).
    pub(super) buf_ring: Option<BufRing>,
    pub(super) slots: SlotTable,
    pub(super) max_inflight: usize,
    pub(super) max_conn_rx_owned_bytes: usize,
    // Separate persistent multishot ops and SendZc NOTIF tails from one-shot ops so idle
    // connections or unacked zerocopy skbs never deadlock worker one-shot I/O.
    pub(super) inflight_oneshot: usize,
    pub(super) inflight_multi: usize,
    pub(super) inflight_cancels: usize,
    pub(super) inflight_zc_notifs: usize,
    pub(super) pending_multi_sq: VecDeque<u64>,
    pub(super) pending_oneshot_sq: VecDeque<u64>,
    pub(super) deferred_cancels: VecDeque<u64>,
    pub(super) reactor_state: ReactorState,
}

#[inline]
fn dec_inflight(inflight_multi: &mut usize, inflight_oneshot: &mut usize, is_multi: bool) {
    let slot = if is_multi {
        inflight_multi
    } else {
        inflight_oneshot
    };
    *slot = slot.saturating_sub(1);
}

impl RingCore {
    pub(super) fn sq_len(&mut self) -> usize {
        self.ring.submission().len()
    }

    pub(super) fn total_inflight(&self) -> usize {
        self.inflight_oneshot
            + self.inflight_multi
            + self.inflight_cancels
            + self.inflight_zc_notifs
    }

    pub(super) fn discard_events(&mut self, events: VecDeque<MultiEvent>, post: &mut PostActions) {
        let mut rec = false;
        for ev in events {
            match ev {
                MultiEvent::Accept(fd) if fd >= 0 => post.fds.push(fd),
                MultiEvent::RecvRing { bid, .. } => recycle_buf(&mut self.buf_ring, bid, &mut rec),
                _ => {}
            }
        }
        if rec
            && self.deferred_cancels.is_empty()
            && let Some(br) = self.buf_ring.as_mut()
        {
            br.publish_tail_if_dirty();
        }
    }

    fn push_sqe_uncounted(&mut self, e: &squeue::Entry, is_cancel: bool, is_multi: bool) -> bool {
        let mut sq = self.ring.submission();
        if sq.is_full() || unsafe { sq.push(e) }.is_err() {
            return false;
        }
        if is_cancel {
            self.inflight_cancels += 1;
        } else if is_multi {
            self.inflight_multi += 1;
        } else {
            self.inflight_oneshot += 1;
        }
        true
    }

    pub(super) fn enqueue_pending(&mut self, id: u64, is_multi: bool) {
        if is_multi {
            self.pending_multi_sq.push_back(id);
        } else {
            self.pending_oneshot_sq.push_back(id);
        }
    }

    /// Owner-thread fast path: when no deferred cancels or earlier pending SQEs are queued,
    /// push directly into the submission ring without touching `pending_*_sq` or re-looking up `slots`.
    pub(super) fn submit_on_owner(&mut self, op: OwnedOp, m: &IoUringMetrics) -> io::Result<u64> {
        let is_multi = op.is_multi();
        let id = self.slots.insert(op)?;
        let can_direct = self.deferred_cancels.is_empty()
            && (is_multi
                || (self.pending_multi_sq.is_empty()
                    && self.pending_oneshot_sq.is_empty()
                    && self.inflight_oneshot < self.max_inflight))
            && (!is_multi || self.pending_multi_sq.is_empty());
        if can_direct {
            let e = self.slots.get_mut(id).unwrap().op.build_sqe(id);
            if self.push_sqe_uncounted(&e, false, is_multi) {
                self.slots.get_mut(id).unwrap().submitted = true;
                m.submissions.inc();
                return Ok(id);
            }
        }
        self.enqueue_pending(id, is_multi);
        self.drain_sq(m);
        Ok(id)
    }

    pub(super) fn has_submittable_pending(&self) -> bool {
        !self.pending_multi_sq.is_empty()
            || (!self.pending_oneshot_sq.is_empty() && self.inflight_oneshot < self.max_inflight)
    }

    fn try_submit_pending(&mut self, id: u64, is_multi: bool, pushed: &mut u64) -> bool {
        let Some(slot) = self.slots.get_mut(id) else {
            return true;
        };
        if matches!(slot.state, SlotState::Cancelled) {
            let _ = self.slots.remove(id);
            return true;
        }
        let e = slot.op.build_sqe(id);
        if self.push_sqe_uncounted(&e, false, is_multi) {
            self.slots.get_mut(id).unwrap().submitted = true;
            *pushed += 1;
            true
        } else {
            false
        }
    }

    fn drain_cancels(&mut self, pushed: &mut u64) -> bool {
        while let Some(cid) = self.deferred_cancels.pop_front() {
            if !self.slots.get_mut(cid).is_some_and(|s| s.submitted) {
                continue;
            }
            let e = opcode::AsyncCancel::new(cid)
                .build()
                .user_data(CANCEL_FLAG | cid);
            if !self.push_sqe_uncounted(&e, true, false) {
                self.deferred_cancels.push_front(cid);
                return false;
            }
            *pushed += 1;
        }
        true
    }

    pub(super) fn drain_sq(&mut self, m: &IoUringMetrics) {
        let mut pushed = 0u64;
        if !self.drain_cancels(&mut pushed) {
            if pushed > 0 {
                m.submissions.inc_by(pushed);
            }
            return;
        }
        while let Some(id) = self.pending_multi_sq.pop_front() {
            if !self.try_submit_pending(id, true, &mut pushed) {
                self.pending_multi_sq.push_front(id);
                if pushed > 0 {
                    m.submissions.inc_by(pushed);
                }
                return;
            }
        }
        while self.inflight_oneshot < self.max_inflight {
            let Some(id) = self.pending_oneshot_sq.pop_front() else {
                break;
            };
            if !self.try_submit_pending(id, false, &mut pushed) {
                self.pending_oneshot_sq.push_front(id);
                break;
            }
        }
        if pushed > 0 {
            m.submissions.inc_by(pushed);
        }
    }

    /// Returns `true` if `ring.submit()` encountered a fatal/persistent OS error with SQEs stuck.
    pub(super) fn flush_and_reap(&mut self, m: &IoUringMetrics, post: &mut PostActions) -> bool {
        self.drain_sq(m);
        let mut fatal = false;
        if self.sq_len() > 0 {
            loop {
                match self.ring.submit() {
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if e.raw_os_error() == Some(libc::EBUSY) && self.reap_cqes(m, post) > 0 => {
                    }
                    Err(e) => {
                        log::warn!("io_uring submit failed: {e}");
                        m.errors.inc();
                        if matches!(
                            e.raw_os_error(),
                            Some(libc::EBADF | libc::EEXIST | libc::EFAULT | libc::EINVAL)
                        ) && self.sq_len() > 0
                        {
                            fatal = true;
                        }
                        break;
                    }
                }
            }
        }
        // Once all deferred cancels have been submitted into the kernel, flush any recycled
        // BufRing tail that was held back to preserve AsyncCancel -> publish_tail ordering.
        if self.deferred_cancels.is_empty()
            && self.sq_len() == 0
            && let Some(br) = self.buf_ring.as_mut()
        {
            br.publish_tail_if_dirty();
        }
        self.reap_cqes(m, post);
        fatal
    }

    pub(super) fn reap_cqes(&mut self, m: &IoUringMetrics, post: &mut PostActions) -> usize {
        let (mut reaped, mut done_ops, mut errs, mut rec) = (0usize, 0u64, 0u64, false);
        let mut pause_ids = Vec::new();
        {
            let cq = self.ring.completion();
            if cq.is_empty() {
                return 0;
            }
            for cqe in cq {
                let (id, res, flags) = (cqe.user_data(), cqe.result(), cqe.flags());
                reaped += 1;
                if (id & CANCEL_FLAG) != 0 {
                    self.inflight_cancels = self.inflight_cancels.saturating_sub(1);
                    continue;
                }
                let (is_notif, more) = (cqueue::notif(flags), cqueue::more(flags));
                if is_notif {
                    self.inflight_zc_notifs = self.inflight_zc_notifs.saturating_sub(1);
                    if let Some(s) = self.slots.get_mut(id) {
                        match s.state {
                            SlotState::Cancelled => post.slots.extend(self.slots.remove(id)),
                            SlotState::SendZcNotif(orig) => {
                                s.submitted = false;
                                s.state = SlotState::Completed(orig);
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
                done_ops += 1;
                let Some(slot) = self.slots.get_mut(id) else {
                    if let Some(b) = cqueue::buffer_select(flags) {
                        recycle_buf(&mut self.buf_ring, b, &mut rec);
                    }
                    if !more {
                        self.inflight_oneshot = self.inflight_oneshot.saturating_sub(1);
                    }
                    continue;
                };
                let is_multi = slot.op.is_multi();
                if matches!(slot.state, SlotState::Cancelled) {
                    if matches!(slot.op, OwnedOp::AcceptMulti(_)) && res >= 0 {
                        post.fds.push(res);
                    } else if matches!(slot.op, OwnedOp::RecvMulti(..))
                        && let Some(b) = cqueue::buffer_select(flags)
                    {
                        recycle_buf(&mut self.buf_ring, b, &mut rec);
                    } else if let OwnedOp::SendZc(fd_opt, _) = &mut slot.op {
                        // Release Arc<OwnedFd> on CQE #1 so UringTcpStream::drop can close(fd)
                        // and trigger SO_LINGER(0) + timely NOTIF instead of circular wait.
                        post.owned_fds.extend(fd_opt.take());
                        if more {
                            self.inflight_oneshot = self.inflight_oneshot.saturating_sub(1);
                            self.inflight_zc_notifs += 1;
                        }
                    }
                    if !more {
                        dec_inflight(
                            &mut self.inflight_multi,
                            &mut self.inflight_oneshot,
                            is_multi,
                        );
                        if res >= 0 && slot.op.returns_fd() {
                            post.fds.push(res);
                        }
                        post.slots.extend(self.slots.remove(id));
                    }
                    continue;
                }
                let is_zc = matches!(slot.op, OwnedOp::SendZc(..));
                if let OwnedOp::SendZc(fd_opt, _) = &mut slot.op {
                    // Kernel no longer references the userspace FD after CQE #1; only `Bytes`
                    // must remain pinned until CQE #2 (`is_notif`).
                    post.owned_fds.extend(fd_opt.take());
                }
                if !more && !is_zc {
                    slot.submitted = false;
                    dec_inflight(
                        &mut self.inflight_multi,
                        &mut self.inflight_oneshot,
                        is_multi,
                    );
                }
                let is_acc = matches!(slot.op, OwnedOp::AcceptMulti(_));
                if let SlotState::Multi(ms) = &mut slot.state {
                    if ms.push_cqe(
                        is_acc,
                        res,
                        flags,
                        more,
                        self.max_conn_rx_owned_bytes,
                        &mut self.buf_ring,
                        m,
                        post,
                        &mut errs,
                        &mut rec,
                    ) {
                        pause_ids.push(id);
                    }
                    continue;
                }
                if res < 0
                    && res != -libc::ECANCELED
                    && !(is_zc
                        && matches!(
                            -res,
                            libc::EINTR
                                | libc::EAGAIN
                                | libc::ECONNRESET
                                | libc::EPIPE
                                | libc::ESHUTDOWN
                                | libc::ENOTCONN
                        ))
                {
                    errs += 1;
                }
                let next = if is_zc && more {
                    self.inflight_oneshot = self.inflight_oneshot.saturating_sub(1);
                    self.inflight_zc_notifs += 1;
                    SlotState::SendZcNotif(res)
                } else {
                    if is_zc {
                        slot.submitted = false;
                        self.inflight_oneshot = self.inflight_oneshot.saturating_sub(1);
                    }
                    SlotState::Completed(res)
                };
                if let SlotState::Waiting(w) = std::mem::replace(&mut slot.state, next) {
                    post.wakers.extend(w);
                }
            }
        }
        // Submit ALL pause AsyncCancels BEFORE publishing recycled BufRing tail so the kernel
        // cancels throttled RecvMulti/AcceptMulti ops before refilling them with recycled buffers.
        let mut cancels_flushed = self.deferred_cancels.is_empty();
        if !pause_ids.is_empty() {
            self.deferred_cancels.extend(pause_ids);
            let mut pushed = 0u64;
            loop {
                let drained_all = self.drain_cancels(&mut pushed);
                if self.sq_len() == 0 {
                    cancels_flushed = drained_all;
                    break;
                }
                if submit_and_wait_eintr(&self.ring, 0).is_err() {
                    cancels_flushed = false;
                    break;
                }
                if drained_all && self.deferred_cancels.is_empty() {
                    cancels_flushed = true;
                    break;
                }
            }
            if pushed > 0 {
                m.submissions.inc_by(pushed);
            }
        }
        if rec
            && cancels_flushed
            && let Some(br) = self.buf_ring.as_mut()
        {
            br.publish_tail_if_dirty();
        }
        if done_ops > 0 {
            m.completions.inc_by(done_ops);
        }
        if errs > 0 {
            m.errors.inc_by(errs);
        }
        if reaped > 0 {
            self.maybe_wake_reactor(post);
        }
        reaped
    }

    pub(super) fn cancel_slot(
        &mut self,
        id: u64,
        on_owner: bool,
        m: &IoUringMetrics,
        post: &mut PostActions,
    ) {
        let Some(slot) = self.slots.get_mut(id) else {
            return;
        };
        let mut drained = VecDeque::new();
        let cancel_inflight = match &mut slot.state {
            SlotState::Completed(r) => {
                if *r >= 0 && slot.op.returns_fd() {
                    post.fds.push(*r);
                }
                post.slots.extend(self.slots.remove(id));
                false
            }
            SlotState::SendZcNotif(_) => {
                slot.state = SlotState::Cancelled;
                false
            }
            SlotState::Waiting(_) if !slot.submitted => {
                m.cancelled.inc();
                let _ = self.slots.remove(id);
                false
            }
            SlotState::Waiting(_) => {
                slot.state = SlotState::Cancelled;
                m.cancelled.inc();
                true
            }
            SlotState::Multi(ms) => {
                drained = std::mem::take(&mut ms.events);
                ms.owned_bytes = 0;
                if ms.finished || !slot.submitted {
                    let _ = self.slots.remove(id);
                    false
                } else {
                    slot.state = SlotState::Cancelled;
                    m.cancelled.inc();
                    true
                }
            }
            SlotState::Cancelled => false,
        };
        if cancel_inflight {
            self.deferred_cancels.push_back(id);
            if on_owner {
                self.drain_sq(m);
            }
            self.maybe_wake_reactor(post);
        }
        if !drained.is_empty() {
            self.discard_events(drained, post);
        }
    }

    pub(super) fn maybe_wake_reactor(&mut self, post: &mut PostActions) {
        let sq = self.sq_len() > 0
            || !self.deferred_cancels.is_empty()
            || self.has_submittable_pending();
        let need = match self.reactor_state {
            ReactorState::Running => false,
            ReactorState::PollingSleep => sq,
            ReactorState::IdleSleep => sq || self.total_inflight() > 0,
        };
        if need {
            self.reactor_state = ReactorState::Running;
            post.notify = true;
        }
    }
}
