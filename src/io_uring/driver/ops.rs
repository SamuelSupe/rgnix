use super::buf_ring::{BufRing, recycle_buf};
use super::{MAX_ACCEPT_HARD_CAP, MAX_ACCEPT_QUEUE, MAX_CONN_RX_BUFFERS};
use crate::io_uring::fs::FileOwner;
use crate::telemetry::IoUringMetrics;
use bytes::Bytes;
use io_uring::{cqueue, opcode, squeue, types};
use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::task::Waker;
use tokio::sync::Notify;

pub(super) struct RingFd(pub(super) RawFd);
impl AsRawFd for RingFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

pub(super) enum MultiEvent {
    Accept(i32),
    RecvRing { bid: u16, off: u16, len: u16 },
    RecvOwned { data: Vec<u8>, off: usize },
    RecvErr(i32), // 0 = EOF, >0 = positive errno
}

#[derive(Default)]
pub(super) struct MultiState {
    pub(super) events: VecDeque<MultiEvent>,
    pub(super) pinned: usize,
    pub(super) owned_bytes: usize,
    pub(super) finished: bool,
    pub(super) paused: bool,
    pub(super) waker: Option<Waker>,
}

impl MultiState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_cqe(
        &mut self,
        is_acc: bool,
        res: i32,
        flags: u32,
        more: bool,
        max_rx_owned_bytes: usize,
        br: &mut Option<BufRing>,
        m: &IoUringMetrics,
        post: &mut PostActions,
        errs: &mut u64,
        rec: &mut bool,
    ) -> bool {
        let mut pause = false;
        if is_acc {
            if res >= 0 {
                if self.events.len() >= MAX_ACCEPT_HARD_CAP {
                    m.accept_drops.inc();
                    *errs += 1;
                    post.fds.push(res);
                } else {
                    m.accepts.inc();
                    self.events.push_back(MultiEvent::Accept(res));
                }
                if self.events.len() >= MAX_ACCEPT_QUEUE && more && !self.paused {
                    self.paused = true;
                    pause = true;
                }
            } else if res != -libc::ECANCELED {
                if !matches!(
                    -res,
                    libc::EINTR | libc::ECONNABORTED | libc::EAGAIN | libc::ECONNRESET
                ) {
                    *errs += 1;
                }
                self.events.push_back(MultiEvent::Accept(res));
            }
        } else {
            // Per Linux io_uring buffer-ring rules, any CQE carrying IORING_CQE_F_BUFFER transfers
            // buffer ownership to userspace regardless of `res`; track whether we kept `bid`.
            let selected_bid = cqueue::buffer_select(flags);
            let mut kept_bid = false;
            if res > 0
                && let Some(bid) = selected_bid
                && let Some(ring) = br.as_mut()
                && ring.acquire(bid, res as usize)
            {
                m.recv_bytes.inc_by(res as u64);
                if self.pinned >= MAX_CONN_RX_BUFFERS {
                    if self.owned_bytes.saturating_add(res as usize) > max_rx_owned_bytes {
                        self.events.push_back(MultiEvent::RecvErr(libc::ENOMEM));
                    } else {
                        let data = ring.slice(bid, 0, res as usize).to_vec();
                        self.owned_bytes += data.len();
                        self.events
                            .push_back(MultiEvent::RecvOwned { data, off: 0 });
                    }
                    ring.recycle(bid);
                    *rec = true;
                    kept_bid = true;
                } else {
                    self.pinned += 1;
                    self.events.push_back(MultiEvent::RecvRing {
                        bid,
                        off: 0,
                        len: res as u16,
                    });
                    kept_bid = true;
                }
                if self.pinned >= MAX_CONN_RX_BUFFERS && more && !self.paused {
                    self.paused = true;
                    pause = true;
                }
            } else if res > 0 {
                // Fail closed: kernel reported positive bytes without a valid buffer selection;
                // never silently discard TCP payload bytes.
                *errs += 1;
                self.events.push_back(MultiEvent::RecvErr(libc::EIO));
            } else if res == 0 {
                self.events.push_back(MultiEvent::RecvErr(0));
            } else if res == -libc::ENOBUFS {
                m.buf_ring_enobufs.inc();
                self.events.push_back(MultiEvent::RecvErr(libc::ENOBUFS));
            } else if res < 0 && res != -libc::ECANCELED {
                if !matches!(
                    -res,
                    libc::EINTR
                        | libc::EAGAIN
                        | libc::ECONNRESET
                        | libc::EPIPE
                        | libc::ESHUTDOWN
                        | libc::ENOTCONN
                ) {
                    *errs += 1;
                }
                self.events.push_back(MultiEvent::RecvErr(-res));
            }
            if !kept_bid && let Some(bid) = selected_bid {
                recycle_buf(br, bid, rec);
            }
        }
        self.finished |= !more;
        post.wakers.extend(self.waker.take());
        pause
    }
}

pub(crate) enum OwnedOp {
    Read(FileOwner, u64, Vec<u8>, usize),
    Write(FileOwner, u64, Bytes),
    Fsync(Arc<std::fs::File>),
    UnlinkAt(CString),
    OpenAt(CString),
    OpenAt2(Arc<std::fs::File>, CString, Box<types::OpenHow>),
    AcceptMulti(Arc<OwnedFd>),
    RecvMulti(Arc<OwnedFd>, u16),
    SendZc(Option<Arc<OwnedFd>>, Bytes),
    PollAdd(Arc<OwnedFd>, u32),
}

impl OwnedOp {
    pub(super) fn returns_fd(&self) -> bool {
        matches!(self, Self::OpenAt(_) | Self::OpenAt2(..))
    }

    pub(super) fn is_multi(&self) -> bool {
        matches!(self, Self::AcceptMulti(_) | Self::RecvMulti(..))
    }

    pub(super) fn build_sqe(&mut self, id: u64) -> squeue::Entry {
        use opcode::*;
        let fd = types::Fd;
        let cwd = fd(libc::AT_FDCWD);
        let e = match self {
            Self::Read(f, o, b, n) => Read::new(
                fd(f.as_ref().borrow().as_raw_fd()),
                b.as_mut_ptr(),
                *n as u32,
            )
            .offset(*o)
            .build(),
            Self::Write(f, o, d) => Write::new(
                fd(f.as_ref().borrow().as_raw_fd()),
                d.as_ptr(),
                d.len() as u32,
            )
            .offset(*o)
            .build(),
            Self::Fsync(f) => Fsync::new(fd(f.as_raw_fd())).build(),
            Self::UnlinkAt(p) => UnlinkAt::new(cwd, p.as_ptr()).build(),
            Self::OpenAt(p) => OpenAt::new(cwd, p.as_ptr())
                .flags(libc::O_RDONLY | libc::O_CLOEXEC)
                .build(),
            Self::OpenAt2(d, p, h) => {
                OpenAt2::new(fd(d.as_raw_fd()), p.as_ptr(), &**h as *const _).build()
            }
            Self::AcceptMulti(l) => AcceptMulti::new(fd(l.as_raw_fd()))
                .flags(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
                .build(),
            Self::RecvMulti(f, g) => RecvMulti::new(fd(f.as_raw_fd()), *g).build(),
            Self::SendZc(f, d) => SendZc::new(
                fd(f.as_ref().expect("SendZc fd present at submit").as_raw_fd()),
                d.as_ptr(),
                d.len() as u32,
            )
            .flags(libc::MSG_NOSIGNAL)
            .build(),
            Self::PollAdd(f, m) => PollAdd::new(fd(f.as_raw_fd()), *m).build(),
        };
        e.user_data(id)
    }
}

pub(super) enum SlotState {
    Waiting(Option<Waker>),
    Completed(i32),
    SendZcNotif(i32),
    Multi(MultiState),
    Cancelled,
}

pub(super) struct Slot {
    pub(super) op: OwnedOp,
    pub(super) state: SlotState,
    pub(super) submitted: bool,
}

#[derive(Default)]
pub(super) struct SlotTable {
    pub(super) entries: Vec<(u32, Option<Slot>)>,
    free: Vec<u32>,
    pub(super) live: usize,
}

impl SlotTable {
    pub(super) fn pack(i: u32, g: u32) -> u64 {
        ((i as u64) << 32) | (g as u64)
    }

    pub(super) fn insert(&mut self, op: OwnedOp) -> io::Result<u64> {
        let state = if op.is_multi() {
            SlotState::Multi(MultiState::default())
        } else {
            SlotState::Waiting(None)
        };
        let slot = Slot {
            op,
            state,
            submitted: false,
        };
        if let Some(i) = self.free.pop() {
            let e = &mut self.entries[i as usize];
            e.1 = Some(slot);
            self.live += 1;
            return Ok(Self::pack(i, e.0));
        }
        let i = u32::try_from(self.entries.len())
            .ok()
            .filter(|&x| x < (1 << 31))
            .ok_or_else(|| io::Error::other("slots full"))?;
        self.entries.push((1, Some(slot)));
        self.live += 1;
        Ok(Self::pack(i, 1))
    }

    pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut Slot> {
        let e = self.entries.get_mut((id >> 32) as usize)?;
        (e.0 == id as u32).then_some(e.1.as_mut()?)
    }

    pub(super) fn remove(&mut self, id: u64) -> Option<Slot> {
        let i = (id >> 32) as usize;
        let e = self.entries.get_mut(i)?;
        if e.0 != id as u32 {
            return None;
        }
        let s = e.1.take()?;
        e.0 = e.0.wrapping_add(1).max(1);
        self.free.push(i as u32);
        self.live -= 1;
        Some(s)
    }
}

#[derive(Default)]
pub(super) struct PostActions {
    pub(super) wakers: Vec<Waker>,
    pub(super) fds: Vec<RawFd>,
    pub(super) owned_fds: Vec<Arc<OwnedFd>>,
    pub(super) slots: Vec<Slot>,
    pub(super) notify: bool,
}

impl PostActions {
    #[inline]
    pub(super) fn execute(self, notify: &Notify) {
        if !self.fds.is_empty() {
            for fd in self.fds {
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
        if !self.owned_fds.is_empty() {
            drop(self.owned_fds);
        }
        if !self.slots.is_empty() {
            drop(self.slots);
        }
        if self.notify {
            notify.notify_one();
        }
        if !self.wakers.is_empty() {
            for w in self.wakers {
                w.wake();
            }
        }
    }
}
