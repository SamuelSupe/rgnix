use super::{Mode, ProbeReport, RuntimeConfig};
use crate::telemetry::IoUringMetrics;
use anyhow::{Result, bail};
use bytes::Bytes;
use io_uring::{IoUring, Probe, Submitter, cqueue, opcode, squeue, types};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::CString;
use std::future::Future;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread::ThreadId;
use std::time::{Duration, Instant};
use tokio::io::{Interest, ReadBuf, unix::AsyncFd};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const CANCEL_FLAG: u64 = 1u64 << 63;
const SUBMIT_BATCH: usize = 32;
const MAX_DRAIN_WAIT: Duration = Duration::from_millis(500);
pub(crate) const BUF_GROUP_ID: u16 = 0;
pub(crate) const BUF_SIZE: usize = 16 * 1024;
pub(crate) const MAX_CONN_RX_BUFFERS: usize = 4;
const MIN_CONN_RX_OWNED_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const MAX_ACCEPT_QUEUE: usize = 64;
pub(crate) const MAX_ACCEPT_HARD_CAP: usize = 4096;

thread_local! {
    static WORKER_RING: RefCell<Option<Arc<WorkerRing>>> = const { RefCell::new(None) };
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
fn recycle_buf(br: &mut Option<BufRing>, bid: u16, rec: &mut bool) {
    if let Some(b) = br.as_mut() {
        b.recycle(bid);
        *rec = true;
    }
}

// ---- Provided Buffer Ring (owned exclusively by RingCore; zero Arc / extra Mutex) ----

fn mmap_anon(len: usize) -> io::Result<(*mut u8, usize)> {
    let pg = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    let sz = len.checked_add(pg - 1).ok_or(io::ErrorKind::InvalidInput)? & !(pg - 1);
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok((p.cast(), sz))
    }
}

pub(crate) struct BufRing {
    ring: (*mut types::BufRingEntry, usize),
    backing: (*mut u8, usize),
    entries: u16,
    bgid: u16,
    tail: u16,
    unreg: bool,
    #[cfg(test)]
    in_userspace: usize,
}
unsafe impl Send for BufRing {}
impl Drop for BufRing {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ring.0.cast(), self.ring.1);
            libc::munmap(self.backing.0.cast(), self.backing.1);
        }
    }
}
impl BufRing {
    pub(crate) fn register(sub: &Submitter<'_>, entries: u16, bgid: u16) -> io::Result<Self> {
        if !entries.is_power_of_two() || !(2..=4096).contains(&entries) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (rp, rl) = mmap_anon(entries as usize * size_of::<types::BufRingEntry>())?;
        let (bp, bl) = mmap_anon(entries as usize * BUF_SIZE).inspect_err(|_| unsafe {
            libc::munmap(rp.cast(), rl);
        })?;
        let mut br = Self {
            ring: (rp.cast(), rl),
            backing: (bp, bl),
            entries,
            bgid,
            tail: entries,
            unreg: false,
            #[cfg(test)]
            in_userspace: 0,
        };
        unsafe { sub.register_buf_ring_with_flags(rp as u64, entries, bgid, 0)? };
        for bid in 0..entries {
            br.write_entry(bid, bid);
        }
        br.publish_tail();
        Ok(br)
    }
    fn write_entry(&mut self, slot: u16, bid: u16) {
        unsafe {
            let e = &mut *self.ring.0.add((slot & (self.entries - 1)) as usize);
            e.set_addr(self.backing.0.add(bid as usize * BUF_SIZE) as u64);
            e.set_len(BUF_SIZE as u32);
            e.set_bid(bid);
        }
    }
    pub(crate) fn acquire(&mut self, bid: u16, len: usize) -> bool {
        let ok = bid < self.entries && len <= BUF_SIZE;
        #[cfg(test)]
        if ok {
            self.in_userspace += 1;
        }
        ok
    }
    pub(crate) fn slice(&self, bid: u16, off: usize, len: usize) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(self.backing.0.add(bid as usize * BUF_SIZE + off), len - off)
        }
    }
    pub(crate) fn recycle(&mut self, bid: u16) {
        if bid >= self.entries {
            return;
        }
        #[cfg(test)]
        {
            self.in_userspace = self.in_userspace.saturating_sub(1);
        }
        if !self.unreg {
            let s = self.tail;
            self.write_entry(s, bid);
            self.tail = s.wrapping_add(1);
        }
    }
    pub(crate) fn publish_tail(&self) {
        if !self.unreg {
            unsafe { types::BufRingEntry::publish_tail(self.ring.0, self.tail) };
        }
    }
    pub(crate) fn unregister(&mut self, sub: &Submitter<'_>) {
        if !std::mem::replace(&mut self.unreg, true) {
            let _ = sub.unregister_buf_ring(self.bgid);
        }
    }
    #[cfg(test)]
    pub(crate) fn in_userspace(&self) -> usize {
        self.in_userspace
    }
}

// ---- Kernel Capability Probe ----

fn build_ring(entries: u32, try_single_issuer: bool) -> io::Result<(IoUring, bool)> {
    let cq_size = entries.saturating_mul(4).clamp(256, 32768);
    if try_single_issuer
        && let Ok(ring) = IoUring::builder()
            .setup_cqsize(cq_size)
            .setup_single_issuer()
            .build(entries)
    {
        return Ok((ring, true));
    }
    let ring = IoUring::builder()
        .setup_cqsize(cq_size)
        .build(entries)
        .or_else(|_| IoUring::new(entries))?;
    Ok((ring, false))
}

fn submit_and_wait_eintr(ring: &IoUring, want: usize) -> io::Result<usize> {
    loop {
        match ring.submit_and_wait(want) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}

/// Actively verify Linux 6.0+ `IORING_RECV_MULTISHOT` (opcode probe only checks `IORING_OP_RECV`,
/// which passes on Linux 5.19 even though `IORING_RECV_MULTISHOT` fails with `-EINVAL`).
fn probe_recv_multishot(ring: &mut IoUring, br: &BufRing) -> bool {
    let mut fds = [-1i32; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return false;
    }
    let rx = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let tx = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    let byte = [0x42u8; 1];
    let _ = unsafe { libc::send(tx.as_raw_fd(), byte.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) };
    drop(tx);
    let sqe = opcode::RecvMulti::new(types::Fd(rx.as_raw_fd()), br.bgid)
        .build()
        .user_data(1);
    if unsafe { ring.submission().push(&sqe) }.is_err() || submit_and_wait_eintr(ring, 1).is_err() {
        return false;
    }
    let mut ok = false;
    let mut has_more = false;
    for cqe in ring.completion() {
        if cqe.user_data() == 1 {
            if cqe.result() >= 0 {
                ok = true;
            }
            has_more = cqueue::more(cqe.flags());
        }
    }
    if has_more {
        let cancel = opcode::AsyncCancel::new(1).build().user_data(2);
        let _ = unsafe { ring.submission().push(&cancel) };
        let (mut cancel_done, mut recv_done) = (false, false);
        for _ in 0..8 {
            if cancel_done && recv_done {
                break;
            }
            if submit_and_wait_eintr(ring, 1).is_err() {
                break;
            }
            for cqe in ring.completion() {
                match cqe.user_data() {
                    2 => cancel_done = true,
                    1 if !cqueue::more(cqe.flags()) => recv_done = true,
                    _ => {}
                }
            }
        }
    }
    ok
}

pub(crate) fn probe_kernel(
    mode: Mode,
    net: Mode,
    entries: u32,
    buf_ring_entries: u16,
    want_zc: bool,
) -> Result<ProbeReport> {
    let fail = |r: &'static str, msg: String| -> Result<ProbeReport> {
        if mode == Mode::On || net == Mode::On {
            bail!("{msg}");
        }
        Ok(ProbeReport::unavailable_with_net(
            r,
            if net == Mode::Off { "disabled" } else { r },
        ))
    };
    let (mut ring, single_issuer) = match build_ring(entries, true) {
        Ok(pair) => pair,
        Err(e) => {
            let r = match e.raw_os_error() {
                Some(libc::ENOSYS) => "enosys",
                Some(libc::EPERM | libc::EACCES) => "seccomp_or_eperm",
                Some(libc::ENOMEM) => "enomem",
                Some(libc::EINVAL) => "einval",
                _ => "setup_error",
            };
            return fail(r, format!("io_uring probe failed ({r}): {e}"));
        }
    };
    let mut p = Probe::new();
    if let Err(e) = ring.submitter().register_probe(&mut p) {
        return fail("probe_error", format!("io_uring opcode probe failed: {e}"));
    }
    let has = |c| p.is_supported(c);
    let ok = |res: io::Result<IoUring>| res.is_ok();
    let probe_buf_entries = if net == Mode::Off {
        2
    } else {
        buf_ring_entries
    };
    let (buf_ring, recv_multi_ok, buf_ring_err) =
        match BufRing::register(&ring.submitter(), probe_buf_entries, BUF_GROUP_ID) {
            Ok(mut br) => {
                let recv_ok = has(opcode::RecvMulti::CODE) && probe_recv_multishot(&mut ring, &br);
                br.unregister(&ring.submitter());
                (true, recv_ok, None)
            }
            Err(e) => (false, false, Some(e)),
        };
    let flag_probe_n = entries.min(64);
    let mut r = ProbeReport {
        single_issuer,
        coop_taskrun: ok(IoUring::builder().setup_coop_taskrun().build(flag_probe_n)),
        defer_taskrun: single_issuer
            && ok(IoUring::builder()
                .setup_single_issuer()
                .setup_defer_taskrun()
                .build(flag_probe_n)),
        op_read: has(opcode::Read::CODE),
        op_write: has(opcode::Write::CODE),
        op_fsync: has(opcode::Fsync::CODE),
        op_unlinkat: has(opcode::UnlinkAt::CODE),
        op_openat: has(opcode::OpenAt::CODE),
        op_openat2: has(opcode::OpenAt2::CODE),
        op_accept: has(opcode::AcceptMulti::CODE),
        op_recv: recv_multi_ok,
        op_send: has(opcode::Send::CODE),
        op_send_zc: has(opcode::SendZc::CODE),
        op_poll_add: has(opcode::PollAdd::CODE),
        op_shutdown: has(opcode::Shutdown::CODE),
        buf_ring,
        ..ProbeReport::default()
    };
    if !(r.op_read
        && r.op_write
        && r.op_fsync
        && r.op_unlinkat
        && r.op_openat
        && has(opcode::AsyncCancel::CODE))
    {
        if mode == Mode::On || net == Mode::On {
            bail!("io_uring lacks required file opcodes");
        }
        r.reason = "missing_opcodes";
        r.net_reason = if net == Mode::Off {
            "disabled"
        } else {
            "missing_opcodes"
        };
        return Ok(r);
    }
    r.available = true;
    r.reason = "enabled";
    let net_ok = r.op_accept && r.op_recv && r.op_send && r.op_poll_add && r.buf_ring;
    match net {
        Mode::Off => r.net_reason = "disabled",
        Mode::Auto | Mode::On if net_ok => {
            r.net_available = true;
            r.net_reason = "enabled";
            r.send_zc_active = want_zc && r.op_send_zc;
        }
        Mode::On => {
            if let Some(err) = buf_ring_err {
                bail!(
                    "--io-uring-net on requested, but provided buffer ring ({buf_ring_entries} entries) failed: {err}"
                );
            }
            bail!("--io-uring-net on requested, but unsupported")
        }
        Mode::Auto => r.net_reason = "missing_net_support",
    }
    Ok(r)
}

// ---- Operations, SlotTable & Core Ring ----

struct RingFd(RawFd);
impl AsRawFd for RingFd {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

enum MultiEvent {
    Accept(i32),
    RecvRing { bid: u16, off: u16, len: u16 },
    RecvOwned { data: Vec<u8>, off: usize },
    RecvErr(i32), // 0 = EOF, >0 = positive errno
}

#[derive(Default)]
struct MultiState {
    events: VecDeque<MultiEvent>,
    pinned: usize,
    owned_bytes: usize,
    finished: bool,
    paused: bool,
    waker: Option<Waker>,
}

impl MultiState {
    #[allow(clippy::too_many_arguments)]
    fn push_cqe(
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
                if !matches!(-res, libc::EINTR | libc::ECONNABORTED | libc::EAGAIN) {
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
                if !matches!(-res, libc::EINTR | libc::EAGAIN) {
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
    Read(super::fs::FileOwner, u64, Vec<u8>, usize),
    Write(super::fs::FileOwner, u64, Bytes),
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
    fn returns_fd(&self) -> bool {
        matches!(self, Self::OpenAt(_) | Self::OpenAt2(..))
    }
    fn is_multi(&self) -> bool {
        matches!(self, Self::AcceptMulti(_) | Self::RecvMulti(..))
    }
    fn build_sqe(&mut self, id: u64) -> squeue::Entry {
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

enum SlotState {
    Waiting(Option<Waker>),
    Completed(i32),
    SendZcNotif(i32),
    Multi(MultiState),
    Cancelled,
}
struct Slot {
    op: OwnedOp,
    state: SlotState,
    submitted: bool,
}
#[derive(Default)]
struct SlotTable {
    entries: Vec<(u32, Option<Slot>)>,
    free: Vec<u32>,
    live: usize,
}

impl SlotTable {
    fn pack(i: u32, g: u32) -> u64 {
        ((i as u64) << 32) | (g as u64)
    }
    fn insert(&mut self, op: OwnedOp) -> io::Result<u64> {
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
    fn get_mut(&mut self, id: u64) -> Option<&mut Slot> {
        let e = self.entries.get_mut((id >> 32) as usize)?;
        (e.0 == id as u32).then_some(e.1.as_mut()?)
    }
    fn remove(&mut self, id: u64) -> Option<Slot> {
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
struct PostActions {
    wakers: Vec<Waker>,
    fds: Vec<RawFd>,
    owned_fds: Vec<Arc<OwnedFd>>,
    slots: Vec<Slot>,
    notify: bool,
}
impl PostActions {
    fn execute(self, notify: &Notify) {
        self.fds
            .into_iter()
            .for_each(|fd| drop(unsafe { OwnedFd::from_raw_fd(fd) }));
        drop(self.owned_fds);
        drop(self.slots);
        if self.notify {
            notify.notify_one();
        }
        self.wakers.into_iter().for_each(Waker::wake);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReactorState {
    Running,
    IdleSleep,
    PollingSleep,
}

struct RingCore {
    ring: IoUring, // Invariant I10: drops BEFORE `buf_ring` (munmap after close).
    buf_ring: Option<BufRing>,
    slots: SlotTable,
    max_inflight: usize,
    max_conn_rx_owned_bytes: usize,
    // Separate persistent multishot ops and SendZc NOTIF tails from one-shot ops so idle
    // connections or unacked zerocopy skbs never deadlock worker one-shot I/O.
    inflight_oneshot: usize,
    inflight_multi: usize,
    inflight_cancels: usize,
    inflight_zc_notifs: usize,
    pending_multi_sq: VecDeque<u64>,
    pending_oneshot_sq: VecDeque<u64>,
    deferred_cancels: VecDeque<u64>,
    reactor_state: ReactorState,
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
    fn sq_len(&mut self) -> usize {
        self.ring.submission().len()
    }
    fn total_inflight(&self) -> usize {
        self.inflight_oneshot
            + self.inflight_multi
            + self.inflight_cancels
            + self.inflight_zc_notifs
    }

    fn discard_events(&mut self, events: VecDeque<MultiEvent>, post: &mut PostActions) {
        let mut rec = false;
        for ev in events {
            match ev {
                MultiEvent::Accept(fd) if fd >= 0 => post.fds.push(fd),
                MultiEvent::RecvRing { bid, .. } => recycle_buf(&mut self.buf_ring, bid, &mut rec),
                _ => {}
            }
        }
        if rec && let Some(br) = self.buf_ring.as_ref() {
            br.publish_tail();
        }
    }

    fn push_sqe(
        &mut self,
        e: &squeue::Entry,
        is_cancel: bool,
        is_multi: bool,
        m: &IoUringMetrics,
    ) -> bool {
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
        m.submissions.inc();
        true
    }

    fn enqueue_pending(&mut self, id: u64, is_multi: bool) {
        if is_multi {
            self.pending_multi_sq.push_back(id);
        } else {
            self.pending_oneshot_sq.push_back(id);
        }
    }

    fn has_submittable_pending(&self) -> bool {
        !self.pending_multi_sq.is_empty()
            || (!self.pending_oneshot_sq.is_empty() && self.inflight_oneshot < self.max_inflight)
    }

    fn try_submit_pending(&mut self, id: u64, is_multi: bool, m: &IoUringMetrics) -> bool {
        let Some(slot) = self.slots.get_mut(id) else {
            return true;
        };
        if matches!(slot.state, SlotState::Cancelled) {
            let _ = self.slots.remove(id);
            return true;
        }
        let e = slot.op.build_sqe(id);
        if self.push_sqe(&e, false, is_multi, m) {
            self.slots.get_mut(id).unwrap().submitted = true;
            true
        } else {
            false
        }
    }

    fn drain_sq(&mut self, m: &IoUringMetrics) {
        while let Some(cid) = self.deferred_cancels.pop_front() {
            if !self.slots.get_mut(cid).is_some_and(|s| s.submitted) {
                continue;
            }
            let e = opcode::AsyncCancel::new(cid)
                .build()
                .user_data(CANCEL_FLAG | cid);
            if !self.push_sqe(&e, true, false, m) {
                self.deferred_cancels.push_front(cid);
                return;
            }
        }
        while let Some(id) = self.pending_multi_sq.pop_front() {
            if !self.try_submit_pending(id, true, m) {
                self.pending_multi_sq.push_front(id);
                return;
            }
        }
        while self.inflight_oneshot < self.max_inflight {
            let Some(id) = self.pending_oneshot_sq.pop_front() else {
                break;
            };
            if !self.try_submit_pending(id, false, m) {
                self.pending_oneshot_sq.push_front(id);
                break;
            }
        }
    }

    /// Returns `true` if `ring.submit()` encountered a fatal/persistent OS error with SQEs stuck.
    fn flush_and_reap(&mut self, m: &IoUringMetrics, post: &mut PostActions) -> bool {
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
        self.reap_cqes(m, post);
        fatal
    }

    fn reap_cqes(&mut self, m: &IoUringMetrics, post: &mut PostActions) -> usize {
        let (mut reaped, mut done_ops, mut errs, mut rec) = (0usize, 0u64, 0u64, false);
        let mut pause_ids = Vec::new();
        {
            let mut cq = self.ring.completion();
            cq.sync();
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
                if res < 0 && res != -libc::ECANCELED {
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
        if !pause_ids.is_empty() {
            self.deferred_cancels.extend(pause_ids);
            loop {
                self.drain_sq(m);
                if self.sq_len() == 0 {
                    break;
                }
                if submit_and_wait_eintr(&self.ring, 0).is_err() {
                    break;
                }
                if self.deferred_cancels.is_empty() {
                    break;
                }
            }
        }
        if rec && let Some(br) = self.buf_ring.as_ref() {
            br.publish_tail();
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

    fn cancel_slot(&mut self, id: u64, on_owner: bool, m: &IoUringMetrics, post: &mut PostActions) {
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

    fn maybe_wake_reactor(&mut self, post: &mut PostActions) {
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

pub(crate) struct WorkerRing {
    core: Mutex<Option<RingCore>>,
    owner_thread: ThreadId,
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
    fn on_owner(&self) -> bool {
        std::thread::current().id() == self.owner_thread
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
                let is_multi = op.is_multi();
                let id = core.slots.insert(op)?;
                core.enqueue_pending(id, is_multi);
                if on_owner {
                    core.drain_sq(&self.metrics);
                    if core.sq_len() >= SUBMIT_BATCH {
                        let _ = core.flush_and_reap(&self.metrics, post);
                    }
                }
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
            let deadline = Instant::now() + MAX_DRAIN_WAIT;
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
        f: impl FnOnce(&mut MultiState, Option<&mut BufRing>) -> Option<T>,
    ) -> Poll<Option<T>> {
        self.poll_slot(None, |core, id| {
            let RingCore {
                slots, buf_ring, ..
            } = core;
            let Some(slot) = slots.get_mut(id) else {
                return Some((None, true));
            };
            let SlotState::Multi(ms) = &mut slot.state else {
                return Some((None, true));
            };
            if let Some(v) = f(ms, buf_ring.as_mut()) {
                let done = ms.finished && ms.events.is_empty() && !slot.submitted;
                if done {
                    let _ = slots.remove(id);
                }
                Some((Some(v), done))
            } else if ms.finished {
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
        self.poll_multi(cx, |ms, _| match ms.events.pop_front()? {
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
        self.poll_multi(cx, |ms, mut br| {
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
            if rec && let Some(r) = br.as_deref() {
                r.publish_tail();
            }
            if copied > 0 {
                return Some(Ok(copied));
            }
            match ms.events.pop_front()? {
                MultiEvent::RecvErr(0) => Some(Ok(0)),
                MultiEvent::RecvErr(e) => Some(Err(io::Error::from_raw_os_error(e))),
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
    reactor: Option<JoinHandle<()>>,
    uninstalled: bool,
}
impl WorkerGuard {
    pub(crate) fn install(cfg: &RuntimeConfig, metrics: Arc<IoUringMetrics>) -> Result<Self> {
        super::validate_entries(cfg.entries)?;
        super::validate_buf_ring_entries(cfg.buf_ring_entries)?;
        let (ring, _) = build_ring(cfg.entries, cfg.probe.single_issuer)?;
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
            owner_thread: std::thread::current().id(),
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
        Ok(Self {
            ring: shared,
            previous,
            reactor: Some(reactor),
            uninstalled: false,
        })
    }
    fn uninstall_tls(&mut self) {
        if !std::mem::replace(&mut self.uninstalled, true) {
            let prev = self.previous.take();
            let _ = WORKER_RING.try_with(|c| {
                let mut cell = c.borrow_mut();
                if cell
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &self.ring))
                {
                    *cell = prev.filter(|p| !p.is_closed());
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
