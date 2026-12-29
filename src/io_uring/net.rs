use super::driver::{self, OwnedOp, SlotHandle, WorkerRing, decode_res};
use bytes::Bytes;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

fn send_zc_min() -> usize {
    static MIN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MIN.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_IO_URING_SEND_ZC_MIN_BYTES",
            16 * 1024usize,
            1024,
            1024 * 1024,
        )
    })
}
const MAX_WRITE_CHUNK: usize = 64 * 1024;
const UIO_MAXIOV: usize = 1024;

pub(crate) struct UringListener {
    ring: Arc<WorkerRing>,
    fd: Arc<OwnedFd>,
    accept_multi: Option<SlotHandle>,
}

impl UringListener {
    pub(crate) fn from_std(listener: std::net::TcpListener) -> io::Result<Self> {
        let ring = driver::current().ok_or(io::ErrorKind::Unsupported)?;
        listener.set_nonblocking(true)?;
        let fd = Arc::new(OwnedFd::from(listener));
        let accept_multi = Some(ring.submit(OwnedOp::AcceptMulti(fd.clone()))?);
        Ok(Self {
            ring,
            fd,
            accept_multi,
        })
    }

    pub(crate) async fn accept(&mut self) -> io::Result<(std::net::TcpStream, SocketAddr)> {
        futures::future::poll_fn(|cx| {
            loop {
                let h = match self.accept_multi.as_mut() {
                    Some(h) => h,
                    None if self.ring.is_closed() => {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                    None => self
                        .accept_multi
                        .insert(self.ring.submit(OwnedOp::AcceptMulti(self.fd.clone()))?),
                };
                match h.poll_accept(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => self.accept_multi = None,
                    Poll::Ready(Some(r)) if r < 0 => {
                        if !matches!(-r, libc::EINTR | libc::ECONNABORTED | libc::EAGAIN) {
                            return Poll::Ready(Err(io::Error::from_raw_os_error(-r)));
                        }
                    }
                    Poll::Ready(Some(fd)) => {
                        let s = std::net::TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
                        match s.peer_addr() {
                            Ok(peer) => return Poll::Ready(Ok((s, peer))),
                            Err(e)
                                if e.raw_os_error() == Some(libc::ENOTCONN)
                                    || e.kind() == io::ErrorKind::ConnectionReset => {}
                            Err(e) => return Poll::Ready(Err(e)),
                        }
                    }
                }
            }
        })
        .await
    }
}

struct TxZc {
    fut: Option<SlotHandle>,
    expected: Bytes,
    completed: Option<usize>,
}

fn iovs_match_prefix(bufs: &[IoSlice<'_>], mut prefix: &[u8]) -> bool {
    for slice in bufs {
        if prefix.is_empty() {
            return true;
        }
        let take = slice.len().min(prefix.len());
        if slice[..take] != prefix[..take] {
            return false;
        }
        prefix = &prefix[take..];
    }
    prefix.is_empty()
}

pub(crate) struct UringTcpStream {
    ring: Arc<WorkerRing>,
    fd: Arc<OwnedFd>,
    rx_multi: Option<SlotHandle>,
    rx_poll_in: Option<SlotHandle>,
    rx_fallback: bool,
    rx_eof: bool,
    tx_zc: Option<TxZc>,
    tx_poll_out: Option<SlotHandle>,
}

impl UringTcpStream {
    pub(crate) fn from_std(stream: std::net::TcpStream) -> io::Result<Self> {
        let ring = driver::current().ok_or(io::ErrorKind::Unsupported)?;
        stream.set_nonblocking(true)?;
        let fd = Arc::new(OwnedFd::from(stream));
        Ok(Self {
            ring,
            fd,
            rx_multi: None,
            rx_poll_in: None,
            rx_fallback: false,
            rx_eof: false,
            tx_zc: None,
            tx_poll_out: None,
        })
    }

    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(crate) fn set_linger_zero(&self) {
        let l = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const l).cast(),
                size_of::<libc::linger>() as _,
            );
        }
    }

    fn wait_fd(&mut self, write: bool, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let (slot, mask) = if write {
            (&mut self.tx_poll_out, libc::POLLOUT)
        } else {
            (&mut self.rx_poll_in, libc::POLLIN)
        };
        loop {
            let h = match slot {
                Some(h) => h,
                None => slot.insert(
                    self.ring
                        .submit(OwnedOp::PollAdd(self.fd.clone(), mask as u32))?,
                ),
            };
            let res = match Pin::new(h).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(r) => {
                    *slot = None;
                    r?.0
                }
            };
            if res >= 0 {
                return Poll::Ready(Ok(()));
            }
            if -res != libc::EINTR {
                return Poll::Ready(Err(io::Error::from_raw_os_error(-res)));
            }
        }
    }

    /// Drives any in-flight `SendZc` CQE #1 to completion while preserving its byte count in
    /// `tx_zc.completed` so a subsequent `poll_write` never duplicates bytes on the wire.
    fn drive_tx_zc(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(zc) = self.tx_zc.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        if zc.completed.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(fut) = zc.fut.as_mut() else {
            self.tx_zc = None;
            return Poll::Ready(Ok(()));
        };
        let res = match Pin::new(fut).poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(r) => {
                zc.fut = None;
                r
            }
        };
        match res.and_then(|(code, _)| decode_res(code)) {
            Ok(n) => {
                let n = n as usize;
                self.ring.metrics.send_bytes.inc_by(n as u64);
                if n == 0 {
                    self.tx_zc = None;
                } else if let Some(zc) = self.tx_zc.as_mut() {
                    zc.completed = Some(n);
                }
                Poll::Ready(Ok(()))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                // Kernel interrupted SendZc before sending; clear so caller or flush retries.
                self.tx_zc = None;
                Poll::Ready(Ok(()))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // 0 bytes sent on non-blocking socket; clear tx_zc and wait for POLLOUT.
                self.tx_zc = None;
                if self.wait_fd(true, cx)?.is_pending() {
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }
            Err(e) => {
                self.tx_zc = None;
                Poll::Ready(Err(e))
            }
        }
    }

    pub(crate) fn poll_flush_inflight(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx_poll_out.is_some() && self.wait_fd(true, cx)?.is_pending() {
            return Poll::Pending;
        }
        self.drive_tx_zc(cx)
    }

    pub(crate) fn poll_write_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let had_poll = self.tx_poll_out.is_some();
        if self.poll_flush_inflight(cx)?.is_pending() {
            return Poll::Pending;
        }
        if had_poll {
            return Poll::Ready(Ok(()));
        }
        self.wait_fd(true, cx)
    }

    fn write_common(
        &mut self,
        cx: &mut Context<'_>,
        total: usize,
        matches_prefix: impl Fn(&[u8]) -> bool,
        direct: impl Fn(RawFd) -> isize,
        copy: impl FnOnce(usize) -> Bytes,
    ) -> Poll<io::Result<usize>> {
        let mut copy = Some(copy);
        loop {
            if self.tx_poll_out.is_some() && self.wait_fd(true, cx)?.is_pending() {
                return Poll::Pending;
            }
            if self.tx_zc.is_some() {
                if self.drive_tx_zc(cx)?.is_pending() {
                    return Poll::Pending;
                }
                if let Some(zc) = self.tx_zc.take()
                    && let Some(n) = zc.completed
                {
                    if n <= zc.expected.len() && matches_prefix(&zc.expected[..n]) {
                        return Poll::Ready(Ok(n));
                    }
                    // Fail closed: a cancelled SendZc already placed `n` bytes of a different or
                    // longer buffer onto the TCP wire; neither reporting `Ok(n)` nor silently
                    // prepending unsolicited bytes is wire-safe.
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "cancelled SendZc already transmitted mismatched bytes",
                    )));
                }
                continue;
            }
            if total == 0 {
                return Poll::Ready(Ok(0));
            }
            if self.ring.send_zc_enabled
                && total >= send_zc_min()
                && let Some(build) = copy.take()
            {
                let take = total.min(MAX_WRITE_CHUNK);
                let chunk = build(take);
                self.ring.metrics.send_zc.inc();
                let fut = self
                    .ring
                    .submit(OwnedOp::SendZc(Some(self.fd.clone()), chunk.clone()))?;
                self.tx_zc = Some(TxZc {
                    fut: Some(fut),
                    expected: chunk,
                    completed: None,
                });
                continue;
            }
            let n = direct(self.fd.as_raw_fd());
            if n >= 0 {
                self.ring.metrics.send_bytes.inc_by(n as u64);
                return Poll::Ready(Ok(n as usize));
            }
            match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.wait_fd(true, cx)?.is_pending() {
                        return Poll::Pending;
                    }
                }
                e => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncRead for UringTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || this.rx_eof {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.rx_poll_in.is_some() && this.wait_fd(false, cx)?.is_pending() {
                return Poll::Pending;
            }
            if this.rx_fallback {
                let dst = unsafe { buf.unfilled_mut() };
                let n = unsafe {
                    libc::recv(
                        this.fd.as_raw_fd(),
                        dst.as_mut_ptr().cast(),
                        dst.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n >= 0 {
                    if n == 0 {
                        this.rx_eof = true;
                    } else {
                        unsafe { buf.assume_init(n as usize) };
                        buf.advance(n as usize);
                        this.ring.metrics.recv_bytes.inc_by(n as u64);
                    }
                    this.rx_fallback = false;
                    return Poll::Ready(Ok(()));
                }
                match io::Error::last_os_error() {
                    e if e.kind() == io::ErrorKind::Interrupted => continue,
                    e if e.kind() == io::ErrorKind::WouldBlock => {
                        if this.wait_fd(false, cx)?.is_pending() {
                            return Poll::Pending;
                        }
                        continue;
                    }
                    e => {
                        this.rx_fallback = false;
                        return Poll::Ready(Err(e));
                    }
                }
            }
            if this.rx_multi.is_none() {
                let Some(g) = this.ring.buf_ring_bgid else {
                    this.rx_fallback = true;
                    continue;
                };
                this.rx_multi = Some(this.ring.submit(OwnedOp::RecvMulti(this.fd.clone(), g))?);
            }
            match this.rx_multi.as_mut().unwrap().poll_recv(cx, buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(0))) => {
                    this.rx_eof = true;
                    this.rx_multi = None;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(Some(_))) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(None)) => {
                    this.rx_multi = None;
                    if this.ring.is_closed() {
                        return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                    }
                }
                Poll::Ready(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    this.rx_multi = None;
                    this.rx_fallback = true;
                }
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    if this.wait_fd(false, cx)?.is_pending() {
                        return Poll::Pending;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for UringTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().write_common(
            cx,
            buf.len(),
            |prefix| buf.len() >= prefix.len() && &buf[..prefix.len()] == prefix,
            |fd| unsafe {
                libc::send(
                    fd,
                    buf.as_ptr().cast(),
                    buf.len(),
                    libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT,
                )
            },
            |n| Bytes::copy_from_slice(&buf[..n]),
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // Skip leading empty IoSlices so >UIO_MAXIOV empty prefixes never cause
        // sendmsg() to return Ok(0) when non-empty slices follow.
        let first = bufs
            .iter()
            .position(|s| !s.is_empty())
            .unwrap_or(bufs.len());
        let bufs = &bufs[first..];
        let total = bufs.iter().fold(0usize, |a, s| a.saturating_add(s.len()));
        self.get_mut().write_common(
            cx,
            total,
            |prefix| iovs_match_prefix(bufs, prefix),
            |fd| unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = bufs.as_ptr().cast::<libc::iovec>().cast_mut();
                msg.msg_iovlen = bufs.len().min(UIO_MAXIOV) as _;
                libc::sendmsg(fd, &raw const msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT)
            },
            |n| {
                let mut out = Vec::with_capacity(n);
                for s in bufs {
                    let rem = n - out.len();
                    if rem == 0 {
                        break;
                    }
                    out.extend_from_slice(&s[..s.len().min(rem)]);
                }
                Bytes::from(out)
            },
        )
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_flush_inflight(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.poll_flush_inflight(cx)?.is_pending() {
            return Poll::Pending;
        }
        if unsafe { libc::shutdown(this.fd.as_raw_fd(), libc::SHUT_WR) } < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOTCONN) {
                return Poll::Ready(Err(e));
            }
        }
        Poll::Ready(Ok(()))
    }
}
