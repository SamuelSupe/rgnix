use super::{BUF_GROUP_ID, BufRing};
use crate::io_uring::{Mode, ProbeReport};
use anyhow::{Result, bail};
use io_uring::{IoUring, Probe, cqueue, opcode, types};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub(super) fn build_ring(
    entries: u32,
    try_single_issuer: bool,
    try_coop_taskrun: bool,
) -> io::Result<(IoUring, bool)> {
    let cq_size = entries.saturating_mul(4).clamp(256, 32768);
    if try_single_issuer && try_coop_taskrun {
        let mut b = IoUring::builder();
        b.setup_cqsize(cq_size)
            .setup_single_issuer()
            .setup_coop_taskrun()
            .setup_taskrun_flag();
        if let Ok(ring) = b.build(entries) {
            return Ok((ring, true));
        }
    }
    if try_single_issuer
        && let Ok(ring) = IoUring::builder()
            .setup_cqsize(cq_size)
            .setup_single_issuer()
            .build(entries)
    {
        return Ok((ring, true));
    }
    if try_coop_taskrun {
        let mut b = IoUring::builder();
        b.setup_cqsize(cq_size)
            .setup_coop_taskrun()
            .setup_taskrun_flag();
        if let Ok(ring) = b.build(entries) {
            return Ok((ring, false));
        }
    }
    let ring = IoUring::builder()
        .setup_cqsize(cq_size)
        .build(entries)
        .or_else(|_| IoUring::new(entries))?;
    Ok((ring, false))
}

pub(super) fn submit_and_wait_eintr(ring: &IoUring, want: usize) -> io::Result<usize> {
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
    let (mut ring, single_issuer) = match build_ring(entries, true, false) {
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
