#[cfg(all(target_os = "linux", feature = "io-uring"))]
use super::driver::{OwnedOp, WorkerRing, decode_res};
#[cfg(all(target_os = "linux", feature = "io-uring"))]
use bytes::Buf;
use bytes::Bytes;
use std::{ffi::CString, io, path::PathBuf, sync::Arc};

// Keep the file's owner (including any storage quota) until the worker or kernel
// finishes the operation, even when the submitting future has been cancelled.
pub(crate) type FileOwner = Arc<dyn std::borrow::Borrow<std::fs::File> + Send + Sync>;

#[cfg(all(target_os = "linux", feature = "io-uring"))]
const MAX_IO: usize = 0x7fff_f000;

/// Invariant I5: Reject `offset > i64::MAX` (`u64::MAX == -1` advances fd seek cursor in io_uring).
fn check_offset(off: u64) -> io::Result<()> {
    (off <= i64::MAX as u64)
        .then_some(())
        .ok_or(io::ErrorKind::InvalidInput.into())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

#[cfg(target_os = "linux")]
unsafe fn file_from_fd(fd: libc::c_int) -> std::fs::File {
    use std::os::fd::{FromRawFd, OwnedFd};
    std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn run_op(
    ring: &Arc<WorkerRing>,
    mut make: impl FnMut() -> OwnedOp,
) -> io::Result<(i32, Option<OwnedOp>)> {
    loop {
        let (raw, op) = ring.submit(make())?.await?;
        match decode_res(raw) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            res => return res.map(|v| (v, op)),
        }
    }
}

pub(crate) async fn open_read_only(path: PathBuf) -> io::Result<std::fs::File> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current() {
        use std::os::unix::ffi::OsStrExt;
        let p =
            CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let (fd, _) = run_op(&ring, || OwnedOp::OpenAt(p.clone())).await?;
        return Ok(unsafe { file_from_fd(fd) });
    }
    blocking(move || std::fs::File::open(path)).await
}

#[cfg_attr(
    not(all(test, target_os = "linux", feature = "io-uring")),
    allow(dead_code)
)]
pub(crate) async fn open_confined(
    dir: Arc<std::fs::File>,
    rel: CString,
) -> io::Result<std::fs::File> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current().filter(|r| r.openat2_enabled) {
        let flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
        let res = run_op(&ring, || {
            let how = Box::new(io_uring::types::OpenHow::new().flags(flags).resolve(0x0c));
            OwnedOp::OpenAt2(dir.clone(), rel.clone(), how)
        })
        .await;
        match res {
            Ok((fd, _)) => return Ok(unsafe { file_from_fd(fd) }),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => {}
            Err(e) => return Err(e),
        }
    }
    #[cfg(target_os = "linux")]
    return blocking(move || {
        use std::os::fd::AsRawFd;
        let how: [u64; 3] = [
            (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
            0,
            0x0c,
        ];
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir.as_raw_fd(),
                rel.as_ptr(),
                how.as_ptr(),
                24,
            )
        };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { file_from_fd(fd as libc::c_int) })
        }
    })
    .await;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir, rel);
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) async fn read_at(file: FileOwner, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    check_offset(offset)?;
    if len == 0 {
        return Ok(Vec::new());
    }
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current() {
        let cap = len.min(MAX_IO);
        let (n, op) = run_op(&ring, || {
            OwnedOp::Read(file.clone(), offset, Vec::with_capacity(cap), cap)
        })
        .await?;
        let Some(OwnedOp::Read(_, _, mut buf, cap)) = op else {
            unreachable!()
        };
        unsafe { buf.set_len((n as usize).min(cap).min(buf.capacity())) };
        return Ok(buf);
    }
    #[cfg(unix)]
    return blocking(move || {
        use std::os::unix::fs::FileExt;
        let mut buf = vec![0u8; len];
        loop {
            match file.as_ref().borrow().read_at(&mut buf, offset) {
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    })
    .await;
    #[cfg(not(unix))]
    {
        let _ = (file, offset, len);
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) async fn read_exact_at(file: FileOwner, mut off: u64, len: usize) -> io::Result<Bytes> {
    check_offset(off)?;
    let mut out = Vec::new();
    while out.len() < len {
        let chunk = read_at(file.clone(), off, len - out.len()).await?;
        if chunk.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if out.is_empty() && chunk.len() == len {
            return Ok(Bytes::from(chunk));
        }
        if out.is_empty() {
            out.reserve_exact(len);
        }
        off = off
            .checked_add(chunk.len() as u64)
            .ok_or(io::ErrorKind::InvalidInput)?;
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

pub(crate) async fn write_all_at(file: FileOwner, offset: u64, data: Bytes) -> io::Result<()> {
    check_offset(offset)?;
    if data.is_empty() {
        return Ok(());
    }
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current() {
        let (mut off, mut rem) = (offset, data);
        while !rem.is_empty() {
            check_offset(off)?;
            let chunk = if rem.len() > MAX_IO {
                rem.slice(..MAX_IO)
            } else {
                rem.clone()
            };
            let (n, _) = run_op(&ring, || OwnedOp::Write(file.clone(), off, chunk.clone())).await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rem.advance(n as usize);
            off = off
                .checked_add(n as u64)
                .ok_or(io::ErrorKind::InvalidInput)?;
        }
        return Ok(());
    }
    #[cfg(unix)]
    return blocking(move || {
        use std::os::unix::fs::FileExt;
        file.as_ref().borrow().write_all_at(&data, offset)
    })
    .await;
    #[cfg(not(unix))]
    {
        let _ = (file, offset, data);
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg_attr(
    not(all(test, target_os = "linux", feature = "io-uring")),
    allow(dead_code)
)]
pub(crate) async fn fsync(file: Arc<std::fs::File>) -> io::Result<()> {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current() {
        return run_op(&ring, || OwnedOp::Fsync(file.clone()))
            .await
            .map(|_| ());
    }
    blocking(move || file.sync_all()).await
}

pub(crate) async fn unlink_paths(paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if let Some(ring) = super::driver::current() {
        use std::os::unix::ffi::OsStrExt;
        let ops = paths
            .into_iter()
            .filter_map(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .map(OwnedOp::UnlinkAt)
            .collect();
        ring.run_batch(ops).await;
        return;
    }
    let _ = blocking(move || {
        paths
            .into_iter()
            .for_each(|p| drop(std::fs::remove_file(p)));
        Ok(())
    })
    .await;
}
