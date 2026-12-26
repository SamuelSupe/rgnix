use super::body::{BoxError, Payload};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Response, body::Frame};
use std::{
    pin::Pin,
    sync::{
        Arc, Once,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
#[cfg(not(unix))]
use tokio::io::AsyncWriteExt;
use tokio::{
    io::AsyncReadExt,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};

const DEFAULT_MAX_GLOBAL_RESPONSE_SPOOL: u64 = 1024 * 1024 * 1024;
const MAX_GLOBAL_RESPONSE_SPOOL_ENV: &str = "RGNIX_MAX_GLOBAL_RESPONSE_SPOOL";
static GLOBAL_SPOOL_USED: AtomicU64 = AtomicU64::new(0);
static GLOBAL_SPOOL_LIMIT: AtomicU64 = AtomicU64::new(DEFAULT_MAX_GLOBAL_RESPONSE_SPOOL);
static GLOBAL_SPOOL_ENV_INIT: Once = Once::new();
static GLOBAL_SPOOL_EXPLICIT: AtomicBool = AtomicBool::new(false);

fn parse_spool_limit_str(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (digits, mult) = if let Some(n) = lower
        .strip_suffix("gib")
        .or_else(|| lower.strip_suffix("gb"))
        .or_else(|| lower.strip_suffix('g'))
    {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower
        .strip_suffix("mib")
        .or_else(|| lower.strip_suffix("mb"))
        .or_else(|| lower.strip_suffix('m'))
    {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower
        .strip_suffix("kib")
        .or_else(|| lower.strip_suffix("kb"))
        .or_else(|| lower.strip_suffix('k'))
    {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1u64)
    } else {
        (lower.as_str(), 1u64)
    };
    let value = digits.trim().parse::<u64>().ok()?;
    value.checked_mul(mult)
}

fn init_global_spool_limit_from_env() {
    GLOBAL_SPOOL_ENV_INIT.call_once(|| {
        if GLOBAL_SPOOL_EXPLICIT.load(Ordering::Acquire) {
            return;
        }
        if let Ok(raw) = std::env::var(MAX_GLOBAL_RESPONSE_SPOOL_ENV) {
            match parse_spool_limit_str(&raw) {
                Some(bytes) => {
                    if !GLOBAL_SPOOL_EXPLICIT.load(Ordering::Acquire) {
                        GLOBAL_SPOOL_LIMIT.store(bytes, Ordering::Release);
                    }
                }
                None => {
                    log::warn!(
                        "ignoring invalid {MAX_GLOBAL_RESPONSE_SPOOL_ENV}={raw:?}; keeping default {DEFAULT_MAX_GLOBAL_RESPONSE_SPOOL} bytes"
                    );
                }
            }
        }
    });
}

/// Returns the active global response disk spool limit in bytes, initializing from
/// `RGNIX_MAX_GLOBAL_RESPONSE_SPOOL` once if not explicitly configured via setter.
pub fn max_global_response_spool() -> u64 {
    init_global_spool_limit_from_env();
    GLOBAL_SPOOL_LIMIT.load(Ordering::Acquire)
}

/// Configures the process-wide maximum bytes reserved across response buffering temp files.
pub fn set_max_global_response_spool(bytes: u64) {
    GLOBAL_SPOOL_EXPLICIT.store(true, Ordering::Release);
    GLOBAL_SPOOL_LIMIT.store(bytes, Ordering::Release);
}

#[cfg(test)]
static GLOBAL_SPOOL_TEST_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[cfg(test)]
pub(crate) async fn lock_global_spool_shared_for_test() -> tokio::sync::RwLockReadGuard<'static, ()>
{
    GLOBAL_SPOOL_TEST_LOCK.read().await
}

#[cfg(test)]
async fn wait_global_spool_idle_for_test() {
    let deadline = Instant::now() + Duration::from_secs(2);
    while GLOBAL_SPOOL_USED.load(Ordering::Acquire) != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[cfg(test)]
pub(crate) async fn lock_global_spool_exclusive_for_test()
-> tokio::sync::RwLockWriteGuard<'static, ()> {
    let lock = GLOBAL_SPOOL_TEST_LOCK.write().await;
    wait_global_spool_idle_for_test().await;
    lock
}

#[cfg(test)]
pub(crate) struct GlobalSpoolLimitGuard {
    prev_limit: u64,
    _lock: tokio::sync::RwLockWriteGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for GlobalSpoolLimitGuard {
    fn drop(&mut self) {
        GLOBAL_SPOOL_LIMIT.swap(self.prev_limit, Ordering::AcqRel);
    }
}

#[cfg(test)]
pub(crate) async fn override_global_spool_limit_for_test(limit: u64) -> GlobalSpoolLimitGuard {
    let lock = lock_global_spool_exclusive_for_test().await;
    init_global_spool_limit_from_env();
    let prev_limit = GLOBAL_SPOOL_LIMIT.swap(limit, Ordering::AcqRel);
    GlobalSpoolLimitGuard {
        prev_limit,
        _lock: lock,
    }
}

#[cfg(test)]
pub(crate) fn global_spool_used_for_test() -> u64 {
    GLOBAL_SPOOL_USED.load(Ordering::Acquire)
}

struct SpoolReservation {
    bytes: AtomicU64,
    #[cfg(not(unix))]
    _temporary: tempfile::NamedTempFile,
}
impl SpoolReservation {
    fn new(#[cfg(not(unix))] temporary: tempfile::NamedTempFile) -> Arc<Self> {
        Arc::new(Self {
            bytes: AtomicU64::new(0),
            #[cfg(not(unix))]
            _temporary: temporary,
        })
    }
    fn try_reserve(&self, extra: u64) -> bool {
        let limit = max_global_response_spool();
        let mut cur = GLOBAL_SPOOL_USED.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(extra) > limit {
                return false;
            }
            match GLOBAL_SPOOL_USED.compare_exchange_weak(
                cur,
                cur + extra,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.bytes.fetch_add(extra, Ordering::Relaxed);
                    return true;
                }
                Err(next) => cur = next,
            }
        }
    }
}
impl Drop for SpoolReservation {
    fn drop(&mut self) {
        let held = self.bytes.load(Ordering::Relaxed);
        if held > 0 {
            GLOBAL_SPOOL_USED.fetch_sub(held, Ordering::AcqRel);
        }
    }
}

#[cfg(unix)]
struct SpoolFile {
    file: std::fs::File,
    // Drop order: close the file descriptor before returning global spool quota.
    _reservation: Arc<SpoolReservation>,
}
#[cfg(unix)]
impl std::borrow::Borrow<std::fs::File> for SpoolFile {
    fn borrow(&self) -> &std::fs::File {
        &self.file
    }
}

enum SpoolWriterFile {
    #[cfg(not(unix))]
    Tokio(tokio::fs::File),
    #[cfg(unix)]
    Positional(Arc<SpoolFile>),
}

enum SpoolReaderFile {
    #[cfg(not(unix))]
    Tokio(tokio::fs::File),
    #[cfg(unix)]
    Positional(Arc<SpoolFile>),
}

enum Chunk {
    Memory(Bytes, Option<OwnedSemaphorePermit>),
    Disk {
        offset: u64,
        length: usize,
        first: Option<(SpoolReaderFile, Arc<SpoolReservation>)>,
    },
    Trailers(http::HeaderMap),
    Failure(BoxError),
    End,
}
struct Abort(tokio::task::AbortHandle);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct Reader {
    receive: mpsc::Receiver<Chunk>,
    file: Option<SpoolReaderFile>,
    reservation: Option<Arc<SpoolReservation>>,
    _task: Abort,
    finished: bool,
}

pub(super) fn buffering_enabled(headers: &http::HeaderMap, default: bool) -> bool {
    match headers
        .get("x-accel-buffering")
        .and_then(|v| v.to_str().ok())
    {
        Some(v) if v.eq_ignore_ascii_case("no") => false,
        Some(v) if v.eq_ignore_ascii_case("yes") => true,
        _ => default,
    }
}

fn response_content_length(parts: &http::response::Parts) -> Option<u64> {
    (parts.version < http::Version::HTTP_2 && !parts.headers.contains_key(http::header::TRAILER))
        .then(|| {
            parts
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
        })
        .flatten()
}

#[allow(clippy::too_many_arguments)]
fn spawn_buffered_response(
    parts: http::response::Parts,
    body: Payload,
    policy: &crate::cache::Policy,
    enabled: bool,
    read_timeout: Duration,
    deadline: Option<Instant>,
    writer: Option<crate::cache::Writer>,
    pre: Prebuffered,
    length: Option<u64>,
) -> Response<Payload> {
    let response_buf_policy = policy.clone();
    let buffer_size = policy.buffer_size.max(1);
    // Queue metadata is bounded independently of disk bytes and upstream frame sizes.
    let slots = if enabled {
        (policy.max_temp_file_size / buffer_size as u64 + policy.buffers as u64).clamp(2, 16384)
            as usize
    } else {
        1
    };
    let (send, receive) = mpsc::channel(slots);
    let task = tokio::spawn(async move {
        let mut pre = pre;
        let pump = pump_with_prefix(
            body,
            &response_buf_policy,
            enabled,
            read_timeout,
            writer,
            &send,
            &mut pre,
        );
        let result = match deadline {
            Some(at) => tokio::time::timeout_at(at.into(), pump)
                .await
                .map_err(|_| -> BoxError { "request deadline exceeded".into() })
                .and_then(|r| r),
            None => pump.await,
        };
        let _ = send
            .send(match result {
                Ok(()) => Chunk::End,
                Err(error) => Chunk::Failure(error),
            })
            .await;
    });
    let reader = Reader {
        receive,
        file: None,
        reservation: None,
        _task: Abort(task.abort_handle()),
        finished: false,
    };
    let stream = futures::stream::try_unfold(reader, |mut reader| async move {
        if reader.finished {
            return Ok::<_, BoxError>(None);
        }
        let frame = match reader.receive.recv().await {
            Some(Chunk::Memory(bytes, permit)) => {
                drop(permit);
                Frame::data(bytes)
            }
            Some(Chunk::Disk {
                offset,
                length,
                first,
            }) => {
                if let Some((file, reservation)) = first {
                    reader.file = Some(file);
                    reader.reservation = Some(reservation);
                }
                let bytes = match reader.file.as_mut().ok_or("missing response spool")? {
                    #[cfg(unix)]
                    SpoolReaderFile::Positional(file) => {
                        crate::io_uring::fs::read_exact_at(file.clone(), offset, length).await?
                    }
                    #[cfg(not(unix))]
                    SpoolReaderFile::Tokio(file) => {
                        let mut bytes = vec![0; length];
                        file.read_exact(&mut bytes).await?;
                        Bytes::from(bytes)
                    }
                };
                Frame::data(bytes)
            }
            Some(Chunk::Trailers(trailers)) => {
                reader.finished = true;
                Frame::trailers(trailers)
            }
            Some(Chunk::Failure(error)) => return Err(error),
            Some(Chunk::End) => return Ok(None),
            None => return Err("response buffer task stopped".into()),
        };
        Ok(Some((frame, reader)))
    });
    Response::from_parts(parts, stream_payload(stream, length))
}

pub(crate) fn wrap(
    mut response: Response<Payload>,
    policy: &crate::cache::Policy,
    read_timeout: Duration,
    deadline: Option<Instant>,
    writer: Option<crate::cache::Writer>,
) -> Response<Payload> {
    use hyper::body::Body;
    let enabled = buffering_enabled(response.headers(), policy.buffering);
    response.headers_mut().remove("x-accel-buffering");
    response.headers_mut().remove("x-accel-expires");
    if (!enabled && writer.is_none()) || response.body().is_end_stream() {
        return response;
    }
    let (parts, mut body) = response.into_parts();
    let length = response_content_length(&parts);
    let mem_budget = policy.buffers.saturating_mul(policy.buffer_size);
    let mut first: Option<Bytes> = None;
    let mut initial = Vec::new();
    let mut pending_overflow: Option<Bytes> = None;
    let mut pending_trailer: Option<http::HeaderMap> = None;
    if enabled
        && writer.is_none()
        && mem_budget > 0
        && length.is_none_or(|l| l <= mem_budget as u64)
    {
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        loop {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    if let Some(trailers) = frame.trailers_ref() {
                        pending_trailer = Some(trailers.clone());
                        break;
                    }
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        let current_len = first.as_ref().map_or(initial.len(), Bytes::len);
                        if current_len.saturating_add(data.len()) > mem_budget {
                            pending_overflow = Some(data);
                            break;
                        }
                        if first.is_none() && initial.is_empty() {
                            if body.is_end_stream() {
                                return Response::from_parts(parts, Payload::Full(Full::new(data)));
                            }
                            first = Some(data);
                        } else {
                            if let Some(prev) = first.take() {
                                initial.reserve(
                                    length.unwrap_or(0).max((prev.len() + data.len()) as u64)
                                        as usize,
                                );
                                initial.extend_from_slice(&prev);
                            }
                            initial.extend_from_slice(&data);
                        }
                    }
                    if body.is_end_stream() {
                        let bytes = first.unwrap_or_else(|| Bytes::from(initial));
                        return Response::from_parts(parts, Payload::Full(Full::new(bytes)));
                    }
                }
                Poll::Ready(None) => {
                    let bytes = first.unwrap_or_else(|| Bytes::from(initial));
                    return Response::from_parts(parts, Payload::Full(Full::new(bytes)));
                }
                Poll::Ready(Some(Err(err))) => {
                    let prefix =
                        first.or_else(|| (!initial.is_empty()).then(|| Bytes::from(initial)));
                    let stream = futures::stream::iter(
                        prefix
                            .into_iter()
                            .map(|b| Ok(Frame::data(b)))
                            .chain(std::iter::once(Err(err))),
                    );
                    return Response::from_parts(parts, stream_payload(stream, length));
                }
                Poll::Pending => break,
            }
        }
    }
    let initial_bytes = first.or_else(|| (!initial.is_empty()).then(|| Bytes::from(initial)));
    spawn_buffered_response(
        parts,
        body,
        policy,
        enabled,
        read_timeout,
        deadline,
        writer,
        Prebuffered {
            initial: initial_bytes,
            overflow: pending_overflow,
            trailer: pending_trailer,
        },
        length,
    )
}

pub(super) fn try_coalesce_sync(
    mut response: Response<Payload>,
    policy: &crate::cache::Policy,
    read_timeout: Duration,
    has_accel_buffering: bool,
    has_accel_expires: bool,
) -> Result<Response<Payload>, BoxError> {
    use hyper::body::Body;
    let enabled = if has_accel_buffering {
        buffering_enabled(response.headers(), policy.buffering)
    } else {
        policy.buffering
    };
    let mem_budget = policy.buffers.saturating_mul(policy.buffer_size);
    let length = (response.version() < http::Version::HTTP_2
        && !response.headers().contains_key(http::header::TRAILER))
    .then(|| {
        response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
    })
    .flatten();
    if !enabled
        || response.body().is_end_stream()
        || mem_budget == 0
        || length.is_none_or(|l| l > mem_budget as u64)
    {
        return Ok(wrap(response, policy, read_timeout, None, None));
    }
    if has_accel_buffering {
        response.headers_mut().remove("x-accel-buffering");
    }
    if has_accel_expires {
        response.headers_mut().remove("x-accel-expires");
    }
    let (mut parts, mut body) = response.into_parts();
    let expected = length.unwrap_or(0) as usize;
    let mut first: Option<Bytes> = None;
    let mut buf = Vec::new();
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    loop {
        let Poll::Ready(next) = Pin::new(&mut body).poll_frame(&mut cx) else {
            let initial = first.or_else(|| (!buf.is_empty()).then(|| Bytes::from(buf)));
            return Ok(spawn_buffered_response(
                parts,
                body,
                policy,
                true,
                read_timeout,
                None,
                None,
                Prebuffered {
                    initial,
                    overflow: None,
                    trailer: None,
                },
                length,
            ));
        };
        let Some(frame) = next else {
            let bytes = first.unwrap_or_else(|| Bytes::from(buf));
            if !bytes.is_empty() && parts.headers.contains_key(http::header::CONTENT_LENGTH) {
                parts
                    .headers
                    .insert(http::header::CONTENT_LENGTH, bytes.len().into());
            }
            return Ok(Response::from_parts(parts, Payload::Full(Full::new(bytes))));
        };
        let frame = frame?;
        if let Some(trailers) = frame.trailers_ref() {
            let trailers = trailers.clone();
            let prefix = first.or_else(|| (!buf.is_empty()).then(|| Bytes::from(buf)));
            let stream = futures::stream::iter(
                prefix
                    .into_iter()
                    .map(|b| Ok(Frame::data(b)))
                    .chain(std::iter::once(Ok(Frame::trailers(trailers)))),
            );
            return Ok(Response::from_parts(parts, stream_payload(stream, length)));
        }
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            let current_len = first.as_ref().map_or(buf.len(), Bytes::len);
            if current_len.saturating_add(data.len()) > mem_budget {
                let initial = first.or_else(|| (!buf.is_empty()).then(|| Bytes::from(buf)));
                return Ok(spawn_buffered_response(
                    parts,
                    body,
                    policy,
                    true,
                    read_timeout,
                    None,
                    None,
                    Prebuffered {
                        initial,
                        overflow: Some(data),
                        trailer: None,
                    },
                    length,
                ));
            }
            if first.is_none() && buf.is_empty() {
                if body.is_end_stream() {
                    if parts.headers.contains_key(http::header::CONTENT_LENGTH) {
                        parts
                            .headers
                            .insert(http::header::CONTENT_LENGTH, data.len().into());
                    }
                    return Ok(Response::from_parts(parts, Payload::Full(Full::new(data))));
                }
                first = Some(data);
            } else {
                if let Some(prev) = first.take() {
                    buf.reserve(expected.max(prev.len() + data.len()));
                    buf.extend_from_slice(&prev);
                }
                buf.extend_from_slice(&data);
                if body.is_end_stream() {
                    if parts.headers.contains_key(http::header::CONTENT_LENGTH) {
                        parts
                            .headers
                            .insert(http::header::CONTENT_LENGTH, buf.len().into());
                    }
                    return Ok(Response::from_parts(
                        parts,
                        Payload::Full(Full::new(Bytes::from(buf))),
                    ));
                }
            }
        }
    }
}

struct Prebuffered {
    initial: Option<Bytes>,
    overflow: Option<Bytes>,
    trailer: Option<http::HeaderMap>,
}

pub(crate) fn file_payload<T: Send + 'static>(
    file: tokio::fs::File,
    length: u64,
    keepalive: T,
) -> Payload {
    if crate::io_uring::is_active() {
        match file.try_into_std() {
            Ok(std_file) => return file_payload_std(std_file, 0, length, keepalive),
            Err(file) => return file_payload_tokio(file, 0, length, keepalive),
        }
    }
    file_payload_tokio(file, 0, length, keepalive)
}

pub(super) fn file_payload_std<T: Send + 'static>(
    file: std::fs::File,
    start: u64,
    length: u64,
    keepalive: T,
) -> Payload {
    if crate::io_uring::is_active() {
        let file = Arc::new(file);
        let stream = futures::stream::try_unfold(
            (file, start, length, keepalive),
            |(file, offset, remaining, keepalive)| async move {
                if remaining == 0 {
                    return Ok::<_, BoxError>(None);
                }
                let chunk_len = remaining.min(64 * 1024) as usize;
                let buffer = crate::io_uring::fs::read_at(file.clone(), offset, chunk_len).await?;
                let n = buffer.len();
                if n == 0 {
                    return Err("file changed during transmission".into());
                }
                Ok(Some((
                    Frame::data(Bytes::from(buffer)),
                    (file, offset + n as u64, remaining - n as u64, keepalive),
                )))
            },
        );
        return stream_payload(stream, Some(length));
    }
    file_payload_tokio(tokio::fs::File::from_std(file), start, length, keepalive)
}

fn file_payload_tokio<T: Send + 'static>(
    file: tokio::fs::File,
    start: u64,
    length: u64,
    keepalive: T,
) -> Payload {
    use tokio::io::AsyncSeekExt;
    let stream = futures::stream::try_unfold(
        (file, Some(start).filter(|&s| s > 0), length, keepalive),
        |(mut file, mut seek_to, remaining, keepalive)| async move {
            if remaining == 0 {
                return Ok::<_, BoxError>(None);
            }
            if let Some(pos) = seek_to.take() {
                file.seek(std::io::SeekFrom::Start(pos)).await?;
            }
            let mut buffer = vec![0; remaining.min(64 * 1024) as usize];
            let n = file.read(&mut buffer).await?;
            if n == 0 {
                return Err("file changed during transmission".into());
            }
            buffer.truncate(n);
            Ok(Some((
                Frame::data(Bytes::from(buffer)),
                (file, None, remaining - n as u64, keepalive),
            )))
        },
    );
    stream_payload(stream, Some(length))
}

pub(super) fn stream_payload(
    stream: impl futures::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send + 'static,
    length: Option<u64>,
) -> Payload {
    Payload::Stream(Box::pin(SizedStream {
        stream: Box::pin(stream),
        remaining: length,
        ended: false,
    }))
}
struct SizedStream {
    stream: Pin<Box<dyn futures::Stream<Item = Result<Frame<Bytes>, BoxError>> + Send>>,
    remaining: Option<u64>,
    ended: bool,
}
impl hyper::body::Body for SizedStream {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let frame = std::task::ready!(self.stream.as_mut().poll_next(cx));
        match &frame {
            Some(Ok(frame)) => {
                if let (Some(bytes), Some(remaining)) = (frame.data_ref(), &mut self.remaining) {
                    *remaining = remaining.saturating_sub(bytes.len() as u64);
                }
                self.ended |= frame.is_trailers();
            }
            None => self.ended = true,
            _ => {}
        }
        Poll::Ready(frame)
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.remaining.map_or_else(
            hyper::body::SizeHint::default,
            hyper::body::SizeHint::with_exact,
        )
    }
    fn is_end_stream(&self) -> bool {
        self.ended || self.remaining == Some(0)
    }
}

async fn pump_with_prefix(
    mut body: Payload,
    policy: &crate::cache::Policy,
    buffering: bool,
    read_timeout: Duration,
    mut writer: Option<crate::cache::Writer>,
    send: &mpsc::Sender<Chunk>,
    pre: &mut Prebuffered,
) -> Result<(), BoxError> {
    let mut queue = Queue {
        memory: Arc::new(Semaphore::new(policy.buffers * policy.buffer_size)),
        spool: None,
        disk_written: 0,
    };
    let mut pending = None;
    if let Some(bytes) = pre.initial.take() {
        queue.send(bytes, policy, buffering, send).await?;
    }
    if let Some(bytes) = pre.overflow.take() {
        queue.send(bytes, policy, buffering, send).await?;
    }
    if let Some(trailers) = pre.trailer.take() {
        drop(writer.take());
        send.send(Chunk::Trailers(trailers))
            .await
            .map_err(|_| "downstream cancelled")?;
        return Ok(());
    }
    loop {
        let frame = if read_timeout.is_zero() {
            body.frame().await
        } else {
            tokio::time::timeout(read_timeout, body.frame())
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream body timed out")
                })?
        };
        let Some(frame) = frame else {
            break;
        };
        let frame = frame?;
        if let Some(trailers) = frame.trailers_ref() {
            drop(writer.take());
            if let Some(bytes) = pending.take() {
                queue.send(bytes, policy, buffering, send).await?;
            }
            send.send(Chunk::Trailers(trailers.clone()))
                .await
                .map_err(|_| "downstream cancelled")?;
            return Ok(());
        }
        let Ok(bytes) = frame.into_data() else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        if let Some(fill) = &mut writer
            && let Err(error) = fill.write(&bytes).await
        {
            log::debug!("cache fill skipped: {error:#}");
            writer = None;
        }
        if writer.is_some() {
            // Keep the final upstream frame until cache publication. HTTP/1 may
            // stop polling a body as soon as Content-Length bytes are delivered.
            if let Some(bytes) = pending.replace(bytes) {
                queue.send(bytes, policy, buffering, send).await?;
            }
        } else {
            if let Some(bytes) = pending.take() {
                queue.send(bytes, policy, buffering, send).await?;
            }
            queue.send(bytes, policy, buffering, send).await?;
        }
    }
    if let Some(writer) = writer
        && let Err(error) = writer.finish().await
    {
        log::debug!("cache publish skipped: {error:#}");
    }
    if let Some(bytes) = pending {
        queue.send(bytes, policy, buffering, send).await?;
    }
    Ok(())
}
struct Queue {
    memory: Arc<Semaphore>,
    spool: Option<(SpoolWriterFile, Arc<SpoolReservation>)>,
    disk_written: u64,
}
impl Queue {
    async fn send(
        &mut self,
        mut bytes: Bytes,
        policy: &crate::cache::Policy,
        buffering: bool,
        send: &mpsc::Sender<Chunk>,
    ) -> Result<(), BoxError> {
        let buffer_size = policy.buffer_size.max(1);
        while !bytes.is_empty() {
            let length = bytes.len().min(buffer_size);
            if !buffering {
                let bytes = bytes.split_to(length);
                send.send(Chunk::Memory(bytes, None))
                    .await
                    .map_err(|_| "downstream cancelled")?;
                continue;
            }
            if let Ok(permit) = self.memory.clone().try_acquire_many_owned(length as u32) {
                let bytes = bytes.split_to(length);
                send.send(Chunk::Memory(bytes, Some(permit)))
                    .await
                    .map_err(|_| "downstream cancelled")?;
            } else if self.disk_written < policy.max_temp_file_size {
                // Disk I/O need not use the smaller memory-buffer granularity.
                // Publish each completed write before allowing its reader to run.
                let disk_len = bytes
                    .len()
                    .min(64 * 1024)
                    .min((policy.max_temp_file_size - self.disk_written) as usize);
                let mut first = None;
                let can_spool = if let Some((_, ref res)) = self.spool {
                    res.try_reserve(disk_len as u64)
                } else {
                    // Reserve/check global spool budget BEFORE spawning a blocking filesystem
                    // task so an exhausted global spool limit never churns tempfile create/unlink
                    // cycles on every chunk and starves the worker blocking pool.
                    #[cfg(unix)]
                    let pre_reservation = {
                        let res = SpoolReservation::new();
                        res.try_reserve(disk_len as u64).then_some(res)
                    };
                    #[cfg(unix)]
                    let budget_ok = pre_reservation.is_some();
                    #[cfg(not(unix))]
                    let budget_ok = GLOBAL_SPOOL_USED
                        .load(Ordering::Acquire)
                        .saturating_add(disk_len as u64)
                        <= max_global_response_spool();
                    if !budget_ok {
                        false
                    } else {
                        let path = policy.temp_path.clone();
                        let created = tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                            std::fs::create_dir_all(&path)?;
                            let temporary = tempfile::Builder::new()
                                .prefix(".rgnix-buffer-")
                                .tempfile_in(path)?;
                            let reader = temporary.reopen()?;
                            #[cfg(unix)]
                            let file = {
                                // Unlink once and disarm NamedTempFile so only 2 FDs stay open
                                // and Drop cannot race-unlink a future temp file with the same name.
                                std::fs::remove_file(temporary.path())?;
                                temporary.keep().map_err(|e| e.error)?.0
                            };
                            #[cfg(unix)]
                            return Ok((file, reader));
                            #[cfg(not(unix))]
                            {
                                let file = temporary.reopen()?;
                                Ok((file, reader, SpoolReservation::new(temporary)))
                            }
                        })
                        .await??;
                        #[cfg(unix)]
                        let (file, reader, reservation, reserved) = {
                            let (file, reader) = created;
                            (file, reader, pre_reservation.unwrap(), true)
                        };
                        #[cfg(not(unix))]
                        let (file, reader, reservation, reserved) = {
                            let (file, reader, reservation) = created;
                            let ok = reservation.try_reserve(disk_len as u64);
                            (file, reader, reservation, ok)
                        };
                        if reserved {
                            #[cfg(unix)]
                            let (writer_file, reader_file) = (
                                SpoolWriterFile::Positional(Arc::new(SpoolFile {
                                    file,
                                    _reservation: reservation.clone(),
                                })),
                                SpoolReaderFile::Positional(Arc::new(SpoolFile {
                                    file: reader,
                                    _reservation: reservation.clone(),
                                })),
                            );
                            #[cfg(not(unix))]
                            let (writer_file, reader_file) = (
                                SpoolWriterFile::Tokio(tokio::fs::File::from_std(file)),
                                SpoolReaderFile::Tokio(tokio::fs::File::from_std(reader)),
                            );
                            first = Some((reader_file, reservation.clone()));
                            self.spool = Some((writer_file, reservation));
                            true
                        } else {
                            false
                        }
                    }
                };
                if can_spool {
                    let bytes = bytes.split_to(disk_len);
                    let offset = self.disk_written;
                    match &mut self.spool.as_mut().unwrap().0 {
                        #[cfg(unix)]
                        SpoolWriterFile::Positional(file) => {
                            crate::io_uring::fs::write_all_at(file.clone(), offset, bytes).await?;
                        }
                        #[cfg(not(unix))]
                        SpoolWriterFile::Tokio(file) => {
                            file.write_all(&bytes).await?;
                            file.flush().await?;
                        }
                    }
                    self.disk_written += disk_len as u64;
                    send.send(Chunk::Disk {
                        offset,
                        length: disk_len,
                        first,
                    })
                    .await
                    .map_err(|_| "downstream cancelled")?;
                } else {
                    let permit = self
                        .memory
                        .clone()
                        .acquire_many_owned(length as u32)
                        .await?;
                    let bytes = bytes.split_to(length);
                    send.send(Chunk::Memory(Bytes::copy_from_slice(&bytes), Some(permit)))
                        .await
                        .map_err(|_| "downstream cancelled")?;
                }
            } else {
                let permit = self
                    .memory
                    .clone()
                    .acquire_many_owned(length as u32)
                    .await?;
                let bytes = bytes.split_to(length);
                send.send(Chunk::Memory(Bytes::copy_from_slice(&bytes), Some(permit)))
                    .await
                    .map_err(|_| "downstream cancelled")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{Full, StreamBody};
    #[tokio::test]
    async fn mixed_memory_and_disk_preserve_order_at_an_unaligned_spool_limit() {
        let _spool_lock = lock_global_spool_shared_for_test().await;
        let directory = tempfile::tempdir().unwrap();
        let policy = crate::cache::Policy {
            buffers: 2,
            buffer_size: 1024,
            max_temp_file_size: 6145,
            temp_path: directory.path().into(),
            ..Default::default()
        };
        let expected = Bytes::from((0..128 * 1024).map(|n| (n % 251) as u8).collect::<Vec<_>>());
        let response = wrap(
            Response::new(Payload::Full(Full::new(expected.clone()))),
            &policy,
            Duration::from_secs(1),
            None,
            None,
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            expected
        );
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    #[tokio::test]
    async fn disk_spill_is_bounded_and_cancelled_consumers_release_it() {
        let _spool_lock = lock_global_spool_shared_for_test().await;
        let directory = tempfile::tempdir().unwrap();
        let policy = crate::cache::Policy {
            buffers: 2,
            buffer_size: 1024,
            max_temp_file_size: 4096,
            temp_path: directory.path().into(),
            ..Default::default()
        };
        let produced = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = produced.clone();
        let stream = futures::stream::repeat_with(move || {
            observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(&[1; 1024])))
        });
        let response = wrap(
            Response::new(Payload::Stream(Box::pin(StreamBody::new(stream)))),
            &policy,
            Duration::from_secs(1),
            None,
            None,
        );
        let until = Instant::now() + Duration::from_secs(2);
        while produced.load(std::sync::atomic::Ordering::Relaxed) < 6 && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let count = produced.load(std::sync::atomic::Ordering::Relaxed);
        assert!((6..=8).contains(&count));
        drop(response);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let stopped = produced.load(std::sync::atomic::Ordering::Relaxed);
        assert!((6..=8).contains(&stopped));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(produced.load(std::sync::atomic::Ordering::Relaxed), stopped);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    #[tokio::test]
    async fn cache_publication_precedes_the_last_content_length_frame() {
        let _spool_lock = lock_global_spool_shared_for_test().await;
        let directory = tempfile::tempdir().unwrap();
        let config = crate::cache::ZoneConfig {
            name: "test".into(),
            path: directory.path().join("cache"),
            keys_size: 128 * 1024,
            max_size: 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![],
        };
        let zone = crate::cache::Zone::open(&config).unwrap();
        let mut policy = crate::cache::Policy::default();
        policy.valid.insert(200, Duration::from_secs(60));
        let headers = http::HeaderMap::new();
        let key = crate::cache::digest("key");
        let metadata =
            crate::cache::metadata(&policy, key.clone(), &headers, 200, &headers).unwrap();
        let writer = zone.writer(metadata, None).await.unwrap();
        let payload = Bytes::from_static(b"complete");
        let response = Response::builder()
            .header("content-length", payload.len())
            .body(Payload::Full(Full::new(payload.clone())))
            .unwrap();
        let mut response = wrap(
            response,
            &policy,
            Duration::from_secs(1),
            None,
            Some(writer),
        );
        assert_eq!(
            response
                .body_mut()
                .frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
            payload
        );
        // Model HTTP/1 stopping as soon as the advertised length has been emitted.
        drop(response);
        assert!(zone.lookup(&key, &headers).await.is_some());
    }
    #[tokio::test]
    async fn buffered_reader_obeys_an_absolute_deadline_during_upstream_waits() {
        let _spool_lock = lock_global_spool_shared_for_test().await;
        let stream = futures::stream::pending::<Result<Frame<Bytes>, BoxError>>();
        let response = wrap(
            Response::new(Payload::Stream(Box::pin(StreamBody::new(stream)))),
            &crate::cache::Policy::default(),
            Duration::from_secs(10),
            Some(Instant::now() + Duration::from_millis(20)),
            None,
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(300), response.into_body().collect())
                .await
                .unwrap()
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancelled_response_spool_keeps_global_quota_until_pending_write_finishes() {
        use futures::StreamExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let _spool_lock = lock_global_spool_exclusive_for_test().await;
            let directory = tempfile::tempdir().unwrap();
            let policy = crate::cache::Policy {
                buffers: 1,
                buffer_size: 1024,
                max_temp_file_size: 16 * 1024,
                temp_path: directory.path().into(),
                ..Default::default()
            };
            let (first_spooled, first_spooled_rx) = tokio::sync::oneshot::channel();
            let (send_second, second_rx) = tokio::sync::oneshot::channel();
            let frames = futures::stream::iter(vec![
                // Chunk 0 fills the 1024-byte memory semaphore; Chunk 1 creates and spools 4096 bytes.
                Ok::<_, BoxError>(Frame::data(Bytes::from(vec![b'a'; 1024]))),
                Ok::<_, BoxError>(Frame::data(Bytes::from(vec![b'b'; 4096]))),
            ])
            .chain(futures::stream::once(async move {
                let _ = first_spooled.send(());
                second_rx.await.unwrap();
                Ok(Frame::data(Bytes::from(vec![b'c'; 4096])))
            }));
            let before = global_spool_used_for_test();
            let response = wrap(
                Response::new(Payload::Stream(Box::pin(StreamBody::new(frames)))),
                &policy,
                Duration::from_secs(10),
                None,
                None,
            );
            first_spooled_rx.await.unwrap();
            // Wait until the first 4096-byte spool write completes and reserves global spool bytes.
            let deadline = Instant::now() + Duration::from_secs(2);
            while global_spool_used_for_test() < before + 4096 && Instant::now() < deadline {
                tokio::task::yield_now().await;
            }
            let after_first = global_spool_used_for_test();
            assert!(after_first >= before + 4096);

            // Occupy the single blocking worker so the second spool write queues behind it.
            let (release, wait) = std::sync::mpsc::channel();
            let (started, busy) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(10)).ok();
            });
            busy.await.unwrap();

            send_second.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while global_spool_used_for_test() < after_first + 4096 && Instant::now() < deadline {
                tokio::task::yield_now().await;
            }
            let after_second = global_spool_used_for_test();
            assert!(after_second >= after_first + 4096);

            // Dropping the downstream response aborts the pump task immediately, but the
            // queued write still owns `Arc<SpoolFile>` so global quota must stay reserved.
            drop(response);
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                global_spool_used_for_test() >= after_first + 4096,
                "global spool quota released while positional disk write was still queued"
            );

            release.send(()).unwrap();
            worker.await.unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(global_spool_used_for_test() <= before);
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        });
    }

    #[tokio::test]
    async fn global_response_spool_limit_parses_units_and_runtime_setter_applies() {
        assert_eq!(parse_spool_limit_str("4096"), Some(4096));
        assert_eq!(parse_spool_limit_str("64k"), Some(64 * 1024));
        assert_eq!(parse_spool_limit_str("128MiB"), Some(128 * 1024 * 1024));
        assert_eq!(parse_spool_limit_str("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_spool_limit_str("0"), Some(0));
        assert_eq!(parse_spool_limit_str(""), None);
        assert_eq!(parse_spool_limit_str("not-a-size"), None);

        let _lock = lock_global_spool_exclusive_for_test().await;
        let prev = max_global_response_spool();
        set_max_global_response_spool(32 * 1024 * 1024);
        assert_eq!(max_global_response_spool(), 32 * 1024 * 1024);
        set_max_global_response_spool(prev);
        assert_eq!(max_global_response_spool(), prev);
    }
}
