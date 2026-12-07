use super::body::{BoxError, Payload};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Response, body::Frame};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
};

enum Chunk {
    Memory(Bytes, Option<OwnedSemaphorePermit>),
    Disk {
        length: usize,
        first: Option<(tokio::fs::File, Arc<tempfile::NamedTempFile>)>,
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
    file: Option<tokio::fs::File>,
    temporary: Option<Arc<tempfile::NamedTempFile>>,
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
    let (parts, mut body) = response.into_parts();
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
        let waker = futures::task::noop_waker_ref();
        let mut cx = Context::from_waker(waker);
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
                        let bytes = if let Some(chunk) = first {
                            chunk
                        } else {
                            Bytes::from(initial)
                        };
                        return Response::from_parts(parts, Payload::Full(Full::new(bytes)));
                    }
                }
                Poll::Ready(None) => {
                    let bytes = if let Some(chunk) = first {
                        chunk
                    } else {
                        Bytes::from(initial)
                    };
                    return Response::from_parts(parts, Payload::Full(Full::new(bytes)));
                }
                Poll::Ready(Some(Err(err))) => {
                    let err_msg = err;
                    let prefix =
                        first.or_else(|| (!initial.is_empty()).then(|| Bytes::from(initial)));
                    let stream = futures::stream::iter(
                        prefix
                            .into_iter()
                            .map(|b| Ok(Frame::data(b)))
                            .chain(std::iter::once(Err(err_msg))),
                    );
                    return Response::from_parts(parts, stream_payload(stream, length));
                }
                Poll::Pending => break,
            }
        }
    }
    let response_buf_policy = policy.clone();
    // Queue metadata is bounded independently of disk bytes and upstream frame sizes.
    let slots = if enabled {
        (policy.max_temp_file_size / policy.buffer_size as u64 + policy.buffers as u64)
            .clamp(2, 16384) as usize
    } else {
        1
    };
    let (send, receive) = mpsc::channel(slots);
    let initial_bytes = first.or_else(|| (!initial.is_empty()).then(|| Bytes::from(initial)));
    let task = tokio::spawn(async move {
        let pump = async {
            let mut pre = Prebuffered {
                initial: initial_bytes,
                overflow: pending_overflow,
                trailer: pending_trailer,
            };
            pump_with_prefix(
                body,
                &response_buf_policy,
                enabled,
                read_timeout,
                writer,
                &send,
                &mut pre,
            )
            .await
        };
        let result = match deadline {
            Some(at) => tokio::time::timeout_at(at.into(), pump)
                .await
                .map_err(|_| -> BoxError { "request deadline exceeded".into() })
                .and_then(|r| r),
            None => pump.await,
        };
        let end = match result {
            Ok(()) => Chunk::End,
            Err(error) => Chunk::Failure(error),
        };
        let _ = send.send(end).await;
    });
    let reader = Reader {
        receive,
        file: None,
        temporary: None,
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
            Some(Chunk::Disk { length, first }) => {
                if let Some((file, temporary)) = first {
                    reader.file = Some(file);
                    reader.temporary = Some(temporary);
                }
                let mut bytes = vec![0; length];
                reader
                    .file
                    .as_mut()
                    .ok_or("missing response spool")?
                    .read_exact(&mut bytes)
                    .await?;
                Frame::data(Bytes::from(bytes))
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

struct CoalesceState {
    parts: Option<http::response::Parts>,
    body: Payload,
    first: Option<Bytes>,
    buf: Vec<u8>,
    expected: usize,
    length: Option<u64>,
    mem_budget: usize,
}

pub(super) struct CoalescePending {
    state: CoalesceState,
    policy: crate::cache::Policy,
    read_timeout: Duration,
}

enum CoalesceStep {
    Done(Response<Payload>),
    Pending,
}

impl CoalesceState {
    fn step(
        &mut self,
        next: Option<Result<Frame<Bytes>, BoxError>>,
        policy: &crate::cache::Policy,
        read_timeout: Duration,
    ) -> Result<CoalesceStep, BoxError> {
        use hyper::body::Body;
        let Some(frame) = next else {
            let body_bytes = if let Some(chunk) = self.first.take() {
                chunk
            } else {
                Bytes::from(std::mem::take(&mut self.buf))
            };
            return Ok(CoalesceStep::Done(Response::from_parts(
                self.parts.take().unwrap(),
                Payload::Full(Full::new(body_bytes)),
            )));
        };
        let frame = frame?;
        if let Some(trailers) = frame.trailers_ref() {
            let trailers = trailers.clone();
            let prefix = self.first.take().or_else(|| {
                (!self.buf.is_empty()).then(|| Bytes::from(std::mem::take(&mut self.buf)))
            });
            let stream = futures::stream::iter(
                prefix
                    .into_iter()
                    .map(|b| Ok(Frame::data(b)))
                    .chain(std::iter::once(Ok(Frame::trailers(trailers)))),
            );
            return Ok(CoalesceStep::Done(Response::from_parts(
                self.parts.take().unwrap(),
                stream_payload(stream, self.length),
            )));
        }
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            let current_len = self.first.as_ref().map_or(self.buf.len(), Bytes::len);
            if current_len.saturating_add(data.len()) > self.mem_budget {
                let prefix = self.first.take().or_else(|| {
                    (!self.buf.is_empty()).then(|| Bytes::from(std::mem::take(&mut self.buf)))
                });
                let empty_body = Payload::Full(Full::new(Bytes::new()));
                let rebuilt = Response::from_parts(
                    self.parts.take().unwrap(),
                    std::mem::replace(&mut self.body, empty_body),
                );
                return Ok(CoalesceStep::Done(wrap_with_pre(
                    rebuilt,
                    policy,
                    read_timeout,
                    None,
                    None,
                    prefix,
                    Some(data),
                )));
            }
            if self.first.is_none() && self.buf.is_empty() {
                if self.body.is_end_stream() {
                    return Ok(CoalesceStep::Done(Response::from_parts(
                        self.parts.take().unwrap(),
                        Payload::Full(Full::new(data)),
                    )));
                }
                self.first = Some(data);
            } else {
                if let Some(prev) = self.first.take() {
                    self.buf.reserve(self.expected.max(prev.len() + data.len()));
                    self.buf.extend_from_slice(&prev);
                }
                self.buf.extend_from_slice(&data);
                if self.body.is_end_stream() {
                    return Ok(CoalesceStep::Done(Response::from_parts(
                        self.parts.take().unwrap(),
                        Payload::Full(Full::new(Bytes::from(std::mem::take(&mut self.buf)))),
                    )));
                }
            }
        }
        Ok(CoalesceStep::Pending)
    }
}

pub(super) fn try_coalesce_sync(
    mut response: Response<Payload>,
    policy: &crate::cache::Policy,
    read_timeout: Duration,
    has_accel_buffering: bool,
    has_accel_expires: bool,
) -> Result<Result<Response<Payload>, Box<CoalescePending>>, BoxError> {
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
        return Ok(Ok(wrap(response, policy, read_timeout, None, None)));
    }
    if has_accel_buffering {
        response.headers_mut().remove("x-accel-buffering");
    }
    if has_accel_expires {
        response.headers_mut().remove("x-accel-expires");
    }
    let (parts, body) = response.into_parts();
    let mut state = CoalesceState {
        parts: Some(parts),
        body,
        first: None,
        buf: Vec::new(),
        expected: length.unwrap_or(0) as usize,
        length,
        mem_budget,
    };
    let waker = futures::task::noop_waker_ref();
    loop {
        let ready = {
            let mut cx = Context::from_waker(waker);
            Pin::new(&mut state.body).poll_frame(&mut cx)
        };
        let Poll::Ready(next) = ready else {
            return Ok(Err(Box::new(CoalescePending {
                state,
                policy: policy.clone(),
                read_timeout,
            })));
        };
        if let CoalesceStep::Done(resp) = state.step(next, policy, read_timeout)? {
            return Ok(Ok(resp));
        }
    }
}

#[cold]
#[inline(never)]
pub(super) fn coalesce_slow(
    mut pending: Box<CoalescePending>,
) -> Pin<Box<dyn std::future::Future<Output = Result<Response<Payload>, BoxError>> + Send>> {
    Box::pin(async move {
        use hyper::body::Body;
        let inline_timed = matches!(pending.state.body, Payload::Inline(_));
        let waker = futures::task::noop_waker_ref();
        loop {
            let ready = {
                let mut cx = Context::from_waker(waker);
                Pin::new(&mut pending.state.body).poll_frame(&mut cx)
            };
            let next = match ready {
                Poll::Ready(next) => next,
                Poll::Pending if inline_timed || pending.read_timeout.is_zero() => {
                    pending.state.body.frame().await
                }
                Poll::Pending => {
                    tokio::time::timeout(pending.read_timeout, pending.state.body.frame())
                        .await
                        .map_err(|_| -> BoxError {
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream body timed out",
                            )
                            .into()
                        })?
                }
            };
            if let CoalesceStep::Done(resp) =
                pending
                    .state
                    .step(next, &pending.policy, pending.read_timeout)?
            {
                return Ok(resp);
            }
        }
    })
}

fn wrap_with_pre(
    response: Response<Payload>,
    policy: &crate::cache::Policy,
    read_timeout: Duration,
    deadline: Option<Instant>,
    writer: Option<crate::cache::Writer>,
    initial_bytes: Option<Bytes>,
    pending_overflow: Option<Bytes>,
) -> Response<Payload> {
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
    let (parts, body) = response.into_parts();
    let response_buf_policy = policy.clone();
    let slots = (policy.max_temp_file_size / policy.buffer_size as u64 + policy.buffers as u64)
        .clamp(2, 16384) as usize;
    let (send, receive) = mpsc::channel(slots);
    let task = tokio::spawn(async move {
        let pump = async {
            let mut pre = Prebuffered {
                initial: initial_bytes,
                overflow: pending_overflow,
                trailer: None,
            };
            pump_with_prefix(
                body,
                &response_buf_policy,
                true,
                read_timeout,
                writer,
                &send,
                &mut pre,
            )
            .await
        };
        let result = match deadline {
            Some(at) => tokio::time::timeout_at(at.into(), pump)
                .await
                .map_err(|_| -> BoxError { "request deadline exceeded".into() })
                .and_then(|r| r),
            None => pump.await,
        };
        let end = match result {
            Ok(()) => Chunk::End,
            Err(error) => Chunk::Failure(error),
        };
        let _ = send.send(end).await;
    });
    let reader = Reader {
        receive,
        file: None,
        temporary: None,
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
            Some(Chunk::Disk { length, first }) => {
                if let Some((file, temporary)) = first {
                    reader.file = Some(file);
                    reader.temporary = Some(temporary);
                }
                let mut bytes = vec![0; length];
                reader
                    .file
                    .as_mut()
                    .ok_or("missing response spool")?
                    .read_exact(&mut bytes)
                    .await?;
                Frame::data(Bytes::from(bytes))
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

struct Prebuffered {
    initial: Option<Bytes>,
    overflow: Option<Bytes>,
    trailer: Option<http::HeaderMap>,
}

pub(super) fn file_payload<T: Send + 'static>(
    file: tokio::fs::File,
    length: u64,
    keepalive: T,
) -> Payload {
    let stream = futures::stream::try_unfold(
        (file, length, keepalive),
        |(mut file, remaining, keepalive)| async move {
            if remaining == 0 {
                return Ok::<_, BoxError>(None);
            }
            let mut buffer = vec![0; remaining.min(64 * 1024) as usize];
            let n = file.read(&mut buffer).await?;
            if n == 0 {
                return Err("file changed during transmission".into());
            }
            buffer.truncate(n);
            Ok(Some((
                Frame::data(Bytes::from(buffer)),
                (file, remaining - n as u64, keepalive),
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
    spool: Option<(tokio::fs::File, Arc<tempfile::NamedTempFile>)>,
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
        while !bytes.is_empty() {
            let length = bytes.len().min(policy.buffer_size);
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
                let length = bytes
                    .len()
                    .min(64 * 1024)
                    .min((policy.max_temp_file_size - self.disk_written) as usize);
                let bytes = bytes.split_to(length);
                let mut first = None;
                if self.spool.is_none() {
                    let path = policy.temp_path.clone();
                    let (temporary, file, reader) =
                        tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                            std::fs::create_dir_all(&path)?;
                            let temporary = tempfile::Builder::new()
                                .prefix(".rgnix-buffer-")
                                .tempfile_in(path)?;
                            let file = temporary.reopen()?;
                            let reader = temporary.reopen()?;
                            // Keep independent file offsets, then unlink so even a
                            // killed process cannot leave response spools behind.
                            #[cfg(unix)]
                            std::fs::remove_file(temporary.path())?;
                            Ok((temporary, file, reader))
                        })
                        .await??;
                    let file = tokio::fs::File::from_std(file);
                    let reader = tokio::fs::File::from_std(reader);
                    let temporary = Arc::new(temporary);
                    first = Some((reader, temporary.clone()));
                    self.spool = Some((file, temporary));
                }
                let file = &mut self.spool.as_mut().unwrap().0;
                file.write_all(&bytes).await?;
                file.flush().await?;
                self.disk_written += length as u64;
                send.send(Chunk::Disk { length, first })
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
}
