use super::body::{BoxError, Counters, Payload, RequestBody};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

pub(crate) enum Replay {
    Empty,
    Buffered(Arc<Stored>),
    Streaming(Arc<Mutex<Streaming>>),
}
pub(crate) struct Streaming {
    body: RequestBody,
    counts: Arc<Counters>,
    generation: u64,
    started: bool,
    waiting: Option<std::task::Waker>,
}
impl Streaming {
    fn can_retry(&self) -> bool {
        !self.started && self.counts.request_error.load(Ordering::Relaxed) == 0
    }
}
pub(crate) struct Stored {
    data: Data,
    pub length: u64,
    pub trailers: Option<http::HeaderMap>,
    counts: Arc<Counters>,
}
enum Data {
    Memory(Bytes),
    Disk(Arc<SpoolFile>),
}

struct SpoolFile {
    file: std::fs::File,
    // Close the file before returning its bytes, including on a cancelled blocking write.
    reservation: Reservation,
}
impl std::borrow::Borrow<std::fs::File> for SpoolFile {
    fn borrow(&self) -> &std::fs::File {
        &self.file
    }
}
struct Reservation {
    remaining: Option<Arc<AtomicU64>>,
    bytes: AtomicU64,
}
impl Reservation {
    fn grow(&self, additional: u64) -> crate::error::Result<()> {
        if let Some(remaining) = &self.remaining {
            remaining
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
                    free.checked_sub(additional)
                })
                .map_err(|_| crate::proxy::error(503, "upload temporary file quota exhausted"))?;
            self.bytes.fetch_add(additional, Ordering::Relaxed);
        }
        Ok(())
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(remaining) = &self.remaining {
            remaining.fetch_add(*self.bytes.get_mut(), Ordering::Relaxed);
        }
    }
}
impl Replay {
    pub async fn prepare(
        mut body: RequestBody,
        buffered: bool,
        policy: &crate::upstream::RequestPolicy,
        counts: Arc<Counters>,
        remaining: Option<&Arc<AtomicU64>>,
    ) -> crate::error::Result<Self> {
        if body.is_end_stream() {
            return Ok(Self::Empty);
        }
        if !buffered {
            return Ok(Self::Streaming(Arc::new(Mutex::new(Streaming {
                body,
                counts,
                generation: 0,
                started: false,
                waiting: None,
            }))));
        }
        let mut memory = BytesMut::new();
        let mut disk: Option<Arc<SpoolFile>> = None;
        let mut disk_written = 0u64;
        let mut length = 0;
        let mut trailers: Option<http::HeaderMap> = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| counts.request_error(true, "incomplete request body"))?;
            if frame.is_trailers() {
                if let Ok(values) = frame.into_trailers() {
                    match &mut trailers {
                        Some(existing) => existing.extend(values),
                        None => trailers = Some(values),
                    }
                }
                continue;
            }
            let Ok(bytes) = frame.into_data() else {
                continue;
            };
            if bytes.is_empty() {
                continue;
            }
            length += bytes.len() as u64;
            if disk.is_none() && memory.len().saturating_add(bytes.len()) <= policy.buffer_size {
                memory.extend_from_slice(&bytes);
                continue;
            }
            let prefix = std::mem::take(&mut memory).freeze();
            let additional = (prefix.len() + bytes.len()) as u64;
            let spool = match disk.take() {
                Some(spool) => {
                    spool.reservation.grow(additional)?;
                    spool
                }
                None => {
                    let reservation = Reservation {
                        remaining: remaining.cloned(),
                        bytes: AtomicU64::new(0),
                    };
                    reservation.grow(additional)?;
                    let path = policy.temp_path.clone();
                    tokio::task::spawn_blocking(move || {
                        std::fs::create_dir_all(&path)?;
                        let file = tempfile::tempfile_in(path)?;
                        Ok::<_, std::io::Error>(Arc::new(SpoolFile { file, reservation }))
                    })
                    .await
                    .map_err(|e| crate::proxy::error(500, e.to_string()))?
                    .map_err(spool_error)?
                }
            };
            // Always use positional pwrite (`write_all_at`) whether io_uring is active or
            // falls back to blocking I/O, so kernel seek cursor 0 can never overwrite prior data.
            disk = Some(spool.clone());
            if !prefix.is_empty() {
                let n = prefix.len() as u64;
                crate::io_uring::fs::write_all_at(spool.clone(), disk_written, prefix)
                    .await
                    .map_err(spool_error)?;
                disk_written += n;
            }
            if !bytes.is_empty() {
                let n = bytes.len() as u64;
                crate::io_uring::fs::write_all_at(spool, disk_written, bytes)
                    .await
                    .map_err(spool_error)?;
                disk_written += n;
            }
        }
        let data = if let Some(file) = disk {
            Data::Disk(file)
        } else {
            Data::Memory(memory.freeze())
        };
        if length == 0 && trailers.is_none() {
            return Ok(Self::Empty);
        }
        Ok(Self::Buffered(Arc::new(Stored {
            data,
            length,
            trailers,
            counts,
        })))
    }
    pub(crate) fn can_retry(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Buffered(_) => true,
            Self::Streaming(state) => state.lock().unwrap_or_else(|e| e.into_inner()).can_retry(),
        }
    }

    pub(super) fn retry<T>(&self, select: impl FnOnce() -> Option<T>) -> Option<(T, RequestBody)> {
        let Self::Streaming(state) = self else {
            return Some((select()?, self.body()));
        };
        // An HTTP/2 upload may still be polled after its early response. Transfer
        // ownership with the endpoint lease, before that task can consume a frame.
        let inner = state.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.can_retry() {
            return None;
        }
        Some((select()?, Self::streaming_body(state, inner)))
    }

    fn streaming_body(
        state: &Arc<Mutex<Streaming>>,
        mut inner: std::sync::MutexGuard<'_, Streaming>,
    ) -> RequestBody {
        inner.generation += 1;
        let generation = inner.generation;
        let counts = inner.counts.clone();
        let waiting = inner.waiting.take();
        drop(inner);
        if let Some(waker) = waiting {
            waker.wake();
        }
        RequestBody::replayed(
            Payload::Stream(Box::pin(Stream {
                state: state.clone(),
                generation,
            })),
            counts,
        )
    }

    pub fn body(&self) -> RequestBody {
        let (payload, counts) = match self {
            Self::Empty => return RequestBody::empty(),
            Self::Buffered(stored) => {
                if stored.trailers.is_none()
                    && let Data::Memory(bytes) = &stored.data
                {
                    return RequestBody::replayed(
                        Payload::Full(http_body_util::Full::new(bytes.clone())),
                        stored.counts.clone(),
                    );
                }
                let stream = futures::stream::try_unfold(
                    (stored.clone(), 0, false),
                    |(stored, offset, sent_trailers)| async move {
                        if offset == stored.length {
                            return Ok::<_, BoxError>(
                                (!sent_trailers)
                                    .then(|| stored.trailers.clone())
                                    .flatten()
                                    .map(|trailers| {
                                        (Frame::trailers(trailers), (stored, offset, true))
                                    }),
                            );
                        }
                        let length = (stored.length - offset).min(64 * 1024) as usize;
                        let bytes = match &stored.data {
                            Data::Memory(bytes) => {
                                bytes.slice(offset as usize..offset as usize + length)
                            }
                            Data::Disk(spool) => {
                                crate::io_uring::fs::read_exact_at(spool.clone(), offset, length)
                                    .await
                                    .map_err(|err| -> BoxError {
                                        stored.counts.request_error.store(4, Ordering::Relaxed);
                                        format!("request spool read failed: {err}").into()
                                    })?
                            }
                        };
                        Ok(Some((
                            Frame::data(bytes),
                            (stored, offset + length as u64, false),
                        )))
                    },
                );
                (
                    super::buffering::stream_payload(
                        stream,
                        stored.trailers.is_none().then_some(stored.length),
                    ),
                    stored.counts.clone(),
                )
            }
            Self::Streaming(state) => {
                return Self::streaming_body(
                    state,
                    state.lock().unwrap_or_else(|e| e.into_inner()),
                );
            }
        };
        // Client accounting and upload deadlines belong to the original body;
        // replaying it must not consume the client's byte quota a second time.
        RequestBody::replayed(payload, counts)
    }
}
fn spool_error(error: std::io::Error) -> Box<crate::error::Error> {
    crate::proxy::error(500, format!("request spool: {error}"))
}
struct Stream {
    state: Arc<Mutex<Streaming>>,
    generation: u64,
}
impl Drop for Stream {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation == self.generation {
            state.waiting = None;
            if !state.started {
                return;
            }
            // A consumed stream cannot be retried. A fixed-length HTTP/1 sender
            // may finish at the last byte without polling the client's FIN.
            state.body.finish_upload_time();
        }
    }
}
impl Body for Stream {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation != self.generation {
            return Poll::Ready(None);
        }
        let Poll::Ready(frame) = Pin::new(&mut state.body).poll_frame(cx) else {
            if !state.started {
                state.waiting = Some(cx.waker().clone());
            }
            return Poll::Pending;
        };
        state.waiting = None;
        if frame.as_ref().is_some_and(|f| {
            f.as_ref()
                .is_ok_and(|f| f.is_trailers() || f.data_ref().is_some_and(|b| !b.is_empty()))
        }) {
            state.started = true;
        }
        Poll::Ready(frame)
    }
    fn size_hint(&self) -> SizeHint {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation == self.generation {
            state.body.size_hint()
        } else {
            SizeHint::with_exact(0)
        }
    }
    fn is_end_stream(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.generation != self.generation || state.body.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use std::time::Duration;

    #[test]
    fn cancelled_upload_keeps_quota_until_pending_write_finishes() {
        use futures::StreamExt;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let policy = crate::upstream::RequestPolicy {
                temp_path: dir.path().into(),
                buffer_size: 0,
                ..Default::default()
            };
            let budget = Arc::new(AtomicU64::new(8192));
            let counts = Arc::new(Counters::default());
            let (written, first_done) = tokio::sync::oneshot::channel();
            let (send_next, next) = tokio::sync::oneshot::channel();
            let frames = futures::stream::once(async {
                Ok::<_, BoxError>(Frame::data(Bytes::from(vec![0; 4096])))
            })
            .chain(futures::stream::once(async move {
                written.send(()).unwrap();
                next.await.unwrap();
                Ok(Frame::data(Bytes::from(vec![1; 4096])))
            }));
            let body = RequestBody::new(
                Payload::Stream(Box::pin(StreamBody::new(frames))),
                counts.clone(),
                8192,
                Duration::from_secs(10),
            );
            let mut pending = Box::pin(Replay::prepare(body, true, &policy, counts, Some(&budget)));
            tokio::select! {
                _ = &mut pending => panic!("upload finished before second frame"),
                result = first_done => result.unwrap(),
            }
            // Occupy the only blocking worker so cancellation races with a queued write
            // deterministically, without depending on disk speed or scheduler timing.
            let (release, wait) = std::sync::mpsc::channel();
            let (started, busy) = tokio::sync::oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(10)).ok();
            });
            busy.await.unwrap();
            send_next.send(()).unwrap();
            assert!(futures::poll!(&mut pending).is_pending());
            assert_eq!(budget.load(Ordering::Relaxed), 0);
            drop(pending);
            assert_eq!(budget.load(Ordering::Relaxed), 0);
            release.send(()).unwrap();
            worker.await.unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(budget.load(Ordering::Relaxed), 8192);
        });
    }

    #[tokio::test]
    async fn memory_and_disk_replays_preserve_bytes_trailers_and_client_accounting() {
        let expected = Bytes::from((0..70 * 1024).map(|n| (n % 251) as u8).collect::<Vec<_>>());
        for buffer_size in [512, 128 * 1024] {
            let directory = tempfile::tempdir().unwrap();
            let policy = crate::upstream::RequestPolicy {
                buffer_size,
                temp_path: directory.path().into(),
                ..Default::default()
            };
            let counts = Arc::new(Counters::default());
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-checksum", http::HeaderValue::from_static("complete"));
            let frames = expected
                .chunks(511)
                .map(|b| Ok::<_, BoxError>(Frame::data(Bytes::copy_from_slice(b))))
                .chain(std::iter::once(Ok(Frame::trailers(trailers.clone()))))
                .collect::<Vec<_>>();
            let mut body = RequestBody::new(
                Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames)))),
                counts.clone(),
                expected.len() as u64,
                Duration::from_secs(1),
            );
            let inspected = body
                .inspect(crate::body::BodyPolicy {
                    inspection: crate::body::Inspection::Prefix(5),
                    ..Default::default()
                })
                .await
                .unwrap()
                .unwrap();
            assert_eq!(inspected.bytes, expected.slice(..5));
            let replay = Replay::prepare(body, true, &policy, counts.clone(), None)
                .await
                .unwrap();
            let (a, b) = tokio::join!(replay.body().collect(), replay.body().collect());
            for body in [a.unwrap(), b.unwrap()] {
                assert_eq!(body.trailers(), Some(&trailers));
                assert_eq!(body.to_bytes(), expected);
            }
            assert_eq!(
                counts.request.load(Ordering::Relaxed),
                expected.len() as u64
            );
            #[cfg(unix)]
            assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
        }
    }
    #[tokio::test]
    async fn streaming_can_change_attempts_only_before_consuming_body_data() {
        let counts = Arc::new(Counters::default());
        let body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::once(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"upload")))
            })))),
            counts.clone(),
            6,
            Duration::from_secs(1),
        );
        let replay = Replay::prepare(body, false, &Default::default(), counts.clone(), None)
            .await
            .unwrap();
        let old = replay.body();
        let (_, mut current) = replay.retry(|| Some(())).unwrap();
        assert!(replay.can_retry());
        assert!(old.collect().await.unwrap().to_bytes().is_empty());
        // A failed selection must leave the current sender in possession of the body.
        assert!(replay.retry(|| None::<()>).is_none());
        assert_eq!(
            current.frame().await.unwrap().unwrap().into_data().unwrap(),
            b"upload"[..]
        );
        assert!(!replay.can_retry());
        assert!(replay.retry(|| Some(())).is_none());
        assert_eq!(counts.request.load(Ordering::Relaxed), 6);
    }
    #[tokio::test(start_paused = true)]
    async fn inspection_and_buffering_share_one_upload_deadline_across_progress() {
        use futures::StreamExt;
        let frames = futures::stream::iter(0..4).then(|_| async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"x")))
        });
        let counts = Arc::new(Counters::default());
        let mut body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(frames))),
            counts.clone(),
            10,
            Duration::from_millis(60),
        );
        let _ = body.limit_upload_time(Duration::from_millis(75));
        body.inspect(crate::body::BodyPolicy {
            inspection: crate::body::Inspection::Prefix(1),
            ..Default::default()
        })
        .await
        .unwrap();
        let error = Replay::prepare(body, true, &Default::default(), counts.clone(), None)
            .await
            .err()
            .unwrap();
        assert!(matches!(
            error.etype(),
            crate::error::ErrorType::HTTPStatus(408)
        ));
        assert_eq!(counts.request.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn buffering_retains_client_size_and_idle_timeout_failures() {
        let counts = Arc::new(Counters::default());
        let body = RequestBody::new(
            Payload::Full(http_body_util::Full::new(Bytes::from_static(b"too large"))),
            counts.clone(),
            3,
            Duration::from_secs(1),
        );
        let error = Replay::prepare(body, true, &Default::default(), counts, None)
            .await
            .err()
            .unwrap();
        assert!(matches!(
            error.etype(),
            crate::error::ErrorType::HTTPStatus(413)
        ));
        let counts = Arc::new(Counters::default());
        let body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::pending::<
                Result<Frame<Bytes>, BoxError>,
            >()))),
            counts.clone(),
            100,
            Duration::from_millis(10),
        );
        let error = tokio::time::timeout(
            Duration::from_secs(1),
            Replay::prepare(body, true, &Default::default(), counts, None),
        )
        .await
        .unwrap()
        .err()
        .unwrap();
        assert!(matches!(
            error.etype(),
            crate::error::ErrorType::HTTPStatus(408)
        ));
    }
}
