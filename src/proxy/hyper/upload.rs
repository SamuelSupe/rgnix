use super::body::{BoxError, Counters, Payload, RequestBody};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use std::{
    io::{Read, Seek, SeekFrom},
    pin::Pin,
    sync::{Arc, Mutex, atomic::Ordering},
    task::{Context, Poll},
};
use tokio::io::AsyncWriteExt;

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
}
pub(crate) struct Stored {
    data: Data,
    pub length: u64,
    pub trailers: Option<http::HeaderMap>,
    counts: Arc<Counters>,
}
enum Data {
    Memory(Bytes),
    Disk(Mutex<std::fs::File>),
}
impl Replay {
    pub async fn prepare(
        mut body: RequestBody,
        buffered: bool,
        policy: &crate::upstream::RequestPolicy,
        counts: Arc<Counters>,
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
            }))));
        }
        let mut memory = BytesMut::new();
        let mut disk: Option<tokio::fs::File> = None;
        let mut length = 0;
        let mut trailers = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| counts.request_error(true, "incomplete request body"))?;
            if let Some(values) = frame.trailers_ref() {
                trailers = Some(values.clone());
                continue;
            }
            let Ok(bytes) = frame.into_data() else {
                continue;
            };
            length += bytes.len() as u64;
            if disk.is_none() && memory.len().saturating_add(bytes.len()) <= policy.buffer_size {
                memory.extend_from_slice(&bytes);
                continue;
            }
            if disk.is_none() {
                let path = policy.temp_path.clone();
                let file = tokio::task::spawn_blocking(move || {
                    std::fs::create_dir_all(&path)?;
                    // tempfile_in is anonymous on Unix, including after SIGKILL.
                    tempfile::tempfile_in(path)
                })
                .await
                .map_err(|e| crate::proxy::error(500, e.to_string()))?
                .map_err(|e| crate::proxy::error(500, format!("request spool: {e}")))?;
                let mut file = tokio::fs::File::from_std(file);
                file.write_all(&memory).await.map_err(spool_error)?;
                memory.clear();
                disk = Some(file);
            }
            for chunk in bytes.chunks(64 * 1024) {
                disk.as_mut()
                    .unwrap()
                    .write_all(chunk)
                    .await
                    .map_err(spool_error)?;
            }
        }
        let data = if let Some(mut file) = disk {
            file.flush().await.map_err(spool_error)?;
            Data::Disk(Mutex::new(file.into_std().await))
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
    pub fn can_retry(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Buffered(_) => true,
            Self::Streaming(state) => !state.lock().unwrap().started,
        }
    }
    pub fn body(&self) -> RequestBody {
        let counts = match self {
            Self::Empty => return RequestBody::empty(),
            Self::Buffered(stored) => stored.counts.clone(),
            Self::Streaming(state) => state.lock().unwrap().counts.clone(),
        };
        let payload = match self {
            Self::Empty => return RequestBody::empty(),
            Self::Buffered(stored) => {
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
                            Data::Disk(_) => {
                                let file = stored.clone();
                                let result =
                                    tokio::task::spawn_blocking(move || -> std::io::Result<_> {
                                        let Data::Disk(file) = &file.data else {
                                            unreachable!()
                                        };
                                        // Seek+read are serialized so a cancelled attempt cannot
                                        // change a retry's logical file offset.
                                        let mut file = file.lock().unwrap();
                                        file.seek(SeekFrom::Start(offset))?;
                                        let mut bytes = vec![0; length];
                                        file.read_exact(&mut bytes)?;
                                        Ok(Bytes::from(bytes))
                                    })
                                    .await;
                                match result {
                                    Ok(Ok(bytes)) => bytes,
                                    other => {
                                        stored.counts.request_error.store(4, Ordering::Relaxed);
                                        return Err(format!(
                                            "request spool read failed: {other:?}"
                                        )
                                        .into());
                                    }
                                }
                            }
                        };
                        Ok(Some((
                            Frame::data(bytes),
                            (stored, offset + length as u64, false),
                        )))
                    },
                );
                super::buffering::stream_payload(
                    stream,
                    stored.trailers.is_none().then_some(stored.length),
                )
            }
            Self::Streaming(state) => {
                let mut inner = state.lock().unwrap();
                inner.generation += 1;
                let generation = inner.generation;
                drop(inner);
                Payload::Stream(Box::pin(Stream {
                    state: state.clone(),
                    generation,
                }))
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
impl Body for Stream {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Poll::Ready(None);
        }
        let frame = std::task::ready!(Pin::new(&mut state.body).poll_frame(cx));
        if frame.as_ref().is_some_and(|f| {
            f.as_ref()
                .is_ok_and(|f| f.is_trailers() || f.data_ref().is_some_and(|b| !b.is_empty()))
        }) {
            state.started = true;
        }
        Poll::Ready(frame)
    }
    fn size_hint(&self) -> SizeHint {
        self.state.lock().unwrap().body.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.state.lock().unwrap().body.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;
    use std::time::Duration;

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
            let replay = Replay::prepare(body, true, &policy, counts.clone())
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
        let replay = Replay::prepare(body, false, &Default::default(), counts.clone())
            .await
            .unwrap();
        let old = replay.body();
        let mut current = replay.body();
        assert!(replay.can_retry());
        assert!(old.collect().await.unwrap().to_bytes().is_empty());
        assert_eq!(
            current.frame().await.unwrap().unwrap().into_data().unwrap(),
            b"upload"[..]
        );
        assert!(!replay.can_retry());
        assert_eq!(counts.request.load(Ordering::Relaxed), 6);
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
        let error = Replay::prepare(body, true, &Default::default(), counts)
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
            Replay::prepare(body, true, &Default::default(), counts),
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
