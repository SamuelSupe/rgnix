use super::io::Connection;
use crate::proxy::{Context as RequestContext, Proxy, completion::Completion};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use std::{
    collections::VecDeque,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) enum Payload {
    Incoming(Incoming),
    Inline(super::inline::InlineBody),
    Full(Full<Bytes>),
    Tarpit(crate::defense::deception::TarpitBody),
    Stream(Pin<Box<dyn Body<Data = Bytes, Error = BoxError> + Send>>),
    #[cfg(target_os = "linux")]
    SendFile(hyper::ext::SendFile),
}
impl Body for Payload {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match &mut *self {
            #[cfg(target_os = "linux")]
            Self::SendFile(_) => Poll::Ready(None),
            Self::Incoming(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|f| f.map(|r| r.map_err(Into::into))),
            Self::Inline(body) => Pin::new(body).poll_frame(cx),
            Self::Full(body) => Pin::new(body)
                .poll_frame(cx)
                .map(|f| f.map(|r| r.map_err(|never| match never {}))),
            Self::Tarpit(body) => Pin::new(body).poll_frame(cx),
            Self::Stream(body) => body.as_mut().poll_frame(cx),
        }
    }
    fn size_hint(&self) -> SizeHint {
        match self {
            #[cfg(target_os = "linux")]
            Self::SendFile(_) => SizeHint::with_exact(0),
            Self::Incoming(b) => b.size_hint(),
            Self::Inline(b) => b.size_hint(),
            Self::Full(b) => b.size_hint(),
            Self::Tarpit(b) => b.size_hint(),
            Self::Stream(b) => b.size_hint(),
        }
    }
    fn is_end_stream(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Self::SendFile(_) => true,
            Self::Incoming(b) => b.is_end_stream(),
            Self::Inline(b) => b.is_end_stream(),
            Self::Full(b) => b.is_end_stream(),
            Self::Tarpit(b) => b.is_end_stream(),
            Self::Stream(b) => b.is_end_stream(),
        }
    }
}

#[derive(Default)]
pub(crate) struct Counters {
    pub request: AtomicU64,
    pub response: AtomicU64,
    pub request_error: AtomicU8,
}
impl Counters {
    pub fn request_error_status(&self) -> u16 {
        match self.request_error.load(Ordering::Relaxed) {
            1 => 413,
            3 => 408,
            4 => 500,
            _ => 400,
        }
    }
    pub fn request_error(&self, downstream: bool, incomplete: &str) -> Box<crate::error::Error> {
        let err = match self.request_error.load(Ordering::Relaxed) {
            1 => return super::super::error(413, "request body too large"),
            3 => super::super::error(408, "request body timed out"),
            4 => return super::super::error(500, "request spool read failed"),
            _ => super::super::error(400, incomplete),
        };
        if downstream { err.into_down() } else { err }
    }
    pub fn upstream_request_error(&self) -> Option<Box<crate::error::Error>> {
        match self.request_error.load(Ordering::Relaxed) {
            1..=4 => Some(self.request_error(true, "incomplete request body")),
            _ => None,
        }
    }
}

pub(crate) struct RequestGuard {
    pub proxy: Proxy,
    pub ctx: RequestContext,
    pub finished: bool,
    pub counts: Arc<Counters>,
    pub version: http::Version,
    pub error: Option<Box<crate::error::Error>>,
    pub keepalive: Duration,
    pub io_failure: Arc<AtomicU8>,
    pub connection: Weak<Connection>,
    pub deadline: Option<std::time::Instant>,
    pub error_deadline: Option<std::time::Instant>,
    pub h2_deadline: Option<hyper::ext::H2Deadline>,
    pub upgrade: Option<super::tunnel::Tunnel>,
}
impl RequestGuard {
    pub fn response_deadline(&self) -> Option<std::time::Instant> {
        if self.error_deadline.is_some() {
            return self.error_deadline;
        }
        self.deadline
            .into_iter()
            .chain(
                self.ctx
                    .route
                    .as_ref()
                    .and_then(|r| r.settings.gateway.as_ref())
                    .and_then(|p| p.timeouts.backend_request)
                    .and_then(|d| self.ctx.upstream_started?.checked_add(d)),
            )
            .min()
    }

    pub fn finish(&mut self, delivered: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if matches!(self.version, http::Version::HTTP_2 | http::Version::HTTP_3)
            && let Some(connection) = self.connection.upgrade()
        {
            connection.finish_stream(self.keepalive);
        }
        let ctx = &mut self.ctx;
        if self.error.is_none() && self.h2_deadline.as_ref().is_some_and(|d| d.is_expired()) {
            self.error = Some(super::super::error(504, "request deadline exceeded"));
        }
        if !delivered && self.error.is_none() {
            let kind = super::io::io_failure_error_type(self.io_failure.load(Ordering::Relaxed));
            self.error = Some(
                crate::error::Error::explain(kind, "downstream did not complete response")
                    .into_down(),
            );
        }
        let status = if ctx.status != 0 { ctx.status } else { 499 };
        self.proxy.complete(
            ctx,
            Completion {
                version: self.version,
                status,
                request_bytes: self.counts.request.load(Ordering::Relaxed) as usize,
                response_bytes: self.counts.response.load(Ordering::Relaxed) as usize,
                error: self.error.as_deref(),
            },
        );
    }
}
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.finish(false);
    }
}

pub(crate) struct RequestBody {
    stream: Option<Box<Upload>>,
}

#[derive(Default)]
pub(super) struct InspectedBody {
    body: Option<crate::body::BodyView>,
    ended_with_data: bool,
}

impl InspectedBody {
    pub(super) fn view(&self, policy: crate::body::Inspection) -> Option<crate::body::BodyView> {
        let mut view = policy.view(self.body.as_ref())?;
        // A prefix reader stops on the frame that fills its limit. A later FIN
        // or trailer seen by a longer read cannot make that earlier view complete.
        if let crate::body::Inspection::Prefix(limit) = policy
            && view.bytes.len() == limit
            && !self.ended_with_data
        {
            view.complete = false;
        }
        Some(view)
    }
}

impl RequestBody {
    pub async fn probe_empty(&mut self) -> crate::error::Result<bool> {
        let Some(stream) = &mut self.stream else {
            return Ok(true);
        };
        if stream
            .replay
            .iter()
            .any(|f| f.is_trailers() || f.data_ref().is_some_and(|b| !b.is_empty()))
        {
            return Ok(false);
        }
        // QUIC request bodies have no synchronous end-of-stream hint. Observe
        // FIN before treating the body as empty. Keep a real frame for forwarding.
        loop {
            let frame = futures::future::poll_fn(|cx| stream.poll_inner(cx)).await;
            let Some(frame) = frame else {
                return Ok(true);
            };
            let frame = frame.map_err(|_| {
                stream
                    .counts
                    .request_error(false, "incomplete request body")
            })?;
            if frame.is_trailers() || frame.data_ref().is_some_and(|b| !b.is_empty()) {
                stream.replay.push_back(frame);
                return Ok(false);
            }
        }
    }
    pub fn empty() -> Self {
        Self { stream: None }
    }
    pub fn replayed(inner: Payload, counts: Arc<Counters>) -> Self {
        Self {
            stream: (!inner.is_end_stream()).then(|| {
                let mut upload = Upload::new(inner, counts, 0, Duration::ZERO);
                upload.observe = false;
                Box::new(upload)
            }),
        }
    }

    pub fn new(inner: Payload, counts: Arc<Counters>, max: u64, timeout: Duration) -> Self {
        // Keeping upload state inline enlarges every client request and its
        // channel/future moves, including the common requests without a body.
        Self {
            stream: (!inner.is_end_stream())
                .then(|| Box::new(Upload::new(inner, counts, max, timeout))),
        }
    }

    pub(super) fn finish_upload_time(&mut self) {
        if let Some(stream) = &mut self.stream {
            stream.total = None;
        }
    }

    pub(super) fn limit_upload_time(
        &mut self,
        timeout: Duration,
    ) -> Option<(tokio::time::Instant, tokio::sync::oneshot::Receiver<()>)> {
        if timeout.is_zero() {
            return None;
        }
        let stream = self.stream.as_mut()?;
        let at = tokio::time::Instant::now() + timeout;
        let (receiving, received) = tokio::sync::oneshot::channel();
        stream.total = Some((Box::pin(tokio::time::sleep_until(at)), receiving));
        Some((at, received))
    }

    pub async fn inspect(
        &mut self,
        policy: crate::body::BodyPolicy,
    ) -> crate::error::Result<Option<crate::body::BodyView>> {
        Ok(self.inspect_shared(policy).await?.body)
    }

    pub(super) async fn inspect_shared(
        &mut self,
        policy: crate::body::BodyPolicy,
    ) -> crate::error::Result<InspectedBody> {
        match &mut self.stream {
            Some(stream) => stream.inspect(policy).await,
            None => Ok(InspectedBody {
                body: (policy.inspection != crate::body::Inspection::Off).then(|| {
                    crate::body::BodyView {
                        bytes: Bytes::new(),
                        complete: true,
                    }
                }),
                ended_with_data: false,
            }),
        }
    }

    pub async fn reject_upgrade_body(&mut self) -> crate::error::Result<()> {
        match &mut self.stream {
            Some(stream) => stream.reject_upgrade_body().await,
            None => Err(super::super::error(
                400,
                "WebSocket handshake must not contain a body",
            )),
        }
    }

    pub fn set_blocked_trailers(&mut self, blocked: Arc<Vec<http::HeaderName>>) {
        if let Some(stream) = &mut self.stream {
            stream.blocked_trailers = Some(blocked);
        }
    }

    pub fn set_mirror(&mut self, mut mirror: Option<Box<crate::proxy::mirror::MirrorRequest>>) {
        if let Some(stream) = &mut self.stream {
            stream.mirror = mirror;
        } else {
            crate::proxy::mirror::feed(&mut mirror, None, true);
        }
    }
}
impl Body for RequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        match &mut self.stream {
            Some(stream) => Pin::new(stream.as_mut()).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn size_hint(&self) -> SizeHint {
        self.stream
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), |stream| stream.size_hint())
    }

    fn is_end_stream(&self) -> bool {
        self.stream
            .as_ref()
            .is_none_or(|stream| stream.is_end_stream())
    }
}

struct Upload {
    observe: bool,
    mirror: Option<Box<crate::proxy::mirror::MirrorRequest>>,
    blocked_trailers: Option<Arc<Vec<http::HeaderName>>>,
    inner: Payload,
    counts: Arc<Counters>,
    max: u64,
    replay: VecDeque<Frame<Bytes>>,
    read: super::io::Deadline,
    total: Option<(
        Pin<Box<tokio::time::Sleep>>,
        tokio::sync::oneshot::Sender<()>,
    )>,
    timeout: Duration,
}
impl Upload {
    fn new(inner: Payload, counts: Arc<Counters>, max: u64, timeout: Duration) -> Self {
        Self {
            observe: true,
            inner,
            counts,
            max,
            replay: VecDeque::new(),
            mirror: None,
            blocked_trailers: None,
            read: Default::default(),
            total: None,
            timeout,
        }
    }
    pub async fn inspect(
        &mut self,
        policy: crate::body::BodyPolicy,
    ) -> crate::error::Result<InspectedBody> {
        use crate::body::Inspection;
        let (limit, full) = match policy.inspection {
            Inspection::Off => return Ok(InspectedBody::default()),
            Inspection::Full(limit) => (limit, true),
            Inspection::Prefix(limit) => (limit, false),
        };
        let read = async {
            struct InspectAcc {
                full: bool,
                limit: usize,
                total: usize,
                ended_with_data: bool,
                visible: bytes::BytesMut,
                overflow: VecDeque<Frame<Bytes>>,
            }
            impl InspectAcc {
                fn push(&mut self, frame: Frame<Bytes>, at_end: bool) -> crate::error::Result<()> {
                    match frame.into_data() {
                        Ok(data) => {
                            if !data.is_empty() {
                                self.ended_with_data = at_end;
                            }
                            self.total = self.total.saturating_add(data.len());
                            if self.full && self.total > self.limit {
                                return Err(super::super::error(
                                    413,
                                    "request body exceeds full inspection limit",
                                ));
                            }
                            let take = data
                                .len()
                                .min(self.limit.saturating_sub(self.visible.len()));
                            if take > 0 {
                                self.visible.extend_from_slice(&data[..take]);
                            }
                            if take < data.len() {
                                self.overflow.push_back(Frame::data(data.slice(take..)));
                            }
                        }
                        Err(other) => {
                            self.overflow.push_back(other);
                        }
                    }
                    Ok(())
                }
            }
            let mut acc = InspectAcc {
                full,
                limit,
                total: 0,
                ended_with_data: false,
                visible: bytes::BytesMut::new(),
                overflow: VecDeque::new(),
            };
            let mut complete = self.inner.is_end_stream();
            // Coalesce frames already buffered in `self.replay` (e.g. from `probe_empty`)
            // and frames read during inspection so 1-byte frames cannot amplify `VecDeque` memory.
            let prior = std::mem::take(&mut self.replay);
            let prior_len = prior.len();
            for (idx, frame) in prior.into_iter().enumerate() {
                acc.push(frame, complete && idx + 1 == prior_len)?;
            }
            while !complete && (full || acc.total < limit) {
                let frame = futures::future::poll_fn(|cx| self.poll_inner(cx)).await;
                let Some(frame) = frame else {
                    complete = true;
                    break;
                };
                let frame = frame
                    .map_err(|_| self.counts.request_error(false, "incomplete request body"))?;
                complete = self.inner.is_end_stream();
                acc.push(frame, complete)?;
            }
            let inspected = acc.visible.freeze();
            if !inspected.is_empty() {
                self.replay.push_back(Frame::data(inspected.clone()));
            }
            self.replay.extend(acc.overflow);
            Ok(InspectedBody {
                body: Some(crate::body::BodyView {
                    bytes: inspected,
                    complete: complete && acc.total <= limit,
                }),
                ended_with_data: acc.ended_with_data,
            })
        };
        tokio::time::timeout(policy.timeout, read)
            .await
            .map_err(|_| super::super::error(408, "request body inspection timed out"))?
    }

    pub async fn reject_upgrade_body(&mut self) -> crate::error::Result<()> {
        // Bound drain on upgrade-with-body requests so a client cannot hold a permit and
        // connection indefinitely by streaming gigabytes into a rejected WebSocket handshake,
        // while still observing small `client_max_body_size` (<= 64 KiB) limits as 413.
        let drain_cap = if self.max > 0 {
            self.max.min(64 * 1024) as usize
        } else {
            0
        };
        let mut drained = 0usize;
        let mut frames = 0usize;
        while let Some(frame) = futures::future::poll_fn(|cx| self.poll_inner(cx)).await {
            let frame = frame.map_err(|_| {
                self.counts
                    .request_error(false, "incomplete upgrade request body")
            })?;
            frames += 1;
            if let Some(data) = frame.data_ref() {
                drained = drained.saturating_add(data.len());
            }
            if drained > drain_cap || frames >= 32 {
                break;
            }
        }
        Err(super::super::error(
            400,
            "WebSocket handshake must not contain a body",
        ))
    }

    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if !self.observe {
            return Pin::new(&mut self.inner).poll_frame(cx);
        }
        if let Some((timer, _)) = &mut self.total
            && (tokio::time::Instant::now() >= timer.deadline()
                || timer.as_mut().poll(cx).is_ready())
        {
            self.counts.request_error.store(3, Ordering::Relaxed);
            return Poll::Ready(Some(Err("request body upload deadline exceeded".into())));
        }
        let frame = match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => {
                if let Poll::Ready(Err(error)) = self.read.check(cx, self.timeout) {
                    self.counts.request_error.store(3, Ordering::Relaxed);
                    return Poll::Ready(Some(Err(error.into())));
                }
                return Poll::Pending;
            }
            Poll::Ready(frame) => {
                self.read.clear();
                frame
            }
        };
        if self.total.is_some()
            && (self.inner.is_end_stream()
                || frame
                    .as_ref()
                    .is_none_or(|f| f.as_ref().is_ok_and(Frame::is_trailers)))
        {
            self.total = None;
        }
        match frame {
            Some(Ok(mut frame)) => {
                if let Some(trailers) = frame.trailers_mut() {
                    let blocked = self
                        .blocked_trailers
                        .as_deref()
                        .map_or(&[][..], Vec::as_slice);
                    crate::proxy::filter_trailer_map(trailers, blocked);
                }
                if let Some(data) = frame.data_ref() {
                    let size = self
                        .counts
                        .request
                        .fetch_add(data.len() as u64, Ordering::Relaxed)
                        + data.len() as u64;
                    if self.max > 0 && size > self.max {
                        self.counts.request_error.store(1, Ordering::Relaxed);
                        return Poll::Ready(Some(Err(
                            "request body exceeds configured limit".into()
                        )));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(error)) => {
                // Transport cancellation can follow a size/idle error. Preserve
                // the originating failure instead of reporting its cleanup EOF.
                let _ = self.counts.request_error.compare_exchange(
                    0,
                    2,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                Poll::Ready(Some(Err(error)))
            }
            None => Poll::Ready(None),
        }
    }
}
impl Body for Upload {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let mut frame = match self.replay.pop_front() {
            Some(frame) => Some(Ok(frame)),
            None => std::task::ready!(self.poll_inner(cx)),
        };
        if let Some(Ok(frame)) = &mut frame
            && let Some(trailers) = frame.trailers_mut()
            && let Some(blocked) = &self.blocked_trailers
        {
            crate::proxy::filter_trailer_map(trailers, blocked);
        }
        match &frame {
            Some(Ok(frame)) => {
                let end = frame.is_trailers() || self.is_end_stream();
                crate::proxy::mirror::feed(&mut self.mirror, frame.data_ref(), end);
            }
            None => crate::proxy::mirror::feed(&mut self.mirror, None, true),
            Some(Err(_)) => {
                self.mirror = None;
            }
        }
        Poll::Ready(frame)
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = self.inner.size_hint();
        let replay: u64 = self
            .replay
            .iter()
            .filter_map(|f| f.data_ref())
            .map(|b| b.len() as u64)
            .sum();
        if let Some(exact) = hint.exact() {
            hint.set_exact(exact.saturating_add(replay));
        } else {
            hint.set_lower(hint.lower().saturating_add(replay));
        }
        hint
    }
    fn is_end_stream(&self) -> bool {
        self.replay.is_empty() && self.inner.is_end_stream()
    }
}

pub(crate) struct ResponseBody {
    inner: Payload,
    // The context stays at one address across body polling and socket completion.
    guard: Option<ResponseGuard>,
    connection: Arc<Connection>,
    done: bool,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    read: Option<Box<super::io::Deadline>>,
    timeout: Duration,
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum ResponseGuard {
    Full(Box<RequestGuard>),
    Plain(super::plain::Guard),
}
impl ResponseGuard {
    pub fn finish(&mut self, delivered: bool, io_failure: u8) {
        match self {
            Self::Full(guard) => guard.finish(delivered),
            Self::Plain(guard) => guard.finish(delivered, io_failure),
        }
    }
    pub fn version(&self) -> http::Version {
        match self {
            Self::Full(guard) => guard.version,
            Self::Plain(_) => http::Version::HTTP_11,
        }
    }
    pub fn keepalive(&self) -> Duration {
        match self {
            Self::Full(guard) => guard.keepalive,
            Self::Plain(guard) => guard.route().settings.keepalive,
        }
    }
    pub(super) fn set_error(&mut self, error: Box<crate::error::Error>) {
        match self {
            Self::Full(guard) => guard.error = Some(error),
            Self::Plain(guard) => guard.error = Some(error),
        }
    }
    pub(super) fn deadline(&self) -> Option<std::time::Instant> {
        match self {
            Self::Full(guard) => guard.response_deadline(),
            Self::Plain(_) => None,
        }
    }
    fn deadline_reset(&self) -> bool {
        match self {
            Self::Full(guard) => guard.h2_deadline.as_ref().is_some_and(|d| d.is_expired()),
            Self::Plain(_) => false,
        }
    }
    #[inline]
    pub(super) fn add_response_bytes(&mut self, n: u64) {
        match self {
            Self::Full(guard) => {
                guard.counts.response.fetch_add(n, Ordering::Relaxed);
            }
            Self::Plain(guard) => {
                guard.response_bytes = guard.response_bytes.saturating_add(n);
            }
        }
    }
}
impl ResponseBody {
    #[cfg(feature = "http3")]
    pub fn response_deadline(&self) -> Option<std::time::Instant> {
        self.guard.as_ref().and_then(ResponseGuard::deadline)
    }
    #[cfg(feature = "http3")]
    pub fn fail_delivery(&mut self, error: Box<crate::error::Error>) {
        if let Some(guard) = &mut self.guard {
            guard.set_error(error);
        }
    }
    #[cfg(feature = "http3")]
    pub fn settings(&self) -> Option<&crate::model::Settings> {
        match self.guard.as_ref()? {
            ResponseGuard::Full(g) => g.ctx.route.as_ref().map(|r| &r.settings),
            ResponseGuard::Plain(g) => Some(&g.route().settings),
        }
    }
    #[cfg(feature = "http3")]
    pub fn delivered(&mut self) {
        if let Some(mut guard) = self.guard.take() {
            guard.finish(true, 0);
        }
    }
    pub fn new(inner: Payload, guard: Box<RequestGuard>, connection: Arc<Connection>) -> Self {
        let done = inner.is_end_stream();
        let deadline = guard
            .response_deadline()
            .map(|until| Box::pin(tokio::time::sleep_until(until.into())));
        let timeout = guard
            .ctx
            .route
            .as_ref()
            .map_or(Duration::from_secs(60), |r| r.settings.read_timeout);
        Self {
            inner,
            guard: Some(ResponseGuard::Full(guard)),
            connection,
            done,
            deadline,
            read: None,
            timeout,
        }
    }
    pub fn plain(inner: Payload, guard: super::plain::Guard, connection: Arc<Connection>) -> Self {
        let timeout = guard.route().settings.read_timeout;
        Self {
            done: inner.is_end_stream(),
            inner,
            guard: Some(ResponseGuard::Plain(guard)),
            connection,
            deadline: None,
            read: None,
            timeout,
        }
    }
    pub fn untracked(inner: Payload, connection: Arc<Connection>) -> Self {
        Self {
            done: inner.is_end_stream(),
            inner,
            guard: None,
            connection,
            deadline: None,
            read: None,
            timeout: Duration::from_secs(60),
        }
    }
}
impl Body for ResponseBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        use std::future::Future;
        if let Some(deadline) = &mut self.deadline
            && deadline.as_mut().poll(cx).is_ready()
        {
            if let Some(guard) = &mut self.guard {
                guard.set_error(super::super::error(504, "request deadline exceeded"));
            }
            return Poll::Ready(Some(Err("request deadline exceeded".into())));
        }
        let mut frame = match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => {
                let timeout = self.timeout;
                if let Poll::Ready(Err(error)) =
                    self.read.get_or_insert_default().check(cx, timeout)
                {
                    if let Some(guard) = &mut self.guard {
                        guard.set_error(
                            crate::error::Error::explain(
                                crate::error::ErrorType::ReadTimedout,
                                "upstream body timed out",
                            )
                            .into_up(),
                        );
                    }
                    return Poll::Ready(Some(Err(error.into())));
                }
                return Poll::Pending;
            }
            Poll::Ready(frame) => {
                if let Some(read) = &mut self.read {
                    read.clear();
                }
                frame
            }
        };
        if let Some(Ok(f)) = &mut frame
            && let Some(trailers) = f.trailers_mut()
        {
            crate::proxy::filter_response_trailer_map(trailers);
        }
        if let Some(guard) = &mut self.guard {
            match &frame {
                Some(Ok(frame)) => {
                    if let Some(value) = frame.trailers_ref().and_then(|t| t.get("grpc-status"))
                        && let ResponseGuard::Full(guard) = guard
                    {
                        guard.ctx.grpc_status = Some(super::request::grpc_status(value));
                    }
                    if let Some(data) = frame.data_ref() {
                        guard.add_response_bytes(data.len() as u64);
                    }
                }
                Some(Err(error)) => {
                    guard.set_error(super::request::upstream_error(
                        error.as_ref(),
                        super::request::FailurePhase::Response,
                    ));
                }
                None => {}
            }
        }
        self.done = frame.is_none()
            || frame
                .as_ref()
                .is_some_and(|f| f.as_ref().is_ok_and(Frame::is_trailers))
            || self.inner.is_end_stream();
        Poll::Ready(frame)
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.done
    }
}
impl ResponseBody {
    fn rebind_inner(&mut self, connection: Arc<Connection>, downgrade_h1: bool) {
        if let Some(ResponseGuard::Full(guard)) = &mut self.guard {
            if matches!(guard.version, http::Version::HTTP_2 | http::Version::HTTP_3)
                && let Some(old) = guard.connection.upgrade()
                && !Arc::ptr_eq(&old, &connection)
            {
                old.finish_stream(guard.keepalive);
                if !downgrade_h1 {
                    connection.add_stream();
                }
            }
            if downgrade_h1 {
                guard.version = http::Version::HTTP_11;
            }
            guard.connection = Arc::downgrade(&connection);
            guard.io_failure = connection.failure.clone();
        }
        self.connection = connection;
    }

    pub(super) fn rebind_connection(&mut self, connection: Arc<Connection>) {
        self.rebind_inner(connection, false);
    }

    pub(super) fn rebind_failed_upgrade(&mut self, connection: Arc<Connection>) {
        self.rebind_inner(connection, true);
    }
}
impl Drop for ResponseBody {
    fn drop(&mut self) {
        // A discarded body owns the permits until here and records cancellation once.
        if let Some(mut guard) = self.guard.take() {
            if self.done && !guard.deadline_reset() && guard.version() != http::Version::HTTP_3 {
                self.connection.queue(guard);
            } else {
                let failure = self.connection.failure.load(Ordering::Relaxed);
                guard.finish(false, failure);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, StreamBody};

    #[tokio::test]
    async fn inspect_includes_frames_already_buffered_by_probe_empty() {
        let frames = vec![
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"hello"))),
            Ok::<_, BoxError>(Frame::data(Bytes::from_static(b" world"))),
        ];
        let counts = Arc::new(Counters::default());
        let mut body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames)))),
            counts,
            1024,
            Duration::from_secs(1),
        );
        // `probe_empty` pulls the first non-empty frame into `self.replay`.
        assert!(!body.probe_empty().await.unwrap());
        let inspected = body
            .inspect(crate::body::BodyPolicy {
                inspection: crate::body::Inspection::Prefix(8),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("inspected body view");
        assert_eq!(inspected.bytes.as_ref(), b"hello wo");
        assert!(!inspected.complete);
        let replayed = body.collect().await.unwrap().to_bytes();
        assert_eq!(replayed.as_ref(), b"hello world");

        // Full inspection must also enforce its limit against frames already in `self.replay`.
        let frames = vec![Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"12345")))];
        let mut small = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames)))),
            Arc::new(Counters::default()),
            1024,
            Duration::from_secs(1),
        );
        assert!(!small.probe_empty().await.unwrap());
        let err = small
            .inspect(crate::body::BodyPolicy {
                inspection: crate::body::Inspection::Full(4),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err.etype(),
            crate::error::ErrorType::HTTPStatus(413)
        ));
    }

    #[tokio::test]
    async fn inspect_coalesces_tiny_frames_without_replay_amplification() {
        // 4,096 x 1-byte data frames + 1 trailer frame must coalesce into <= 2 replay frames.
        let mut frames: Vec<Result<Frame<Bytes>, BoxError>> = (0..4096)
            .map(|i| {
                Ok(Frame::data(Bytes::copy_from_slice(&[
                    (b'a' + (i % 26) as u8)
                ])))
            })
            .collect();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-digest", http::HeaderValue::from_static("ok"));
        frames.push(Ok(Frame::trailers(trailers.clone())));
        let expected: Vec<u8> = (0..4096).map(|i| b'a' + (i % 26) as u8).collect();

        let mut full_body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(frames)))),
            Arc::new(Counters::default()),
            8192,
            Duration::from_secs(1),
        );
        let view = full_body
            .inspect(crate::body::BodyPolicy {
                inspection: crate::body::Inspection::Full(4096),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("full view");
        assert!(view.complete);
        assert_eq!(view.bytes.as_ref(), expected.as_slice());
        let full_replay_len = full_body.stream.as_ref().unwrap().replay.len();
        assert!(
            full_replay_len <= 2,
            "expected <= 2 coalesced replay frames (data + trailers), got {full_replay_len}"
        );
        let collected = full_body.collect().await.unwrap();
        assert_eq!(collected.trailers(), Some(&trailers));
        assert_eq!(collected.to_bytes().as_ref(), expected.as_slice());

        // Prefix mode with tiny frames crossing the limit must coalesce into <= 2 replay frames.
        let prefix_frames: Vec<Result<Frame<Bytes>, BoxError>> = (0..2048)
            .map(|i| {
                Ok(Frame::data(Bytes::copy_from_slice(&[
                    (b'a' + (i % 26) as u8)
                ])))
            })
            .collect();
        let mut prefix_body = RequestBody::new(
            Payload::Stream(Box::pin(StreamBody::new(futures::stream::iter(
                prefix_frames,
            )))),
            Arc::new(Counters::default()),
            8192,
            Duration::from_secs(1),
        );
        let pview = prefix_body
            .inspect(crate::body::BodyPolicy {
                inspection: crate::body::Inspection::Prefix(1024),
                ..Default::default()
            })
            .await
            .unwrap()
            .expect("prefix view");
        assert!(!pview.complete);
        assert_eq!(pview.bytes.len(), 1024);
        let prefix_replay_len = prefix_body.stream.as_ref().unwrap().replay.len();
        assert!(
            prefix_replay_len <= 2,
            "expected <= 2 replay frames in prefix mode, got {prefix_replay_len}"
        );
        assert_eq!(
            prefix_body.collect().await.unwrap().to_bytes().as_ref(),
            &expected[..2048]
        );
    }
}
