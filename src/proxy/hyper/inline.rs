//! A worker-scoped HTTP/1 pool whose connection is driven by its current exchange.
//! It uses Hyper's framing and streaming implementation, never a second codec.
use super::{
    body::{BoxError, Payload, RequestBody},
    upstream::{Connector, UpstreamIo},
};
use hyper::{
    Request, Response,
    body::{Body, Frame, Incoming, SizeHint},
    client::conn::http1,
};
use hyper_util::client::legacy::{IdlePoolBudget, pool::IdlePermit};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
    task::{Context, Poll},
    time::{Duration, Instant},
};

pub(crate) type Observer = Arc<dyn Fn(bool, Duration) + Send + Sync>;
pub(crate) type Siblings = Arc<Mutex<Vec<std::sync::Weak<Client>>>>;
type Connection = Pin<Box<http1::InlineConnection<UpstreamIo<super::tls::Stream>, RequestBody>>>;

struct Exchange {
    connection: Connection,
    address: SocketAddr,
}

struct Idle {
    exchange: Exchange,
    expires: Instant,
    _permit: IdlePermit,
}

const SMALL_IDLE_BUCKETS: usize = 8;

fn idle_put_shrink_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_UPSTREAM_IDLE_SHRINK_BYTES",
            32 * 1024,
            8192,
            4 * 1024 * 1024,
        )
    })
}

fn idle_sweep_shrink_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_UPSTREAM_SWEEP_SHRINK_BYTES",
            16 * 1024,
            8192,
            4 * 1024 * 1024,
        )
    })
}

enum IdleBuckets {
    Small(Vec<(SocketAddr, Vec<Idle>)>),
    Large(std::collections::HashMap<SocketAddr, Vec<Idle>>),
}

impl Default for IdleBuckets {
    fn default() -> Self {
        Self::Small(Vec::new())
    }
}

impl IdleBuckets {
    #[inline]
    fn pop_for(&mut self, address: SocketAddr) -> Option<Idle> {
        match self {
            Self::Small(v) => {
                if v.len() == 1 && v[0].0 == address {
                    v[0].1.pop()
                } else {
                    v.iter()
                        .position(|(k, _)| *k == address)
                        .and_then(|i| v[i].1.pop())
                }
            }
            Self::Large(m) => {
                let entry = m.get_mut(&address)?;
                let item = entry.pop();
                if entry.is_empty() {
                    m.remove(&address);
                }
                item
            }
        }
    }

    #[inline]
    fn count_for(&self, address: SocketAddr) -> usize {
        match self {
            Self::Small(v) => {
                if v.len() == 1 && v[0].0 == address {
                    v[0].1.len()
                } else {
                    v.iter()
                        .find(|(k, _)| *k == address)
                        .map_or(0, |(_, e)| e.len())
                }
            }
            Self::Large(m) => m.get(&address).map_or(0, Vec::len),
        }
    }

    fn push_for(&mut self, address: SocketAddr, idle: Idle) {
        if let Self::Small(v) = self {
            if v.len() == 1 && v[0].0 == address {
                v[0].1.push(idle);
                return;
            }
            if let Some(pos) = v.iter().position(|(k, _)| *k == address) {
                v[pos].1.push(idle);
                return;
            }
            if let Some(pos) = v.iter().position(|(_, e)| e.is_empty()) {
                v[pos].0 = address;
                v[pos].1.push(idle);
                return;
            }
            if v.len() < SMALL_IDLE_BUCKETS {
                v.push((address, vec![idle]));
                return;
            }
            let mut map = std::collections::HashMap::with_capacity(v.len() + 1);
            for (k, entries) in std::mem::take(v) {
                if !entries.is_empty() {
                    map.insert(k, entries);
                }
            }
            map.entry(address).or_default().push(idle);
            *self = Self::Large(map);
            return;
        }
        if let Self::Large(m) = self {
            m.entry(address).or_default().push(idle);
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let sweep_limit = idle_sweep_shrink_bytes();
        match self {
            Self::Small(v) => {
                for (_, entries) in v.iter_mut() {
                    entries.retain(|e| e.expires > now);
                    for entry in entries.iter_mut() {
                        entry.exchange.connection.shrink_idle_buffers(sweep_limit);
                    }
                }
                v.retain(|(_, entries)| !entries.is_empty());
            }
            Self::Large(m) => {
                for entries in m.values_mut() {
                    entries.retain(|e| e.expires > now);
                    for entry in entries.iter_mut() {
                        entry.exchange.connection.shrink_idle_buffers(sweep_limit);
                    }
                }
                m.retain(|_, entries| !entries.is_empty());
            }
        }
    }

    fn oldest_expiry(&self) -> Option<Instant> {
        match self {
            Self::Small(v) => v
                .iter()
                .flat_map(|(_, entries)| entries.iter().map(|e| e.expires))
                .min(),
            Self::Large(m) => m
                .values()
                .flat_map(|entries| entries.iter().map(|e| e.expires))
                .min(),
        }
    }

    fn evict_one_oldest(&mut self) -> Option<Instant> {
        match self {
            Self::Small(v) => {
                let oldest = v
                    .iter()
                    .enumerate()
                    .flat_map(|(bucket, (_, entries))| {
                        entries
                            .iter()
                            .enumerate()
                            .map(move |(entry, value)| (bucket, entry, value.expires))
                    })
                    .min_by_key(|(_, _, time)| *time);
                if let Some((bucket, entry, exp)) = oldest {
                    v[bucket].1.swap_remove(entry);
                    if v[bucket].1.is_empty() {
                        v.swap_remove(bucket);
                    }
                    Some(exp)
                } else {
                    None
                }
            }
            Self::Large(m) => {
                let oldest = m
                    .iter()
                    .flat_map(|(&addr, entries)| {
                        entries
                            .iter()
                            .enumerate()
                            .map(move |(entry, value)| (addr, entry, value.expires))
                    })
                    .min_by_key(|(_, _, time)| *time);
                if let Some((addr, entry, exp)) = oldest {
                    if let Some(entries) = m.get_mut(&addr) {
                        entries.swap_remove(entry);
                        if entries.is_empty() {
                            m.remove(&addr);
                        }
                    }
                    Some(exp)
                } else {
                    None
                }
            }
        }
    }
}

type ConnectFuture = Pin<Box<dyn Future<Output = Result<(Exchange, Duration), Failure>> + Send>>;

pub(crate) struct Client {
    connector: Connector,
    observer: Observer,
    idle: Mutex<IdleBuckets>,
    budget: IdlePoolBudget,
    siblings: Option<Siblings>,
    maximum: usize,
    keepalive: Duration,
    max_buf_size: usize,
    cleanup: OnceLock<tokio::task::AbortHandle>,
}

impl Client {
    #[cfg(test)]
    pub(crate) fn idle_count(&self, address: SocketAddr) -> usize {
        self.idle.lock().unwrap().count_for(address)
    }

    #[cfg(test)]
    pub fn new(
        connector: Connector,
        observer: Observer,
        budget: IdlePoolBudget,
        maximum: usize,
        keepalive: Duration,
    ) -> Arc<Self> {
        Self::new_with_siblings(
            connector,
            observer,
            budget,
            None,
            maximum,
            keepalive,
            super::upstream_max_header_buf_size(0),
        )
    }

    pub fn new_with_siblings(
        connector: Connector,
        observer: Observer,
        budget: IdlePoolBudget,
        siblings: Option<Siblings>,
        maximum: usize,
        keepalive: Duration,
        max_buf_size: usize,
    ) -> Arc<Self> {
        let client = Arc::new(Self {
            connector,
            observer,
            budget,
            siblings: siblings.clone(),
            maximum,
            keepalive,
            max_buf_size,
            idle: Mutex::new(IdleBuckets::default()),
            cleanup: OnceLock::new(),
        });
        if let Some(siblings) = siblings {
            let mut reg = siblings.lock().unwrap_or_else(|e| e.into_inner());
            reg.retain(|w| w.strong_count() > 0);
            reg.push(Arc::downgrade(&client));
        }
        if maximum > 0 && !keepalive.is_zero() {
            let weak = Arc::downgrade(&client);
            let task = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(keepalive.max(Duration::from_millis(90))).await;
                    let Some(client) = weak.upgrade() else {
                        break;
                    };
                    let now = client.expiry_now();
                    let mut idle = client.idle.lock().unwrap_or_else(|e| e.into_inner());
                    idle.prune_expired(now);
                }
            });
            let _ = client.cleanup.set(task.abort_handle());
        }
        client
    }

    #[inline]
    fn expiry_now(&self) -> Instant {
        if self.keepalive >= Duration::from_secs(1) {
            super::io::coarse_now_std()
        } else {
            Instant::now()
        }
    }

    fn pop_idle(&self, address: SocketAddr, now: Instant) -> Option<Exchange> {
        loop {
            let entry = {
                let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
                idle.pop_for(address)
            }?;
            if entry.expires > now {
                return Some(entry.exchange);
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn connect_new(&self, address: SocketAddr) -> ConnectFuture {
        let connector = self.connector.clone();
        let max_buf_size = self.max_buf_size;
        Box::pin(async move {
            let dial_started = Instant::now();
            let io = connector.connect(address).await.map_err(Failure::connect)?;
            let mut builder = http1::Builder::new();
            builder.max_buf_size(max_buf_size);
            let (sender, connection) = builder
                .handshake(io)
                .await
                .map_err(|e| Failure::connect(e.into()))?;
            let connection = connection.into_inline();
            drop(sender);
            Ok((
                Exchange {
                    connection: Box::pin(connection),
                    address,
                },
                dial_started.elapsed(),
            ))
        })
    }

    #[cold]
    #[inline(never)]
    fn evict_one_oldest_local(&self) -> Option<Instant> {
        self.idle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .evict_one_oldest()
    }

    #[cold]
    #[inline(never)]
    fn evict_one_sibling(&self) -> bool {
        let Some(siblings) = &self.siblings else {
            return false;
        };
        let peers: Vec<Arc<Client>> = {
            let reg = siblings.lock().unwrap_or_else(|e| e.into_inner());
            reg.iter()
                .filter_map(std::sync::Weak::upgrade)
                .filter(|c| !std::ptr::eq(Arc::as_ptr(c), self))
                .collect()
        };
        // Pick the peer with the oldest idle connection and evict one entry.
        let mut best: Option<(usize, Instant)> = None;
        for (idx, peer) in peers.iter().enumerate() {
            if let Ok(idle) = peer.idle.try_lock()
                && let Some(oldest) = idle.oldest_expiry()
                && best.is_none_or(|(_, t)| oldest < t)
            {
                best = Some((idx, oldest));
            }
        }
        if let Some((idx, _)) = best {
            return peers[idx].evict_one_oldest_local().is_some();
        }
        false
    }

    fn put(&self, mut exchange: Exchange, finished: Instant) {
        if self.maximum == 0 || self.keepalive.is_zero() || !exchange.connection.is_ready() {
            return;
        }
        // Cap idle upstream buffers so hot streaming connections avoid reallocating
        // while oversized spikes never remain pinned in the idle pool.
        exchange
            .connection
            .shrink_idle_buffers(idle_put_shrink_bytes());
        let Some(expires) = finished.checked_add(self.keepalive) else {
            return;
        };
        let address = exchange.address;
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.count_for(address) >= self.maximum {
            return;
        }
        let mut permit = self.budget.acquire();
        if permit.is_none() && idle.evict_one_oldest().is_some() {
            permit = self.budget.acquire();
        }
        if permit.is_none() {
            // Local idle buckets are empty while a sibling client holds the shared worker budget.
            // Drop our lock before scanning siblings to avoid nested lock acquisition.
            drop(idle);
            if self.evict_one_sibling() {
                permit = self.budget.acquire();
            }
            let Some(permit) = permit else {
                return;
            };
            idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            if idle.count_for(address) >= self.maximum {
                return;
            }
            idle.push_for(
                address,
                Idle {
                    exchange,
                    expires,
                    _permit: permit,
                },
            );
            return;
        }
        idle.push_for(
            address,
            Idle {
                exchange,
                expires,
                _permit: permit.unwrap(),
            },
        );
    }

    fn finish_response(
        self: Arc<Self>,
        exchange: Exchange,
        response: Response<Incoming>,
    ) -> (Response<Payload>, Instant) {
        let received = Instant::now();
        let (parts, body) = response.into_parts();
        // This is the same readiness invariant as legacy finish_response:
        // a ready sender has finished upstream framing. Buffered Incoming bytes
        // are independently owned and do not require the connection to advance.
        if exchange.connection.is_ready() {
            let expiry = if self.keepalive >= Duration::from_secs(1) {
                self.expiry_now()
            } else {
                received
            };
            self.put(exchange, expiry);
            return (
                Response::from_parts(parts, Payload::Incoming(body)),
                received,
            );
        }
        let mut body = InlineBody {
            body,
            exchange: (!exchange.connection.is_closed()).then_some(exchange),
            pool: self,
        };
        if body.body.is_end_stream() {
            body.finish(None);
        }
        (Response::from_parts(parts, Payload::Inline(body)), received)
    }

    #[cold]
    #[inline(never)]
    fn connect_and_request(
        self: Arc<Self>,
        request: Request<RequestBody>,
        address: SocketAddr,
        informational: Option<hyper::ext::SendInformational>,
    ) -> RequestBoxFuture {
        Box::pin(async move {
            let (mut exchange, connect_elapsed) = self.connect_new(address).await?;
            (self.observer)(false, connect_elapsed);
            exchange
                .connection
                .start_request_with_informational(request, informational)
                .map_err(|error| Failure {
                    error: error.into(),
                    connect: false,
                })?;
            let response = futures::future::poll_fn(|cx| exchange.connection.poll_response(cx))
                .await
                .map_err(|e| Failure {
                    error: e.into(),
                    connect: false,
                })?;
            Ok(self.finish_response(exchange, response))
        })
    }

    #[cfg(test)]
    pub fn request(
        self: Arc<Self>,
        request: Request<RequestBody>,
        address: SocketAddr,
    ) -> RequestFuture {
        self.request_with_informational(request, address, None)
    }

    pub fn request_with_informational(
        self: Arc<Self>,
        mut request: Request<RequestBody>,
        address: SocketAddr,
        informational: Option<hyper::ext::SendInformational>,
    ) -> RequestFuture {
        if request.uri().scheme().is_some()
            || request.uri().authority().is_some()
            || request.uri().path_and_query().is_none()
        {
            *request.uri_mut() = request.uri().path_and_query().cloned().map_or_else(
                || hyper::Uri::from_static("/"),
                |p| {
                    hyper::Uri::builder()
                        .path_and_query(p)
                        .build()
                        .expect("validated origin-form URI")
                },
            );
        }
        RequestFuture {
            state: RequestState::Idle {
                client: Some(self),
                address,
                pending: Some(request),
                informational,
                exchange: None,
            },
        }
    }
}

type RequestBoxFuture = Pin<
    Box<dyn std::future::Future<Output = Result<(Response<Payload>, Instant), Failure>> + Send>,
>;

pub(crate) struct RequestFuture {
    state: RequestState,
}

#[allow(clippy::large_enum_variant)]
enum RequestState {
    Idle {
        client: Option<Arc<Client>>,
        address: SocketAddr,
        pending: Option<Request<RequestBody>>,
        informational: Option<hyper::ext::SendInformational>,
        exchange: Option<Exchange>,
    },
    Slow(RequestBoxFuture),
}

impl std::future::Future for RequestFuture {
    type Output = Result<(Response<Payload>, Instant), Failure>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.state {
            RequestState::Idle {
                client,
                address,
                pending,
                informational,
                exchange,
            } => {
                if exchange.is_none() {
                    let c = client.as_ref().unwrap();
                    let now = c.expiry_now();
                    while let Some(mut candidate) = c.pop_idle(*address, now) {
                        if candidate.connection.poll_idle(cx).is_pending()
                            && candidate.connection.is_ready()
                        {
                            (c.observer)(true, Duration::ZERO);
                            if let Err(error) =
                                candidate.connection.start_request_with_informational(
                                    pending.take().unwrap(),
                                    informational.take(),
                                )
                            {
                                return Poll::Ready(Err(Failure {
                                    error: error.into(),
                                    connect: false,
                                }));
                            }
                            *exchange = Some(candidate);
                            break;
                        }
                    }
                    if exchange.is_none() {
                        let slow = client.take().unwrap().connect_and_request(
                            pending.take().unwrap(),
                            *address,
                            informational.take(),
                        );
                        self.state = RequestState::Slow(slow);
                        let RequestState::Slow(fut) = &mut self.state else {
                            unreachable!()
                        };
                        return fut.as_mut().poll(cx);
                    }
                }
                let conn = exchange.as_mut().unwrap();
                match conn.connection.poll_response(cx) {
                    Poll::Ready(Ok(response)) => {
                        let c = client.take().unwrap();
                        let ex = exchange.take().unwrap();
                        Poll::Ready(Ok(c.finish_response(ex, response)))
                    }
                    Poll::Ready(Err(error)) => Poll::Ready(Err(Failure {
                        error: error.into(),
                        connect: false,
                    })),
                    Poll::Pending => Poll::Pending,
                }
            }
            RequestState::Slow(fut) => fut.as_mut().poll(cx),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.get() {
            cleanup.abort();
        }
    }
}

pub(crate) struct InlineBody {
    body: Incoming,
    exchange: Option<Exchange>,
    pool: Arc<Client>,
}
impl InlineBody {
    fn finish(&mut self, cx: Option<&mut Context<'_>>) {
        if let Some(mut exchange) = self.exchange.take() {
            let open = cx.is_none_or(|cx| exchange.connection.as_mut().poll(cx).is_pending());
            if open && exchange.connection.is_ready() {
                self.pool.put(exchange, self.pool.expiry_now());
            }
        }
    }
}
impl Body for InlineBody {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, BoxError>>> {
        let mut frame = Pin::new(&mut self.body)
            .poll_frame(cx)
            .map(|f| f.map(|r| r.map_err(Into::into)));
        if frame.is_pending() {
            if let Some(exchange) = &mut self.exchange
                && exchange.connection.as_mut().poll(cx).is_ready()
            {
                self.exchange = None;
            }
            frame = Pin::new(&mut self.body)
                .poll_frame(cx)
                .map(|f| f.map(|r| r.map_err(Into::into)));
        }
        if matches!(frame, Poll::Ready(Some(Err(_)))) {
            self.exchange = None;
        }
        if matches!(frame, Poll::Ready(None)) || (frame.is_ready() && self.body.is_end_stream()) {
            self.finish(Some(cx));
        }
        frame
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
}

#[derive(Debug)]
pub(crate) struct Failure {
    error: BoxError,
    connect: bool,
}
impl Failure {
    fn connect(error: BoxError) -> Self {
        Self {
            error,
            connect: true,
        }
    }
    pub fn is_connect(&self) -> bool {
        self.connect
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}
