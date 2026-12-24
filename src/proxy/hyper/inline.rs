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

type IdleBuckets = Vec<(SocketAddr, Vec<Idle>)>;

type ConnectFuture = Pin<Box<dyn Future<Output = Result<(Exchange, Duration), Failure>> + Send>>;

pub(crate) struct Client {
    connector: Connector,
    observer: Observer,
    idle: Mutex<IdleBuckets>,
    budget: IdlePoolBudget,
    siblings: Option<Siblings>,
    maximum: usize,
    keepalive: Duration,
    cleanup: OnceLock<tokio::task::AbortHandle>,
}

impl Client {
    #[cfg(test)]
    pub(crate) fn idle_count(&self, address: SocketAddr) -> usize {
        self.idle
            .lock()
            .unwrap()
            .iter()
            .find(|(addr, _)| *addr == address)
            .map_or(0, |(_, entries)| entries.len())
    }

    #[cfg(test)]
    pub fn new(
        connector: Connector,
        observer: Observer,
        budget: IdlePoolBudget,
        maximum: usize,
        keepalive: Duration,
    ) -> Arc<Self> {
        Self::new_with_siblings(connector, observer, budget, None, maximum, keepalive)
    }

    pub fn new_with_siblings(
        connector: Connector,
        observer: Observer,
        budget: IdlePoolBudget,
        siblings: Option<Siblings>,
        maximum: usize,
        keepalive: Duration,
    ) -> Arc<Self> {
        let client = Arc::new(Self {
            connector,
            observer,
            budget,
            siblings: siblings.clone(),
            maximum,
            keepalive,
            idle: Mutex::new(Vec::new()),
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
                    for (_, entries) in idle.iter_mut() {
                        entries.retain(|e| e.expires > now);
                    }
                    idle.retain(|(_, entries)| !entries.is_empty());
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
                if idle.len() == 1 && idle[0].0 == address {
                    idle[0].1.pop()
                } else {
                    idle.iter()
                        .position(|(key, _)| *key == address)
                        .and_then(|i| idle[i].1.pop())
                }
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
        Box::pin(async move {
            let dial_started = Instant::now();
            let io = connector.connect(address).await.map_err(Failure::connect)?;
            let (sender, connection) = http1::handshake(io)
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
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let oldest = idle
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
            idle[bucket].1.swap_remove(entry);
            Some(exp)
        } else {
            None
        }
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
                && let Some(oldest) = idle
                    .iter()
                    .flat_map(|(_, entries)| entries.iter().map(|e| e.expires))
                    .min()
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

    fn put(&self, exchange: Exchange, finished: Instant) {
        if self.maximum == 0 || self.keepalive.is_zero() || !exchange.connection.is_ready() {
            return;
        }
        let Some(expires) = finished.checked_add(self.keepalive) else {
            return;
        };
        let address = exchange.address;
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let existing_slot = if idle.len() == 1 && idle[0].0 == address {
            Some(0)
        } else {
            idle.iter().position(|(key, _)| *key == address)
        };
        if let Some(pos) = existing_slot
            && idle[pos].1.len() >= self.maximum
        {
            return;
        }
        let mut permit = self.budget.acquire();
        if permit.is_none() {
            // Evict this client's oldest idle entry first before consulting sibling clients.
            let oldest = idle
                .iter()
                .enumerate()
                .flat_map(|(bucket, (_, entries))| {
                    entries
                        .iter()
                        .enumerate()
                        .map(move |(entry, value)| (bucket, entry, value.expires))
                })
                .min_by_key(|(_, _, time)| *time);
            if let Some((bucket, entry, _)) = oldest {
                idle[bucket].1.swap_remove(entry);
                permit = self.budget.acquire();
            }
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
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            let existing_slot = if idle.len() == 1 && idle[0].0 == address {
                Some(0)
            } else {
                idle.iter().position(|(key, _)| *key == address)
            };
            if let Some(pos) = existing_slot
                && idle[pos].1.len() >= self.maximum
            {
                return;
            }
            let slot =
                existing_slot.or_else(|| idle.iter().position(|(_, entries)| entries.is_empty()));
            let entries = match slot {
                Some(i) => {
                    idle[i].0 = address;
                    &mut idle[i].1
                }
                None => {
                    idle.push((address, Vec::new()));
                    &mut idle.last_mut().unwrap().1
                }
            };
            if entries.len() < self.maximum {
                entries.push(Idle {
                    exchange,
                    expires,
                    _permit: permit,
                });
            }
            return;
        }
        let Some(permit) = permit else {
            return;
        };
        let slot =
            existing_slot.or_else(|| idle.iter().position(|(_, entries)| entries.is_empty()));
        let entries = match slot {
            Some(i) => {
                idle[i].0 = address;
                &mut idle[i].1
            }
            None => {
                idle.push((address, Vec::new()));
                &mut idle.last_mut().unwrap().1
            }
        };
        if entries.len() < self.maximum {
            entries.push(Idle {
                exchange,
                expires,
                _permit: permit,
            });
        }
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
