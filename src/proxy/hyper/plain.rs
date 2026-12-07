use super::{
    Listener,
    body::{Counters, Payload, RequestBody, ResponseBody},
    io::Connection,
    prepared::{PreparedTarget, Value},
    request::{FailurePhase, failure_response, strip_hop_headers, upstream_error},
};
use crate::{
    cache::Zone,
    model::{Action as RouteAction, PathMatch, Route},
    proxy::{
        Proxy,
        completion::{Completion, UpstreamCompletion},
        error, static_files,
    },
};
use bytes::Bytes;
use cap_std::fs::Dir;
use http::header;
use http_body_util::Full;
use hyper::body::Body as _;
use hyper::{Request, Response};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::{Instant, SystemTime},
};

static TRACEPARENT: http::HeaderName = http::HeaderName::from_static("traceparent");
const STATIC_CACHE_MAX_BYTES: u64 = 128 * 1024;
const WORKER_CACHE_LIMIT: usize = 256;

#[derive(Default)]
pub(super) struct WorkerCache {
    static_dirs: HashMap<PathBuf, Arc<Dir>>,
    static_files: HashMap<usize, HashMap<Box<str>, StaticEntry>>,
    cache_digests: HashMap<usize, HashMap<Box<str>, Box<str>>>,
    cache_hits: HashMap<usize, HashMap<Box<str>, HotCacheHit>>,
}

#[derive(Clone)]
struct StaticEntry {
    dir: Arc<Dir>,
    rel: String,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    len: u64,
    modified: SystemTime,
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

#[derive(Clone)]
struct HotCacheHit {
    generation: u64,
    headers: http::HeaderMap,
    stored: u64,
    expires: u64,
    status: http::StatusCode,
    vary: Vec<(String, Vec<Vec<u8>>)>,
    body: Bytes,
    last_touch_bucket: u64,
}

pub(super) enum Action {
    Proxy(PreparedTarget),
    CacheProxy {
        target: PreparedTarget,
        zone: Arc<Zone>,
    },
    Static,
    Reply {
        status: http::StatusCode,
        headers: http::HeaderMap,
        body: Bytes,
    },
}

impl Action {
    pub fn prepare(
        route: &Route,
        target: Option<&PreparedTarget>,
        cache: Option<&Arc<Zone>>,
    ) -> anyhow::Result<Option<Self>> {
        let s = &route.settings;
        // Only policy-free routes can omit the original request view. A later
        // snapshot must re-evaluate this gate before publishing its execution plan.
        if route
            .script
            .as_ref()
            .is_some_and(|s| s.abi != crate::script::PluginAbi::V2 || s.has_response_hook)
            || (route.script.is_some() && s.proxy.cache.is_some())
            || s.body_policy.inspection != crate::body::Inspection::Off
            || route.tenant.is_some()
            || route.rollout.is_some()
            || s.gateway.is_some()
            || s.access_log.is_some()
            || !s.identity.trusted.is_empty()
            || !s.identity.access.is_empty()
            || s.traffic.rate.is_some()
            || s.traffic.concurrency.is_some()
            || s.traffic.external_rate.is_some()
            || s.security.jwt.is_some()
            || s.security.external.is_some()
            || s.security.mtls.mode != crate::security::mtls::Mode::Off
            || s.https_redirect_port.is_some()
            || s.compression.gzip > 0
            || s.compression.brotli > 0
            || !s.rewrites.is_empty()
            || s.request_headers.iter().any(|(_, v)| v.contains('$'))
            || s.response_headers
                .iter()
                .any(|h| h.value.contains('$') && h.value != "$upstream_cache_status")
        {
            return Ok(None);
        }
        Ok(match &route.action {
            RouteAction::Proxy { uri: None, .. }
                if target.is_some_and(|b| {
                    matches!(
                        b.backend.backend.options.balance,
                        crate::backend::Balance::RoundRobin
                            | crate::backend::Balance::LeastConnections
                    ) && s.upstream.protocol == crate::upstream::Protocol::Http1
                        && (!s.proxy_request.retries()
                            || (b.backend.backend.endpoints.len() == 1
                                && b.backend
                                    .backend
                                    .origins
                                    .iter()
                                    .all(|o| o.host.parse::<std::net::IpAddr>().is_ok())))
                }) =>
            {
                if s.proxy.cache.is_some() {
                    if let Some(zone) = cache
                        && s.proxy.bypass.is_empty()
                        && s.proxy.key == "$scheme$proxy_host$request_uri"
                    {
                        Some(Self::CacheProxy {
                            target: target.unwrap().clone(),
                            zone: zone.clone(),
                        })
                    } else {
                        None
                    }
                } else if s.response_headers.iter().any(|h| h.value.contains('$')) {
                    None
                } else {
                    Some(Self::Proxy(target.unwrap().clone()))
                }
            }
            RouteAction::Static
                if s.proxy.cache.is_none()
                    && s.alias.is_none()
                    && s.try_files.is_empty()
                    && !s.response_headers.iter().any(|h| h.value.contains('$')) =>
            {
                Some(Self::Static)
            }
            RouteAction::Return { status, text }
                if s.proxy.cache.is_none()
                    && !text.contains('$')
                    && !s.response_headers.iter().any(|h| h.value.contains('$')) =>
            {
                let redirect =
                    (300..400).contains(status) && !text.contains('$') && !text.is_empty();
                let reply = super::responses::reply(
                    *status,
                    if redirect {
                        String::new()
                    } else {
                        text.clone()
                    },
                    redirect.then(|| text.clone()),
                );
                let (parts, _) = reply.into_parts();
                Some(Self::Reply {
                    status: parts.status,
                    headers: parts.headers,
                    body: if redirect || [204, 304].contains(status) {
                        Bytes::new()
                    } else {
                        Bytes::copy_from_slice(text.as_bytes())
                    },
                })
            }
            _ => None,
        })
    }
}

pub(super) struct CacheHitData {
    pub status: http::StatusCode,
    pub headers: http::HeaderMap,
    pub stored: u64,
    pub body: Bytes,
}

pub(super) struct Selected {
    snapshot: Arc<crate::runtime::WorkerSnapshot>,
    prepared_route: usize,
    started: Instant,
    path: String,
    cache_hit: Option<CacheHitData>,
}

fn cache_request_bypass(request: &Request<Payload>) -> bool {
    if !matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
        || !request.body().is_end_stream()
    {
        return true;
    }
    let headers = request.headers();
    if [
        header::AUTHORIZATION,
        header::COOKIE,
        header::RANGE,
        header::IF_RANGE,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
    ]
    .iter()
    .any(|name| headers.contains_key(name))
    {
        return true;
    }
    if headers.contains_key(header::CACHE_CONTROL)
        && headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| {
                matches!(
                    v.trim()
                        .split('=')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                    "no-cache" | "no-store"
                )
            })
    {
        return true;
    }
    headers
        .get_all(header::PRAGMA)
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"no-cache"))
}

fn vary_matches(vary: &[(String, Vec<Vec<u8>>)], headers: &http::HeaderMap) -> bool {
    vary.iter().all(|(name, values)| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.as_bytes())
            .eq(values.iter().map(Vec::as_slice))
    })
}

fn try_cache_hit(
    listener: &Listener,
    request: &Request<Payload>,
    prepared: &super::prepared::Prepared,
    prepared_route: usize,
    target: &PreparedTarget,
    zone: &Arc<Zone>,
    tls: bool,
) -> Option<CacheHitData> {
    if cache_request_bypass(request) {
        return None;
    }
    let orig_uri = request.uri().path_and_query().map_or("/", |p| p.as_str());
    if orig_uri.len() > 8000 {
        return None;
    }
    let now_ms = crate::cache::now();
    let epoch = zone.generation();
    let zone_ptr = Arc::as_ptr(zone) as usize;
    let mut cache = prepared
        .worker_cache(listener.worker)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let digest: Box<str> = if let Some(existing) = cache
        .cache_digests
        .get(&prepared_route)
        .and_then(|m| m.get(orig_uri))
    {
        existing.clone()
    } else {
        let scheme = if tls { "https" } else { "http" };
        let key = format!("{scheme}{}{orig_uri}", target.backend.backend.host_header);
        if key.is_empty() || key.len() > 8192 {
            return None;
        }
        let d: Box<str> = crate::cache::digest(&key).into_boxed_str();
        let map = cache.cache_digests.entry(prepared_route).or_default();
        if map.len() >= WORKER_CACHE_LIMIT {
            map.clear();
        }
        map.insert(orig_uri.into(), d.clone());
        d
    };
    if let Some(hit) = cache
        .cache_hits
        .get_mut(&zone_ptr)
        .and_then(|m| m.get_mut(digest.as_ref()))
        && hit.generation == epoch
        && now_ms < hit.expires
        && vary_matches(&hit.vary, request.headers())
    {
        let bucket = now_ms / 5000;
        if hit.last_touch_bucket != bucket {
            hit.last_touch_bucket = bucket;
            zone.touch_in_memory(&digest);
        }
        return Some(CacheHitData {
            status: hit.status,
            headers: hit.headers.clone(),
            stored: hit.stored,
            body: hit.body.clone(),
        });
    }
    drop(cache);
    let (mem_gen, mem_hit) = zone.lookup_in_memory(&digest, request.headers())?;
    let status = http::StatusCode::from_u16(mem_hit.metadata.status).ok()?;
    let mut clean_headers = (*mem_hit.headers).clone();
    super::cache::sanitize_cached_headers(
        &mut clean_headers,
        mem_hit.metadata.length,
        mem_hit.metadata.stored,
    );
    let hot = HotCacheHit {
        generation: mem_gen,
        headers: clean_headers.clone(),
        stored: mem_hit.metadata.stored,
        expires: mem_hit.metadata.expires,
        status,
        vary: mem_hit.metadata.vary.clone(),
        body: mem_hit.body.clone(),
        last_touch_bucket: now_ms / 5000,
    };
    let mut cache = prepared
        .worker_cache(listener.worker)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let zmap = cache.cache_hits.entry(zone_ptr).or_default();
    if zmap.len() >= WORKER_CACHE_LIMIT {
        zmap.clear();
    }
    zmap.insert(digest, hot);
    Some(CacheHitData {
        status,
        headers: clean_headers,
        stored: mem_hit.metadata.stored,
        body: mem_hit.body,
    })
}

pub(super) fn select(
    listener: &Listener,
    request: &Request<Payload>,
    tls: bool,
) -> Option<Selected> {
    if request.version() != http::Version::HTTP_11
        || request.method() == http::Method::CONNECT
        || listener.shared.telemetry.trace_ratio.is_some()
    {
        return None;
    }
    let host = if request.headers().len() <= 16 {
        let mut host_field: Option<&http::HeaderValue> = None;
        let mut multiple_hosts = false;
        let mut has_connection = false;
        let mut first_content_type = true;
        for (name, value) in request.headers().iter() {
            if *name == TRACEPARENT || *name == header::UPGRADE || *name == header::EXPECT {
                return None;
            }
            if *name == header::CONTENT_TYPE && first_content_type {
                first_content_type = false;
                if value.as_bytes().starts_with(b"application/grpc") {
                    return None;
                }
            } else if *name == header::CONNECTION {
                has_connection = true;
            } else if *name == header::HOST {
                if host_field.is_some() {
                    multiple_hosts = true;
                } else {
                    host_field = Some(value);
                }
            }
        }
        if has_connection {
            crate::proxy::validate_connection_header(request.headers()).ok()?;
        }
        crate::proxy::request_host_from_field(
            host_field,
            multiple_hosts,
            request.uri(),
            request.version(),
        )
        .ok()?
    } else {
        if request.headers().contains_key(&TRACEPARENT)
            || request.headers().contains_key(header::UPGRADE)
            || request.headers().contains_key(header::EXPECT)
            || request
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"))
        {
            return None;
        }
        crate::proxy::validate_connection_header(request.headers()).ok()?;
        crate::proxy::request_host_parts(request.headers(), request.uri(), request.version())
            .ok()?
    };
    let started = Instant::now();
    let snapshot = listener.shared.worker_snapshot();
    let prepared = snapshot.hyper.as_ref()?;
    if snapshot.gateway.is_some() || !prepared.has_plain {
        return None;
    }
    #[cfg(feature = "http3")]
    if tls && prepared.quic.contains_key(&listener.address) {
        return None;
    }
    let path = crate::proxy::normalized_path_view(request.uri().path()).ok()?;
    let (h, r) = snapshot.route_position(listener.address, &host, &path)?;
    if !snapshot.hosts[h].rewrites.is_empty() {
        return None;
    }
    let prepared_route = prepared.route_positions[h][r];
    let route = &prepared.routes[prepared_route].route;
    if matches!(route.action, RouteAction::Proxy { .. })
        && route.settings.proxy_request.buffering
        && !request.body().is_end_stream()
    {
        return None;
    }
    let action = prepared.routes[prepared_route].plain.as_ref()?;
    let cache_hit = match action {
        Action::Static => {
            if !matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
                || [
                    header::RANGE,
                    header::IF_NONE_MATCH,
                    header::IF_MODIFIED_SINCE,
                    header::IF_RANGE,
                ]
                .iter()
                .any(|h| request.headers().contains_key(h))
            {
                return None;
            }
            None
        }
        Action::CacheProxy { target, zone } => {
            let hit = try_cache_hit(
                listener,
                request,
                prepared,
                prepared_route,
                target,
                zone,
                tls,
            )?;
            Some(hit)
        }
        _ => None,
    };
    if prepared.slash_redirects
        && !path.ends_with('/')
        && !matches!(route.matcher, PathMatch::Exact(_))
        && !route.matcher.is_regex()
    {
        let slash = format!("{path}/");
        if snapshot
            .route(listener.address, &host, &slash)
            .is_some_and(|r| {
                matches!(&r.matcher, PathMatch::NginxPrefix(p) if p == &slash)
                    && matches!(r.action, RouteAction::Proxy { .. })
            })
        {
            return None;
        }
    }
    let path_owned = if matches!(action, Action::Static) {
        path.into_owned()
    } else {
        String::new()
    };
    Some(Selected {
        snapshot,
        prepared_route,
        started,
        path: path_owned,
        cache_hit,
    })
}

pub(crate) struct Guard {
    pub proxy: Proxy,
    pub counts: Counters,
    upload_counts: Option<Arc<Counters>>,
    pub snapshot: Arc<crate::runtime::WorkerSnapshot>,
    prepared_route: usize,
    pub started: Instant,
    permit_shard: u8,
    backend_attempted: bool,
    pub upstream_started: bool,
    pub lease: Option<crate::backend::Lease>,
    pub error: Option<Box<crate::error::Error>>,
    pub status: u16,
    pub io_failure: Arc<std::sync::atomic::AtomicU8>,
    finished: bool,
}

impl Guard {
    #[inline]
    pub(super) fn route(&self) -> &Route {
        &self.snapshot.hyper.as_ref().unwrap().routes[self.prepared_route].route
    }

    pub fn finish(&mut self, delivered: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        if !delivered && self.error.is_none() {
            let kind = match self.io_failure.load(Ordering::Relaxed) {
                1 => crate::error::ErrorType::ReadTimedout,
                2 => crate::error::ErrorType::WriteTimedout,
                _ => crate::error::ErrorType::ConnectionClosed,
            };
            self.error = Some(
                crate::error::Error::explain(kind, "downstream did not complete response")
                    .into_down(),
            );
        }
        let route = &self.snapshot.hyper.as_ref().unwrap().routes[self.prepared_route].route;
        let backend = match &route.action {
            RouteAction::Proxy { backend, .. } => Some(backend.as_str()),
            _ => None,
        };
        let telemetry = &self.proxy.shared.telemetry;
        let metrics = backend.and_then(|name| {
            let target = match self.snapshot.hyper.as_ref()?.routes[self.prepared_route]
                .plain
                .as_ref()?
            {
                Action::Proxy(target) | Action::CacheProxy { target, .. } => target,
                _ => return None,
            };
            target.backend.metrics(telemetry, name)
        });
        let label = backend.map(|b| {
            if metrics.is_some() {
                b
            } else {
                telemetry.label("backend", b)
            }
        });
        let completion = Completion {
            version: http::Version::HTTP_11,
            status: self.status,
            request_bytes: self
                .upload_counts
                .as_ref()
                .map_or(0, |counts| counts.request.load(Ordering::Relaxed))
                as usize,
            response_bytes: self.counts.response.load(Ordering::Relaxed) as usize,
            error: self.error.as_deref(),
        };
        let duration = self.proxy.record_completion(
            self.started,
            self.lease.as_ref().and_then(|lease| {
                Some(UpstreamCompletion {
                    failed: route.settings.proxy_request.failed_status(self.status),
                    lease,
                    label: label?,
                    duration_metric: metrics.map(|m| &m.duration),
                    started: self.upstream_started.then_some(self.started)?,
                })
            }),
            &completion,
        );
        let upstream_failed = self
            .error
            .as_ref()
            .is_some_and(|e| e.esource() == &crate::error::ErrorSource::Upstream);
        if let Some(metrics) = metrics {
            telemetry.route_completed(Some(route), self.status, duration.as_secs_f64(), None);
            if self.backend_attempted {
                metrics.completed(upstream_failed || self.status >= 500);
            }
        } else {
            telemetry.completed(
                Some(route),
                backend.filter(|_| self.backend_attempted),
                self.status,
                duration.as_secs_f64(),
                upstream_failed || self.status >= 500,
                None,
            );
        }
        if let Some(e) = &self.error {
            if upstream_failed {
                self.proxy.shared.telemetry.upstream_errors.inc();
            }
            log::warn!(
                "request failed route={} backend={} upstream={:?} version={}: {e}",
                route.id,
                backend.unwrap_or("-"),
                self.lease.as_ref().map(|l| l.address),
                self.snapshot.version
            );
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.finish(false);
        if self.permit_shard != u8::MAX {
            let shard = self.permit_shard as usize;
            self.permit_shard = u8::MAX;
            self.proxy.shared.requests.release_shard(shard);
        }
    }
}

type PlainBoxFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Response<ResponseBody>, std::convert::Infallible>>
            + Send,
    >,
>;

pub(crate) struct PlainFuture {
    state: PlainFutureState,
}

#[allow(clippy::large_enum_variant)]
enum PlainFutureState {
    Ready(Option<Response<ResponseBody>>),
    Proxy {
        guard: Option<Guard>,
        connection: Option<Arc<Connection>>,
        head: bool,
        future: super::inline::RequestFuture,
    },
    Slow(PlainBoxFuture),
}

impl PlainFuture {
    #[cold]
    #[inline(never)]
    pub(super) fn from_slow(fut: PlainBoxFuture) -> Self {
        Self {
            state: PlainFutureState::Slow(fut),
        }
    }
}

impl std::future::Future for PlainFuture {
    type Output = Result<Response<ResponseBody>, std::convert::Infallible>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match &mut self.state {
            PlainFutureState::Ready(resp) => std::task::Poll::Ready(Ok(resp.take().unwrap())),
            PlainFutureState::Proxy {
                guard,
                connection,
                head,
                future,
            } => {
                let result = match std::pin::Pin::new(future).poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(result) => result,
                };
                let mut guard = guard.take().unwrap();
                let connection = connection.take().unwrap();
                let head = *head;
                match result {
                    Ok((response, received)) => {
                        match finish_upstream_response(&mut guard, response, received) {
                            Ok(Ok(response)) => std::task::Poll::Ready(Ok(finish_response(
                                guard, connection, response, head, false,
                            ))),
                            Ok(Err(pending)) => {
                                let slow = finish_coalesce_slow(guard, connection, pending, head);
                                self.state = PlainFutureState::Slow(slow);
                                let PlainFutureState::Slow(fut) = &mut self.state else {
                                    unreachable!()
                                };
                                fut.as_mut().poll(cx)
                            }
                            Err(failure) => {
                                let response = failure_response(&failure);
                                guard.error = Some(failure);
                                std::task::Poll::Ready(Ok(finish_response(
                                    guard, connection, response, head, false,
                                )))
                            }
                        }
                    }
                    Err(failure) => {
                        let err = upstream_failure(&guard, failure);
                        let response = failure_response(&err);
                        guard.error = Some(err);
                        std::task::Poll::Ready(Ok(finish_response(
                            guard, connection, response, head, false,
                        )))
                    }
                }
            }
            PlainFutureState::Slow(fut) => fut.as_mut().poll(cx),
        }
    }
}

#[inline]
fn finish_response(
    mut guard: Guard,
    connection: Arc<Connection>,
    mut response: Response<Payload>,
    head: bool,
    is_cache_hit: bool,
) -> Response<ResponseBody> {
    guard.status = response.status().as_u16();
    let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
    for (name, value, always) in &prepared.response_headers {
        if *always || [200, 201, 204, 206, 301, 302, 303, 304, 307, 308].contains(&guard.status) {
            match value {
                Value::Constant(value) if !value.is_empty() => {
                    response.headers_mut().append(name.clone(), value.clone());
                }
                Value::CacheStatus if is_cache_hit => {
                    response
                        .headers_mut()
                        .append(name.clone(), http::HeaderValue::from_static("HIT"));
                }
                _ => {}
            }
        }
    }
    if head || [204, 304].contains(&guard.status) {
        *response.body_mut() = Payload::Full(Full::new(Bytes::new()));
    }
    if guard.error.is_some()
        || guard.proxy.shared.telemetry.draining.get() != 0
        || guard.route().settings.keepalive.is_zero()
    {
        response
            .headers_mut()
            .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    }
    #[allow(unused_mut)]
    let (mut parts, body) = response.into_parts();
    #[cfg(target_os = "linux")]
    if let Payload::SendFile(file) = &body {
        parts.extensions.insert(file.clone());
    }
    Response::from_parts(parts, ResponseBody::plain(body, guard, connection))
}

#[cold]
#[inline(never)]
fn fail_ready(
    mut guard: Guard,
    connection: &Arc<Connection>,
    failure: Box<crate::error::Error>,
    head: bool,
) -> PlainFuture {
    let resp = failure_response(&failure);
    guard.error = Some(failure);
    PlainFuture {
        state: PlainFutureState::Ready(Some(finish_response(
            guard,
            connection.clone(),
            resp,
            head,
            false,
        ))),
    }
}

#[cold]
#[inline(never)]
fn upstream_failure(guard: &Guard, failure: super::inline::Failure) -> Box<crate::error::Error> {
    if let Some(err) = guard
        .upload_counts
        .as_ref()
        .and_then(|counts| counts.upstream_request_error())
    {
        return err;
    }
    upstream_error(
        &failure,
        if failure.is_connect() {
            FailurePhase::Connect
        } else {
            FailurePhase::Request
        },
    )
}

#[cold]
#[inline(never)]
fn finish_coalesce_slow(
    mut guard: Guard,
    connection: Arc<Connection>,
    pending: Box<super::buffering::CoalescePending>,
    head: bool,
) -> PlainBoxFuture {
    Box::pin(async move {
        let response = match super::buffering::coalesce_slow(pending).await {
            Ok(response) => response,
            Err(e) => {
                let failure = upstream_error(e.as_ref(), FailurePhase::Response);
                let resp = failure_response(&failure);
                guard.error = Some(failure);
                resp
            }
        };
        Ok(finish_response(guard, connection, response, head, false))
    })
}

enum PlainScriptOutcome {
    Pass,
    ProxyTargetKey(String),
    Reply(Response<Payload>),
}

#[inline(never)]
fn eval_plain_script(
    listener: &Listener,
    request: &mut Request<Payload>,
    peer: SocketAddr,
    connection: &Connection,
    guard: &Guard,
) -> std::result::Result<PlainScriptOutcome, Box<crate::error::Error>> {
    let route = guard.route();
    let plugin = route.script.as_ref().unwrap();
    let permit = listener
        .shared
        .plugins
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(503, "plugin instance budget exhausted"))?;
    let path_str = crate::proxy::normalized_path_view(request.uri().path())
        .map(std::borrow::Cow::into_owned)
        .unwrap_or_else(|_| request.uri().path().to_owned());
    let host_str =
        crate::proxy::request_host_parts(request.headers(), request.uri(), request.version())
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req_data = Arc::new(crate::script::RequestData {
        claims: Default::default(),
        method: request.method().as_str().to_owned(),
        path: path_str,
        query: request.uri().query().unwrap_or("").to_owned(),
        host: host_str,
        remote_addr: connection.proxy_address.unwrap_or(peer).ip().to_string(),
        scheme: if connection.tls { "https" } else { "http" }.into(),
        now_ms,
        headers: crate::script::RequestHeaders::from_http(request.headers()),
        body: None,
    });
    listener.shared.telemetry.plugin_calls.inc();
    let outcome = {
        let _timer = listener.shared.telemetry.plugin_duration.start_timer();
        plugin.eval_request_fast(req_data, route.plugin_config.clone())
    };
    drop(permit);
    let outcome = outcome.map_err(|e| {
        listener.shared.telemetry.plugin_errors.inc();
        log::error!("plugin {}: {e:#}", route.id);
        error(500, "plugin execution failed")
    })?;
    if outcome.dropped_logs > 0 {
        listener
            .shared
            .telemetry
            .plugin_logs_dropped
            .inc_by(outcome.dropped_logs);
    }
    for (level, msg) in &outcome.logs {
        if !listener.shared.telemetry.allow_plugin_log("default") {
            listener.shared.telemetry.plugin_logs_dropped.inc();
            continue;
        }
        match *level {
            0 => log::error!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            1 => log::warn!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            2 => log::info!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            _ => log::debug!(target: "rgnix::plugin", "[{}] {msg}", route.id),
        }
    }
    for (name, delta) in &outcome.metrics {
        if *delta > 0
            && route
                .plugin_config
                .as_ref()
                .is_some_and(|c| c.allowed_metrics.contains(name.as_str()))
        {
            listener
                .shared
                .telemetry
                .plugin_metrics
                .with_label_values(&[name.as_str()])
                .inc_by(*delta);
        }
    }
    for op in &outcome.edits.headers {
        match op {
            crate::script::HeaderOp::Set(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    request.headers_mut().insert(hn, hv);
                }
            }
            crate::script::HeaderOp::Append(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    request.headers_mut().append(hn, hv);
                }
            }
            crate::script::HeaderOp::Remove(name) => {
                if let Ok(hn) = http::header::HeaderName::from_bytes(name.as_bytes()) {
                    request.headers_mut().remove(hn);
                }
            }
        }
    }
    if outcome.edits.path.is_some() || outcome.edits.query.is_some() {
        let p = outcome
            .edits
            .path
            .as_deref()
            .unwrap_or_else(|| request.uri().path());
        let q = outcome
            .edits
            .query
            .as_deref()
            .or_else(|| request.uri().query());
        let encoded = crate::proxy::encode_path(p);
        let target_uri = match q {
            Some(q) if !q.is_empty() => format!("{encoded}?{q}"),
            _ => encoded,
        };
        if let Ok(parsed) = target_uri.parse::<http::Uri>() {
            *request.uri_mut() = parsed;
        }
    }
    match outcome.decision {
        crate::script::Decision::Pass => Ok(PlainScriptOutcome::Pass),
        crate::script::Decision::Proxy(name) => {
            let Some(key) = route.allowed_backends.get(&name) else {
                listener.shared.telemetry.plugin_errors.inc();
                return Err(error(500, "plugin selected an undeclared backend"));
            };
            Ok(PlainScriptOutcome::ProxyTargetKey(key.clone()))
        }
        crate::script::Decision::Reply {
            status,
            headers,
            body,
            reason: _,
        } => Ok(PlainScriptOutcome::Reply(
            super::responses::reply_structured(crate::proxy::policy::PluginReply {
                status,
                headers,
                body,
            }),
        )),
    }
}

pub(super) fn serve_h1(
    listener: &Listener,
    mut request: Request<Payload>,
    peer: SocketAddr,
    connection: &Arc<Connection>,
    mut selected: Selected,
    permit_shard: usize,
) -> PlainFuture {
    let cache_hit = selected.cache_hit.take();
    let static_path = std::mem::take(&mut selected.path);
    let mut guard = Guard {
        proxy: Proxy {
            shared: listener.shared.clone(),
            listener: listener.address,
            tls: connection.tls,
        },
        counts: Counters::default(),
        upload_counts: None,
        snapshot: selected.snapshot,
        prepared_route: selected.prepared_route,
        started: selected.started,
        permit_shard: permit_shard as u8,
        backend_attempted: false,
        upstream_started: false,
        lease: None,
        error: None,
        status: 499,
        io_failure: connection.failure.clone(),
        finished: false,
    };
    connection.read_timeout_ms.store(
        guard
            .route()
            .settings
            .client_body_timeout
            .as_millis()
            .min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    connection.write_timeout_ms.store(
        guard
            .route()
            .settings
            .send_timeout
            .as_millis()
            .min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    let head = request.method() == http::Method::HEAD;
    if let Some(hit) = cache_hit {
        let mut resp = Response::new(if head || hit.body.is_empty() {
            Payload::Full(Full::new(Bytes::new()))
        } else {
            Payload::Full(Full::new(hit.body))
        });
        *resp.status_mut() = hit.status;
        *resp.headers_mut() = hit.headers;
        let age = crate::cache::now().saturating_sub(hit.stored) / 1000;
        if age > 0 {
            resp.headers_mut().insert(header::AGE, age.into());
        }
        return PlainFuture {
            state: PlainFutureState::Ready(Some(finish_response(
                guard,
                connection.clone(),
                resp,
                head,
                true,
            ))),
        };
    }

    let max_body = guard.route().settings.max_body;
    let client_body_timeout = guard.route().settings.client_body_timeout;
    let small_req_headers = request.headers().len() <= 16;
    if !small_req_headers && let Err(failure) = check_max_body(&request, max_body) {
        return fail_ready(guard, connection, failure, head);
    }
    let override_target_key = if guard.route().script.is_some() {
        match eval_plain_script(listener, &mut request, peer, connection, &guard) {
            Ok(PlainScriptOutcome::Pass) => {
                if !static_path.is_empty() && static_path != request.uri().path() {
                    let rewritten = request.uri().path().to_owned();
                    return serve_h1_rewritten_static(
                        listener, request, connection, guard, head, rewritten,
                    );
                }
                None
            }
            Ok(PlainScriptOutcome::ProxyTargetKey(key)) => Some(key),
            Ok(PlainScriptOutcome::Reply(resp)) => {
                return PlainFuture {
                    state: PlainFutureState::Ready(Some(finish_response(
                        guard,
                        connection.clone(),
                        resp,
                        head,
                        false,
                    ))),
                };
            }
            Err(failure) => return fail_ready(guard, connection, failure, head),
        }
    } else {
        None
    };
    let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
    let target = if let Some(key) = override_target_key.as_deref() {
        let Some(t) = prepared.targets.get(key) else {
            return fail_ready(guard, connection, error(503, "backend unavailable"), head);
        };
        t
    } else {
        match prepared.plain.as_ref().unwrap() {
            Action::Static => {
                if small_req_headers && let Err(failure) = check_max_body(&request, max_body) {
                    return fail_ready(guard, connection, failure, head);
                }
                if let Some(resp) = serve_static_cache_hit(listener, head, &static_path, &guard) {
                    return PlainFuture {
                        state: PlainFutureState::Ready(Some(finish_response(
                            guard,
                            connection.clone(),
                            resp,
                            head,
                            false,
                        ))),
                    };
                }
                let query = request.uri().query().map(str::to_owned);
                let shared_listener = Listener {
                    worker: listener.worker,
                    shared: listener.shared.clone(),
                    address: listener.address,
                    socket: std::sync::Arc::new(std::sync::Mutex::new(None)),
                    drain_timeout: listener.drain_timeout,
                    config: listener.config.clone(),
                };
                let connection = connection.clone();
                return PlainFuture::from_slow(Box::pin(async move {
                    let resp = match serve_static_plain(
                        &shared_listener,
                        head,
                        query,
                        static_path,
                        &mut guard,
                    )
                    .await
                    {
                        Ok(resp) => resp,
                        Err(failure) => {
                            let resp = failure_response(&failure);
                            guard.error = Some(failure);
                            resp
                        }
                    };
                    Ok(finish_response(guard, connection, resp, head, false))
                }));
            }
            Action::Reply {
                status,
                headers,
                body,
            } => {
                if small_req_headers && let Err(failure) = check_max_body(&request, max_body) {
                    return fail_ready(guard, connection, failure, head);
                }
                let mut resp = Response::new(Payload::Full(Full::new(body.clone())));
                *resp.status_mut() = *status;
                *resp.headers_mut() = headers.clone();
                return PlainFuture {
                    state: PlainFutureState::Ready(Some(finish_response(
                        guard,
                        connection.clone(),
                        resp,
                        head,
                        false,
                    ))),
                };
            }
            Action::Proxy(target) | Action::CacheProxy { target, .. } => target,
        }
    };

    guard.backend_attempted = true;
    let Some(lease) = target
        .backend
        .backend
        .select_for_worker(listener.worker, "")
    else {
        return fail_ready(
            guard,
            connection,
            error(503, "no ready endpoint or backend budget exhausted"),
            head,
        );
    };
    let address = lease.address;
    guard.lease = Some(lease);
    guard.upstream_started = true;
    let (te, trailer) = if small_req_headers {
        let mut te = false;
        let mut trailer: Option<http::HeaderValue> = None;
        let mut hop_mask = 0u16;
        let mut checked_cl = false;
        for (name, value) in request.headers().iter() {
            if max_body > 0 && !checked_cl && *name == header::CONTENT_LENGTH {
                checked_cl = true;
                if value
                    .to_str()
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .is_some_and(|n| n > max_body)
                {
                    return fail_ready(
                        guard,
                        connection,
                        error(413, "request body too large"),
                        head,
                    );
                }
            }
            if let Some(idx) = crate::proxy::hop_header_index(name) {
                hop_mask |= 1 << idx;
                if idx == 5 && value.as_bytes().eq_ignore_ascii_case(b"trailers") {
                    te = true;
                } else if idx == 6 && trailer.is_none() {
                    trailer = Some(value.clone());
                }
            }
        }
        if hop_mask != 0 {
            crate::proxy::strip_hop_headers_mask(request.headers_mut(), hop_mask);
        }
        (te, trailer)
    } else {
        let te = request
            .headers()
            .get(header::TE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
        let trailer = request.headers().get(header::TRAILER).cloned();
        strip_hop_headers(request.headers_mut());
        (te, trailer)
    };
    let mut touched_host = false;
    for (name, value) in &prepared.request_headers {
        if let Value::Constant(value) = value {
            if *name == header::HOST {
                touched_host = true;
            }
            if value.is_empty() {
                request.headers_mut().remove(name);
            } else {
                set_header_if_changed(request.headers_mut(), name, value);
            }
        }
    }
    if !touched_host {
        set_header_if_changed(request.headers_mut(), &header::HOST, &target.backend.host);
    }
    if te {
        request
            .headers_mut()
            .insert(header::TE, http::HeaderValue::from_static("trailers"));
    }
    if let Some(trailer) = trailer {
        request.headers_mut().insert(header::TRAILER, trailer);
    }
    if !request.extensions().is_empty()
        && let Some(sender) = request
            .extensions_mut()
            .get_mut::<hyper::ext::SendInformational>()
    {
        sender.forward(|response| strip_hop_headers(response.headers_mut()));
    }
    let request = request.map(|body| {
        if body.is_end_stream() {
            return RequestBody::empty();
        }
        let counts = Arc::new(Counters::default());
        guard.upload_counts = Some(counts.clone());
        RequestBody::new(body, counts, max_body, client_body_timeout)
    });
    let future = target
        .inline(listener.worker)
        .clone()
        .request(request, address);
    PlainFuture {
        state: PlainFutureState::Proxy {
            guard: Some(guard),
            connection: Some(connection.clone()),
            head,
            future,
        },
    }
}

#[cold]
#[inline(never)]
fn serve_h1_rewritten_static(
    listener: &Listener,
    request: Request<Payload>,
    connection: &Arc<Connection>,
    mut guard: Guard,
    head: bool,
    static_path: String,
) -> PlainFuture {
    let query = request.uri().query().map(str::to_owned);
    let shared_listener = Listener {
        worker: listener.worker,
        shared: listener.shared.clone(),
        address: listener.address,
        socket: std::sync::Arc::new(std::sync::Mutex::new(None)),
        drain_timeout: listener.drain_timeout,
        config: listener.config.clone(),
    };
    let connection = connection.clone();
    PlainFuture::from_slow(Box::pin(async move {
        let resp = match serve_static_plain(&shared_listener, head, query, static_path, &mut guard)
            .await
        {
            Ok(resp) => resp,
            Err(failure) => {
                let resp = failure_response(&failure);
                guard.error = Some(failure);
                resp
            }
        };
        Ok(finish_response(guard, connection, resp, head, false))
    }))
}

pub(super) async fn serve(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
    selected: Selected,
    permit_shard: usize,
) -> Response<ResponseBody> {
    serve_h1(listener, request, peer, &connection, selected, permit_shard)
        .await
        .unwrap()
}

fn static_entry_valid(entry: &StaticEntry) -> bool {
    // Reject paths with any symlink segment cleanly via relative component metadata.
    let mut prefix_end = 0;
    while let Some(slash) = entry.rel[prefix_end..].find('/') {
        let dir_rel = &entry.rel[..prefix_end + slash];
        let Ok(meta) = entry.dir.symlink_metadata(dir_rel) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
        prefix_end += slash + 1;
    }
    let Ok(meta) = entry.dir.symlink_metadata(&entry.rel) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(modified) = meta.modified() else {
        return false;
    };
    if meta.len() != entry.len || modified.into_std() != entry.modified {
        return false;
    }
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        if meta.dev() != entry.dev || meta.ino() != entry.ino {
            return false;
        }
    }
    true
}

fn no_symlink_components(dir: &Dir, rel: &str) -> bool {
    let mut prefix_end = 0;
    while let Some(slash) = rel[prefix_end..].find('/') {
        let dir_rel = &rel[..prefix_end + slash];
        let Ok(meta) = dir.symlink_metadata(dir_rel) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
        prefix_end += slash + 1;
    }
    let Ok(meta) = dir.symlink_metadata(rel) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.file_type().is_file()
}

fn serve_static_cache_hit(
    listener: &Listener,
    head: bool,
    path: &str,
    guard: &Guard,
) -> Option<Response<Payload>> {
    let prepared = guard.snapshot.hyper.as_ref().unwrap();
    let prepared_route = guard.prepared_route;
    let cached = {
        let mut cache = prepared
            .worker_cache(listener.worker)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache
            .static_files
            .get(&prepared_route)
            .and_then(|m| m.get(path))
            .cloned()
        {
            if static_entry_valid(&entry) {
                Some(entry)
            } else {
                if let Some(rmap) = cache.static_files.get_mut(&prepared_route) {
                    rmap.remove(path);
                }
                None
            }
        } else {
            None
        }
    };
    cached.map(|entry| {
        let mut response = Response::new(if head {
            Payload::Full(Full::new(Bytes::new()))
        } else {
            Payload::Full(Full::new(entry.body))
        });
        *response.status_mut() = entry.status;
        *response.headers_mut() = entry.headers;
        response
    })
}

#[cold]
#[inline(never)]
fn serve_static_plain<'a>(
    listener: &'a Listener,
    head: bool,
    query: Option<String>,
    path: String,
    guard: &'a mut Guard,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = crate::error::Result<Response<Payload>>> + Send + 'a>,
> {
    Box::pin(async move {
        let path = path.as_str();
        let prepared = guard.snapshot.hyper.as_ref().unwrap();
        let prepared_route = guard.prepared_route;
        let route = guard.route();

        let open_path = path.to_owned();
        let route_clone = route.clone();
        let method_get = !head;
        let cached_dir = prepared
            .worker_cache(listener.worker)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .static_dirs
            .get(&route.settings.root)
            .cloned();
        let (opened, initial, opened_dir, no_symlink, dev_ino) =
            tokio::task::spawn_blocking(move || {
                let mut opened = static_files::open_route(
                    &route_clone.settings,
                    &open_path,
                    route_clone.matcher.path(),
                )?;
                let mut dir_out = None;
                let mut no_sym = false;
                let mut dev_ino = None;
                let rel = open_path.trim_start_matches('/');
                let initial = if let static_files::Opened::File(file) = &mut opened {
                    if file.length <= STATIC_CACHE_MAX_BYTES && !rel.is_empty() {
                        let dir = match cached_dir {
                            Some(d) => Some(d),
                            None => Dir::open_ambient_dir(
                                &route_clone.settings.root,
                                cap_std::ambient_authority(),
                            )
                            .ok()
                            .map(Arc::new),
                        };
                        if let Some(ref d) = dir
                            && no_symlink_components(d, rel)
                        {
                            no_sym = true;
                            #[cfg(unix)]
                            if let Ok(m) = d.symlink_metadata(rel) {
                                use cap_std::fs::MetadataExt;
                                dev_ino = Some((m.dev(), m.ino()));
                            }
                            dir_out = Some(d.clone());
                        }
                        if method_get || no_sym {
                            let mut buffer = vec![0; file.length as usize];
                            std::io::Read::read_exact(&mut file.file, &mut buffer)?;
                            Some(Bytes::from(buffer))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok::<_, std::io::Error>((opened, initial, dir_out, no_sym, dev_ino))
            })
            .await
            .map_err(|e| error(500, e.to_string()))?
            .map_err(|_| error(500, "file access failed"))?;

        let file = match opened {
            static_files::Opened::File(file) => file,
            static_files::Opened::Status(status) => {
                return Ok(super::responses::reply(status, String::new(), None));
            }
            static_files::Opened::NotFound => {
                return Ok(super::responses::reply(404, "not found\n".into(), None));
            }
            static_files::Opened::Forbidden => {
                return Ok(super::responses::reply(403, "forbidden\n".into(), None));
            }
            static_files::Opened::Directory => {
                let query = query.as_deref().unwrap_or("");
                let q = if query.is_empty() {
                    String::new()
                } else {
                    format!("?{query}")
                };
                return Ok(super::responses::reply(
                    301,
                    String::new(),
                    Some(format!("{}/{q}", crate::proxy::encode_path(path))),
                ));
            }
        };

        static EMPTY_HEADERS: std::sync::LazyLock<crate::script::RequestHeaders> =
            std::sync::LazyLock::new(crate::script::RequestHeaders::default);
        let selected = static_files::select(&file, &EMPTY_HEADERS)?;
        let headers = selected.response.headers.clone();
        let status = selected.response.status;

        if no_symlink
            && let (Some(bytes), Some(dir), Some((dev, ino))) =
                (initial.clone(), opened_dir, dev_ino)
        {
            let mut cache = prepared
                .worker_cache(listener.worker)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.static_dirs.len() < WORKER_CACHE_LIMIT {
                cache
                    .static_dirs
                    .entry(route.settings.root.clone())
                    .or_insert_with(|| dir.clone());
            }
            let rmap = cache.static_files.entry(prepared_route).or_default();
            if rmap.len() >= WORKER_CACHE_LIMIT {
                rmap.clear();
            }
            rmap.insert(
                path.into(),
                StaticEntry {
                    dir,
                    rel: path.trim_start_matches('/').to_owned(),
                    #[cfg(unix)]
                    dev,
                    #[cfg(unix)]
                    ino,
                    len: file.length,
                    modified: file.modified,
                    status,
                    headers: headers.clone(),
                    body: bytes,
                },
            );
        }

        let empty = head || selected.length == 0;
        let body = if empty {
            Payload::Full(Full::new(Bytes::new()))
        } else if let Some(bytes) = initial {
            Payload::Full(Full::new(bytes))
        } else if cfg!(target_os = "linux") && !guard.proxy.tls {
            #[cfg(target_os = "linux")]
            {
                Payload::SendFile(hyper::ext::SendFile {
                    file: Arc::new(file.file),
                    offset: selected.start,
                    length: selected.length,
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                unreachable!()
            }
        } else {
            super::buffering::file_payload(
                tokio::fs::File::from_std(file.file),
                selected.length,
                (),
            )
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    })
}

#[inline]
fn finish_upstream_response(
    guard: &mut Guard,
    mut response: Response<Payload>,
    received: Instant,
) -> crate::error::Result<Result<Response<Payload>, Box<super::buffering::CoalescePending>>> {
    let seconds = received.duration_since(guard.started).as_secs_f64();
    let telemetry = &guard.proxy.shared.telemetry;
    let RouteAction::Proxy { backend: name, .. } = &guard.route().action else {
        unreachable!()
    };
    let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
    let target = match prepared.plain.as_ref().unwrap() {
        Action::Proxy(target) | Action::CacheProxy { target, .. } => target,
        _ => unreachable!(),
    };
    match target.backend.metrics(telemetry, name) {
        Some(metrics) => metrics.headers.observe(seconds),
        None => telemetry
            .traffic
            .upstream_headers
            .with_label_values(&[telemetry.label("backend", name)])
            .observe(seconds),
    }
    if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(error(502, "unsolicited upstream upgrade"));
    }
    static X_ACCEL_BUFFERING: header::HeaderName =
        header::HeaderName::from_static("x-accel-buffering");
    static X_ACCEL_EXPIRES: header::HeaderName = header::HeaderName::from_static("x-accel-expires");
    let (has_accel_buffering, has_accel_expires) = if response.headers().len() <= 16 {
        let mut hop_mask = 0u16;
        let mut has_trailer = false;
        let mut has_accel_buffering = false;
        let mut has_accel_expires = false;
        let mut conn_count = 0u8;
        let mut conn_simple = true;
        for (name, value) in response.headers().iter() {
            if let Some(idx) = crate::proxy::hop_header_index(name) {
                hop_mask |= 1 << idx;
                if idx == 0 {
                    conn_count = conn_count.saturating_add(1);
                    if conn_count == 1 {
                        let b = value.as_bytes().trim_ascii();
                        conn_simple = b.eq_ignore_ascii_case(b"keep-alive")
                            || b.eq_ignore_ascii_case(b"close");
                    } else {
                        conn_simple = false;
                    }
                } else if idx == 6 {
                    has_trailer = true;
                }
            } else if *name == X_ACCEL_BUFFERING {
                has_accel_buffering = true;
            } else if *name == X_ACCEL_EXPIRES {
                has_accel_expires = true;
            }
        }
        let trailers = if has_trailer {
            response
                .headers()
                .get_all(header::TRAILER)
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        if hop_mask == 1 && conn_count == 1 && conn_simple {
            response.headers_mut().remove(header::CONNECTION);
        } else if hop_mask != 0 {
            crate::proxy::strip_hop_headers_mask(response.headers_mut(), hop_mask);
        }
        for trailer in trailers {
            response.headers_mut().append(header::TRAILER, trailer);
        }
        (has_accel_buffering, has_accel_expires)
    } else {
        let trailers = if response.headers().contains_key(header::TRAILER) {
            response
                .headers()
                .get_all(header::TRAILER)
                .iter()
                .cloned()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        strip_hop_headers(response.headers_mut());
        for trailer in trailers {
            response.headers_mut().append(header::TRAILER, trailer);
        }
        (
            response.headers().contains_key("x-accel-buffering"),
            response.headers().contains_key("x-accel-expires"),
        )
    };
    let settings = &guard.route().settings;
    if settings.proxy.buffering || has_accel_buffering || has_accel_expires {
        super::buffering::try_coalesce_sync(
            response,
            &settings.proxy,
            settings.read_timeout,
            has_accel_buffering,
            has_accel_expires,
        )
        .map_err(|e| upstream_error(e.as_ref(), FailurePhase::Response))
    } else {
        Ok(Ok(response))
    }
}

#[inline]
fn check_max_body(request: &Request<Payload>, max_body: u64) -> crate::error::Result<()> {
    if max_body > 0
        && request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n > max_body)
    {
        return Err(error(413, "request body too large"));
    }
    Ok(())
}

#[inline]
fn set_header_if_changed(
    headers: &mut http::HeaderMap,
    name: &header::HeaderName,
    value: &http::HeaderValue,
) {
    match headers.entry(name) {
        http::header::Entry::Occupied(mut entry) => {
            let mut iter = entry.iter();
            if iter.next() == Some(value) && iter.next().is_none() {
                return;
            }
            entry.insert(value.clone());
        }
        http::header::Entry::Vacant(entry) => {
            entry.insert(value.clone());
        }
    }
}
