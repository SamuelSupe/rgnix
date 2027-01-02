mod dispatch;
mod inspect;
#[cfg(test)]
mod tests;
mod upstream;

use super::{
    Listener,
    body::{Counters, Payload, RequestGuard, ResponseBody},
    io::Connection,
    responses::{self, reply},
};
use crate::proxy::{Proxy, error};
use bytes::Bytes;
use http::header;
use http_body_util::Full;
use hyper::{Request, Response, body::Body};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

#[inline]
pub(crate) fn normalize_http01_host(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('[') {
        return None;
    }
    let host = match raw.rsplit_once(':') {
        Some((h, p))
            if !h.contains(':')
                && (1..=5).contains(&p.len())
                && !p.starts_with('0')
                && p.parse::<u16>().is_ok() =>
        {
            h
        }
        Some(_) => return None,
        None => raw,
    };
    let host = host.trim_end_matches('.');
    (!host.is_empty() && crate::cors::is_dns_host(host)).then_some(host)
}

#[inline]
fn acme_http01_response(
    listener: &Listener,
    request: &Request<Payload>,
    connection: &Arc<Connection>,
) -> Option<Response<ResponseBody>> {
    if connection.tls || request.method() != http::Method::GET {
        return None;
    }
    let acme = listener
        .shared
        .acme
        .as_ref()
        .filter(|a| a.has_active_http01())?;
    let tok = request
        .uri()
        .path()
        .strip_prefix(crate::acme::HTTP01_PREFIX)?;
    let raw_host = crate::cors::single_header(request.headers(), &header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            request
                .headers()
                .get_all(header::HOST)
                .iter()
                .next()
                .is_none()
                .then(|| request.uri().authority().map(http::uri::Authority::as_str))
                .flatten()
        })?;
    let host = normalize_http01_host(raw_host)?;
    let ka = acme.lookup_http01_for_host(tok, Some(host))?;
    http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(ResponseBody::untracked(
            Payload::Full(Full::new(Bytes::from(ka))),
            connection.clone(),
        ))
        .ok()
}

pub(crate) fn serve_h1(
    listener: &Arc<Listener>,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: &Arc<Connection>,
) -> super::plain::PlainFuture {
    if listener.shared.publication_failed() {
        return super::plain::PlainFuture::ready(publication_pending(connection.clone()));
    }
    if let Some(lease) = &connection.admission {
        lease.established();
    }
    if let Some(resp) = acme_http01_response(listener, &request, connection) {
        return super::plain::PlainFuture::ready(resp);
    }
    if matches!(
        request.version(),
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        connection.request_active.store(true, Ordering::Relaxed);
    }
    if let Some(selected) = super::plain::select(listener, &request, peer, connection)
        && let Some(permit_shard) = listener
            .shared
            .requests
            .try_acquire_worker_shard(listener.worker)
    {
        return super::plain::serve_h1(listener, request, peer, connection, selected, permit_shard);
    }
    super::plain::PlainFuture::from_slow(serve_full_owned(
        listener.clone(),
        request,
        peer,
        connection.clone(),
    ))
}

#[cold]
#[inline(never)]
fn serve_full_owned(
    listener: Arc<Listener>,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<ResponseBody>, Infallible>> + Send>,
> {
    Box::pin(async move { serve_full(&listener, request, peer, connection, None, None).await })
}

pub(crate) async fn serve(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
) -> Result<Response<ResponseBody>, Infallible> {
    if listener.shared.publication_failed() {
        return Ok(publication_pending(connection));
    }
    if let Some(resp) = acme_http01_response(listener, &request, &connection) {
        return Ok(resp);
    }
    if matches!(
        request.version(),
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        connection.request_active.store(true, Ordering::Relaxed);
    }
    if let Some(selected) = super::plain::select(listener, &request, peer, &connection)
        && let Some(permit_shard) = listener
            .shared
            .requests
            .try_acquire_worker_shard(listener.worker)
    {
        return Ok(super::plain::serve(
            listener,
            request,
            peer,
            connection,
            selected,
            permit_shard,
        )
        .await);
    }
    serve_full(listener, request, peer, connection, None, None).await
}

pub(super) async fn serve_upgrade(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
    started: Instant,
    snapshot: Arc<crate::model::RuntimeSnapshot>,
) -> Result<Response<ResponseBody>, Infallible> {
    if listener.shared.publication_failed() {
        return Ok(publication_pending(connection));
    }
    serve_full(
        listener,
        request,
        peer,
        connection,
        Some(started),
        Some(snapshot),
    )
    .await
}

#[inline]
pub(super) fn ensure_h1_get_head_chunked<B: Body>(request: &mut Request<B>) {
    // RFC 9112 §6.3: When forwarding a GET/HEAD request with an unknown-length body or
    // trailers over HTTP/1.1 without Content-Length, explicitly set Transfer-Encoding: chunked
    // so hyper's H1 client encoder does not silently drop the body/trailers.
    if matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        && (!request.body().is_end_stream() || request.headers().contains_key(header::TRAILER))
        && !request.headers().contains_key(header::CONTENT_LENGTH)
        && !request.headers().contains_key(header::TRANSFER_ENCODING)
    {
        request.headers_mut().insert(
            header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
    }
}

#[inline]
fn route_rw_timeouts(guard: &RequestGuard) -> (Duration, Duration) {
    guard
        .ctx
        .route
        .as_ref()
        .map_or((Duration::from_secs(60), Duration::from_secs(60)), |r| {
            (r.settings.client_body_timeout, r.settings.send_timeout)
        })
}

#[cold]
fn publication_pending(connection: Arc<Connection>) -> Response<ResponseBody> {
    failure_response(&error(503, "configuration publication pending"))
        .map(|body| ResponseBody::untracked(body, connection))
}

#[cold]
#[inline(never)]
fn serve_full<'a>(
    listener: &'a Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
    started_override: Option<Instant>,
    snapshot_override: Option<Arc<crate::model::RuntimeSnapshot>>,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response<ResponseBody>, Infallible>> + Send + 'a>,
> {
    Box::pin(async move {
        #[cfg(feature = "http3")]
        let advertise_h3 = connection.tls
            && (request.method() != http::Method::CONNECT
                || request.extensions().get::<hyper::ext::Protocol>().is_some());
        #[cfg(feature = "http3")]
        let public_port = if advertise_h3 {
            request
                .uri()
                .authority()
                .and_then(|a| a.port_u16())
                .or_else(|| {
                    request
                        .headers()
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<http::uri::Authority>().ok())
                        .and_then(|a| a.port_u16())
                })
                .unwrap_or(443)
        } else {
            443
        };
        let proxy = Proxy {
            shared: listener.shared.clone(),
            listener: listener.address,
            tls: connection.tls,
        };
        if matches!(
            request.version(),
            http::Version::HTTP_2 | http::Version::HTTP_3
        ) {
            connection.start_stream();
        }
        let mut guard = Box::new(RequestGuard {
            ctx: proxy.new_ctx(),
            proxy,
            finished: false,
            counts: Arc::new(Counters::default()),
            version: request.version(),
            error: None,
            keepalive: Duration::from_secs(60),
            io_failure: connection.failure.clone(),
            connection: Arc::downgrade(&connection),
            deadline: None,
            error_deadline: None,
            h2_deadline: None,
            upgrade: None,
        });
        let ctx = &mut guard.ctx;
        if let Some(started) = started_override {
            ctx.started = started;
        }
        ctx.snapshot =
            Some(snapshot_override.unwrap_or_else(|| listener.shared.worker_snapshot().0.clone()));
        ctx.tls_protocol = connection.tls_protocol;
        ctx.tls_cipher = connection.tls_cipher;
        ctx.tls_group = connection.tls_group;
        ctx.trace = crate::otlp::trace::Trace::new(
            request.headers(),
            listener.shared.telemetry.trace_ratio,
        )
        .map(Box::new);
        ctx.original_uri = request
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .into();
        ctx.request.method = request.method().to_string();
        ctx.request.remote_addr = peer.ip().to_string();
        ctx.original_peer = ctx.request.remote_addr.clone();
        let result = upstream::forward(listener, request, peer, &mut guard, &connection).await;
        let mut response = match result {
            Ok(response) => response,
            Err(failure) => {
                let response = failure_response(&failure);
                guard.error = Some(failure);
                response
            }
        };
        if guard.ctx.request.method == "CONNECT"
            && response.status().is_success()
            && guard.upgrade.is_none()
        {
            guard.error = Some(error(502, "upstream did not establish a CONNECT tunnel"));
            response = reply(
                502,
                "upstream did not establish a CONNECT tunnel".into(),
                None,
            );
        }
        if let Some(route) = &guard.ctx.route {
            guard.keepalive = route.settings.keepalive;
        }
        if let Err(failure) = responses::prepare(&guard.proxy, &mut guard.ctx, &mut response) {
            guard.error = Some(failure);
            response = reply(500, String::new(), None);
            let _ = responses::prepare(&guard.proxy, &mut guard.ctx, &mut response);
        }
        #[cfg(feature = "http3")]
        if advertise_h3
            && connection.tls
            && guard.ctx.snapshot.as_ref().is_some_and(|s| {
                s.hyper.as_ref().is_some_and(|p| {
                    p.quic.contains_key(&listener.address)
                        && (p.http3_all
                            || guard.ctx.route.as_ref().is_some_and(|r| r.settings.http3))
                })
            })
            && !response.headers().contains_key("alt-svc")
        {
            static H3_ALT_SVC_MA: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
            static H3_ALT_SVC_PORTS: std::sync::OnceLock<(
                Option<u16>,
                std::collections::BTreeMap<u16, u16>,
            )> = std::sync::OnceLock::new();
            let ma = *H3_ALT_SVC_MA.get_or_init(|| {
                crate::runtime::env_parse_clamped("RGNIX_H3_ALT_SVC_MAX_AGE_SECS", 60u64, 0, 86_400)
            });
            if ma > 0 {
                let (global_port, per_listener) = H3_ALT_SVC_PORTS.get_or_init(|| {
                    let mut global = None;
                    let mut map = std::collections::BTreeMap::new();
                    if let Ok(raw) = std::env::var("RGNIX_H3_ALT_SVC_PORT") {
                        for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            if let Some((local_s, pub_s)) = entry.split_once('=') {
                                if let (Ok(lp), Ok(pp)) =
                                    (local_s.trim().parse::<u16>(), pub_s.trim().parse::<u16>())
                                    && lp > 0
                                    && pp > 0
                                {
                                    map.insert(lp, pp);
                                }
                            } else if let Ok(pp) = entry.parse::<u16>()
                                && pp > 0
                            {
                                global = Some(pp);
                            }
                        }
                    }
                    (global, map)
                });
                let advertised_port = per_listener
                    .get(&listener.address.port())
                    .copied()
                    .or(*global_port)
                    .unwrap_or(public_port);
                let alt_svc = if advertised_port == 443 && ma == 60 {
                    http::HeaderValue::from_static("h3=\":443\"; ma=60")
                } else {
                    format!("h3=\":{advertised_port}\"; ma={ma}")
                        .parse()
                        .unwrap()
                };
                response.headers_mut().insert("alt-svc", alt_svc);
            }
        }
        guard.ctx.status = response.status().as_u16();
        if guard.ctx.request.method == "CONNECT"
            && guard.upgrade.is_some()
            && response.status().is_success()
        {
            response.headers_mut().remove(header::CONTENT_LENGTH);
            response.headers_mut().remove(header::TRANSFER_ENCODING);
        }
        if let Some(status) = response.headers().get("grpc-status") {
            guard.ctx.grpc_status = Some(grpc_status(status));
        }
        if guard.error.is_some()
            && guard
                .response_deadline()
                .is_some_and(|at| at <= Instant::now())
        {
            // An expired operation still owes the client its error response. Bound
            // that delivery by send_timeout instead of reusing the expired clock.
            guard.error_deadline = Instant::now().checked_add(route_rw_timeouts(&guard).1);
        }
        if guard.ctx.request.method == "HEAD" || [204, 304].contains(&guard.ctx.status) {
            *response.body_mut() = Payload::Full(Full::new(Bytes::new()));
        }
        if guard.ctx.status == 204 {
            response.headers_mut().remove(header::CONTENT_LENGTH);
            response.headers_mut().remove(header::TRANSFER_ENCODING);
        }
        if matches!(
            guard.version,
            http::Version::HTTP_10 | http::Version::HTTP_11
        ) && response.status() != http::StatusCode::SWITCHING_PROTOCOLS
            && (guard.error.is_some()
                || listener.shared.telemetry.draining.get() != 0
                || guard.keepalive.is_zero())
        {
            response
                .headers_mut()
                .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
        }
        let upgrade = (response.status() == http::StatusCode::SWITCHING_PROTOCOLS
            || response.status().is_success())
        .then(|| guard.upgrade.take())
        .flatten();
        if guard.version == http::Version::HTTP_2 {
            if upgrade.is_none()
                && let Some(at) = guard.response_deadline()
            {
                let deadline = hyper::ext::H2Deadline::new(at);
                response.extensions_mut().insert(deadline.clone());
                guard.h2_deadline = Some(deadline);
            }
            let (read, write) = route_rw_timeouts(&guard);
            response
                .extensions_mut()
                .insert(hyper::ext::H2Timeouts { read, write });
        }
        #[allow(unused_mut)]
        let (mut parts, body) = response.into_parts();
        #[cfg(target_os = "linux")]
        if let Payload::SendFile(file) = &body {
            parts.extensions.insert(file.clone());
        }
        if let Some(tunnel) = upgrade {
            #[cfg(feature = "http3")]
            if matches!(&tunnel.downstream, super::tunnel::Downstream::H3(_)) {
                let settings = &guard.ctx.route.as_ref().unwrap().settings;
                parts.extensions.insert(super::tunnel::H3Accepted {
                    read: settings.client_body_timeout,
                    write: settings.send_timeout,
                });
            }
            let state = connection.clone();
            state.set_tunnel(tokio::spawn(super::tunnel::run(tunnel, guard)));
            return Ok(Response::from_parts(
                parts,
                ResponseBody::untracked(body, connection),
            ));
        }
        Ok(Response::from_parts(
            parts,
            ResponseBody::new(body, guard, connection),
        ))
    })
}

pub(crate) fn grpc_status(value: &http::HeaderValue) -> u16 {
    value
        .to_str()
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|v| *v <= 16)
        .unwrap_or(2)
}

pub(super) use crate::proxy::strip_hop_headers;

pub(crate) fn failure_response(failure: &crate::error::Error) -> Response<Payload> {
    let status = match failure.etype() {
        crate::error::ErrorType::HTTPStatus(status) => *status,
        crate::error::ErrorType::Custom("UpstreamTimedout")
        | crate::error::ErrorType::ConnectTimedout
        | crate::error::ErrorType::ReadTimedout
        | crate::error::ErrorType::WriteTimedout => 504,
        _ => 502,
    };
    let mut response = reply(status, String::new(), None);
    for (name, value) in failure.headers() {
        if let (Ok(hname), Ok(hval)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_str(value),
        ) {
            response.headers_mut().insert(hname, hval);
        }
    }
    if status == 401 && !response.headers().contains_key(header::WWW_AUTHENTICATE) {
        static AUTH_SCHEME: std::sync::OnceLock<Option<http::HeaderValue>> =
            std::sync::OnceLock::new();
        if let Some(val) = AUTH_SCHEME.get_or_init(|| {
            let raw =
                std::env::var("RGNIX_AUTH_CHALLENGE_SCHEME").unwrap_or_else(|_| "Bearer".into());
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                http::HeaderValue::from_str(trimmed).ok()
            }
        }) {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, val.clone());
        }
    }
    if (status == 429 || status == 503) && !response.headers().contains_key(header::RETRY_AFTER) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, http::HeaderValue::from_static("1"));
    }
    response
}

pub(super) enum FailurePhase {
    Connect,
    Request,
    Response,
}

pub(super) fn upstream_error(
    error: &(dyn std::error::Error + 'static),
    phase: FailurePhase,
) -> Box<crate::error::Error> {
    let mut source = Some(error);
    let mut timeout = false;
    while let Some(error) = source {
        timeout |= error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut);
        source = error.source();
    }
    let kind = match (phase, timeout) {
        (FailurePhase::Connect, true) => crate::error::ErrorType::ConnectTimedout,
        (FailurePhase::Connect, false) => crate::error::ErrorType::ConnectError,
        (FailurePhase::Response, true) => crate::error::ErrorType::ReadTimedout,
        // Hyper's request future covers both upload and response headers; do not mislabel writes as reads.
        (FailurePhase::Request, true) => crate::error::ErrorType::Custom("UpstreamTimedout"),
        _ => crate::error::ErrorType::ReadError,
    };
    crate::error::Error::explain(kind, error.to_string()).into_up()
}
