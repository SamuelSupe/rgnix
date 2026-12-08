use super::{
    Listener,
    body::{Counters, Payload, RequestBody, RequestGuard, ResponseBody},
    io::Connection,
    responses::{self, reply},
};
use crate::{
    model::{Action, PathMatch},
    proxy::{Proxy, error, normalized_path, planning, policy::Dispatch, request_host_parts},
    script,
};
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
    if matches!(
        request.version(),
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        connection.request_active.store(true, Ordering::Relaxed);
    }
    if let Some(selected) = super::plain::select(listener, &request, connection.tls)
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
    Box::pin(async move { serve_full(&listener, request, peer, connection).await })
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
    if matches!(
        request.version(),
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        connection.request_active.store(true, Ordering::Relaxed);
    }
    if let Some(selected) = super::plain::select(listener, &request, connection.tls)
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
    serve_full(listener, request, peer, connection).await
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
        ctx.snapshot = Some(listener.shared.snapshot.load_full());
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
        let result = forward(listener, request, peer, &mut guard, &connection).await;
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
                s.hyper
                    .as_ref()
                    .is_some_and(|p| p.quic.contains_key(&listener.address))
            })
            && !response.headers().contains_key("alt-svc")
        {
            response.headers_mut().insert(
                "alt-svc",
                format!("h3=\":{public_port}\"; ma=60").parse().unwrap(),
            );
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
            let timeout = guard
                .ctx
                .route
                .as_ref()
                .map_or(Duration::from_secs(60), |r| r.settings.send_timeout);
            guard.error_deadline = Instant::now().checked_add(timeout);
        }
        if guard.ctx.request.method == "HEAD" || [204, 304].contains(&guard.ctx.status) {
            *response.body_mut() = Payload::Full(Full::new(Bytes::new()));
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
            response.extensions_mut().insert(hyper::ext::H2Timeouts {
                read: guard
                    .ctx
                    .route
                    .as_ref()
                    .map_or(Duration::from_secs(60), |r| r.settings.client_body_timeout),
                write: guard
                    .ctx
                    .route
                    .as_ref()
                    .map_or(Duration::from_secs(60), |r| r.settings.send_timeout),
            });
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

async fn forward(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    guard: &mut RequestGuard,
    connection: &Connection,
) -> crate::error::Result<Response<Payload>> {
    let ctx = &mut guard.ctx;
    ctx.request_permit = Some(
        listener
            .shared
            .requests
            .clone()
            .try_acquire_worker(listener.worker)
            .map_err(|_| {
                listener
                    .shared
                    .telemetry
                    .rejected
                    .with_label_values(&["inflight"])
                    .inc();
                error(503, "in-flight request budget exhausted")
            })?,
    );
    crate::proxy::validate_connection_header(request.headers())?;
    ctx.request.host =
        request_host_parts(request.headers(), request.uri(), request.version())?.into_owned();
    ctx.request.path = if request.method() == http::Method::CONNECT
        && request.extensions().get::<hyper::ext::Protocol>().is_none()
    {
        let authority = request
            .uri()
            .authority()
            .ok_or_else(|| error(400, "CONNECT requires an authority"))?;
        if authority.port_u16().is_none() {
            return Err(error(400, "CONNECT requires a numeric port"));
        }
        "/".into()
    } else {
        normalized_path(request.uri().path()).map_err(|e| error(400, e.to_string()))?
    };
    ctx.request.query = request.uri().query().unwrap_or("").into();
    let snapshot = ctx.snapshot.as_ref().unwrap();
    if snapshot.gateway.is_some() {
        ctx.request.headers = script::RequestHeaders::from_gateway(request.headers());
    }
    ctx.server_name = snapshot
        .hostless_server_name(listener.address)
        .unwrap_or_default()
        .into();
    let resolved = snapshot
        .resolve_with_rewrites(listener.address, &mut ctx.request, &mut ctx.edits)
        .map_err(|e| error(500, e.to_string()))?;
    let mut route = match resolved {
        crate::model::ResolvedRoute::NotFound => {
            ctx.request.headers = script::RequestHeaders::from_http(request.headers());
            return Ok(reply(404, "not found\n".into(), None));
        }
        crate::model::ResolvedRoute::Redirect {
            status,
            location,
            route,
        } => {
            ctx.request.headers = script::RequestHeaders::from_http(request.headers());
            ctx.route = route;
            return Ok(reply(status, String::new(), Some(location)));
        }
        crate::model::ResolvedRoute::Matched(route) => route,
    };
    let mut redirect = false;
    if snapshot.hyper.as_ref().is_some_and(|p| p.slash_redirects)
        && ctx.edits.path.is_none()
        && !ctx.request.path.ends_with('/')
        && !matches!(route.matcher, PathMatch::Exact(_))
        && !route.matcher.is_regex()
    {
        let slash = format!("{}/", ctx.request.path);
        if let Some(other) = snapshot.route(listener.address, &ctx.request.host, &slash)
            && matches!(&other.matcher, PathMatch::NginxPrefix(p) if p == &slash)
            && matches!(other.action, Action::Proxy { .. })
        {
            route = other;
            redirect = true;
        }
    }
    let prepared = snapshot
        .hyper
        .as_ref()
        .unwrap()
        .route(listener.address, &route);
    if snapshot.gateway.is_none() {
        ctx.request.headers = match &prepared.original_headers {
            Some(names) => script::RequestHeaders::from_selected(request.headers(), names),
            None => script::RequestHeaders::from_http(request.headers()),
        };
    }
    guard.deadline = route
        .settings
        .gateway
        .as_ref()
        .and_then(|p| p.timeouts.request)
        .and_then(|timeout| ctx.started.checked_add(timeout));
    ctx.route = Some(route);
    if !matches!(
        request.version(),
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) {
        let settings = &ctx.route.as_ref().unwrap().settings;
        connection.read_timeout_ms.store(
            settings
                .client_body_timeout
                .as_millis()
                .min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        connection.write_timeout_ms.store(
            settings.send_timeout.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    let deadline = guard.deadline;
    let future = route_request(listener, request, peer, guard, connection, redirect);
    match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline.into(), future)
            .await
            .map_err(|_| error(504, "request deadline exceeded"))?,
        None => future.await,
    }
}

async fn route_request(
    listener: &Listener,
    mut request: Request<Payload>,
    peer: SocketAddr,
    guard: &mut RequestGuard,
    connection: &Connection,
    redirect: bool,
) -> crate::error::Result<Response<Payload>> {
    let ctx = &mut guard.ctx;
    let snapshot = ctx.snapshot.as_ref().unwrap().clone();
    let route = ctx.route.as_ref().unwrap().clone();
    let settings = &route.settings;
    let prepared = snapshot
        .hyper
        .as_ref()
        .unwrap()
        .route(listener.address, &route);
    let client = settings.identity.resolve(
        peer.ip(),
        request.headers(),
        connection.proxy_address.map(|a| a.ip()),
    );
    ctx.request.remote_addr = client.to_string();
    ctx.scheme = settings
        .identity
        .scheme(peer.ip(), request.headers(), connection.tls)
        .into();
    if !settings.identity.allows(client) {
        return Err(error(403, "client address denied"));
    }
    if ctx.scheme != "https"
        && let Some(port) = settings.https_redirect_port
    {
        return Ok(reply(
            308,
            String::new(),
            Some(crate::proxy::https_redirect(
                &ctx.request.host,
                &ctx.original_uri,
                port,
            )),
        ));
    }
    let certificate = connection
        .client_certificate
        .as_ref()
        .and_then(|c| c.downcast_ref());
    guard
        .proxy
        .authorize(request.headers(), certificate, ctx)
        .await?;
    if redirect {
        let query = if ctx.request.query.is_empty() {
            String::new()
        } else {
            format!("?{}", ctx.request.query)
        };
        return Ok(reply(
            301,
            String::new(),
            Some(format!(
                "{}{query}",
                crate::proxy::encode_path(route.matcher.path())
            )),
        ));
    }
    if settings.max_body > 0
        && request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n > settings.max_body)
    {
        return Err(error(413, "request body too large"));
    }
    let extended = request
        .extensions()
        .get::<hyper::ext::Protocol>()
        .map(|p| p.as_str().to_owned());
    if request.version() == http::Version::HTTP_3
        && request.method() == http::Method::CONNECT
        && request.headers().contains_key(header::CONTENT_LENGTH)
    {
        return Err(error(400, "CONNECT must not carry Content-Length"));
    }
    if extended.as_deref().is_some_and(|p| p != "websocket") {
        return Err(error(501, "unsupported CONNECT protocol"));
    }
    let raw_connect = request.method() == http::Method::CONNECT && extended.is_none();
    if raw_connect && !settings.connect_tunnel {
        return Err(error(405, "CONNECT is disabled for this route"));
    }
    if raw_connect && settings.body_policy.inspection != crate::body::Inspection::Off {
        return Err(error(400, "CONNECT has no inspectable HTTP request body"));
    }
    let websocket = extended.is_some()
        || request
            .headers()
            .get(header::UPGRADE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"));
    if request.headers().contains_key(header::UPGRADE) && !websocket {
        return Err(error(501, "unsupported upgrade protocol"));
    }
    let valid_websocket = !websocket
        || (extended.is_some()
            && request.method() == http::Method::CONNECT
            && matches!(
                request.version(),
                http::Version::HTTP_2 | http::Version::HTTP_3
            ))
        || !(request.method() != http::Method::GET
            || request.version() != http::Version::HTTP_11
            || !request
                .headers()
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade")));
    let downstream_upgrade = if websocket || raw_connect {
        Some(super::tunnel::downstream(&mut request)?)
    } else {
        None
    };
    let te_trailers = request
        .headers()
        .get(header::TE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    let mut trailer = request.headers().get(header::TRAILER).cloned();
    let mut request = request.map(|body| {
        RequestBody::new(
            body,
            guard.counts.clone(),
            settings.max_body,
            settings.client_body_timeout,
        )
    });
    if websocket && !request.body().is_end_stream() {
        request.body_mut().reject_upgrade_body().await?;
    }
    if !valid_websocket {
        return Err(error(400, "invalid WebSocket upgrade"));
    }
    ctx.rollout_stage = route.rollout.as_ref().map_or(0, |r| r.stage());
    if route.script.is_some() {
        guard.proxy.acquire_plugin(ctx)?;
        let started = Instant::now();
        let inspected = request.body_mut().inspect(settings.body_policy).await;
        guard.proxy.observe_inspection(ctx, started, &inspected);
        if let Some(plugin_reply) = guard.proxy.request_plugin(ctx, inspected?)? {
            return Ok(responses::reply_structured(plugin_reply));
        }
        if settings.body_policy.inspection != crate::body::Inspection::Off {
            request.headers_mut().remove(header::EXPECT);
        }
    }
    let sendfile = cfg!(target_os = "linux")
        && guard.version == http::Version::HTTP_11
        && !connection.tls
        && settings.compression.gzip == 0
        && settings.compression.brotli == 0;
    match guard.proxy.dispatch(ctx)? {
        Dispatch::Reply(status, body, location) => return Ok(reply(status, body, location)),
        Dispatch::Static(route) => {
            return responses::file(ctx, route, sendfile).await;
        }
        Dispatch::Proxy => {}
    }
    let name = ctx.backend.as_ref().unwrap().clone();
    let selected = prepared
        .targets
        .get(&name)
        .ok_or_else(|| error(503, "backend unavailable"))?;
    request.headers_mut().remove(header::EXPECT);
    let buffered = settings.proxy_request.buffering
        && !websocket
        && !raw_connect
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"application/grpc"));
    let body = std::mem::replace(request.body_mut(), RequestBody::empty());
    let upload = super::upload::Replay::prepare(
        body,
        buffered,
        &settings.proxy_request,
        guard.counts.clone(),
    )
    .await?;
    if let super::upload::Replay::Buffered(stored) = &upload {
        if let Some(trailers) = &stored.trailers {
            request.headers_mut().remove(header::CONTENT_LENGTH);
            let names = trailers
                .keys()
                .map(|n| n.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if !names.is_empty() {
                trailer = Some(
                    names
                        .parse()
                        .map_err(|_| error(400, "invalid request trailer names"))?,
                );
            }
        } else if stored.length > 0
            || request.headers().contains_key(header::CONTENT_LENGTH)
            || request.headers().contains_key(header::TRANSFER_ENCODING)
        {
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, stored.length.into());
        }
    }
    *request.body_mut() = upload.body();
    let empty_for_cache = if prepared.cache.is_some()
        && !websocket
        && !raw_connect
        && ["GET", "HEAD"].contains(&ctx.request.method.as_str())
    {
        request.body_mut().empty_for_cache().await?
    } else {
        request.body().is_end_stream()
    };
    let cache_sendfile = sendfile;
    let vary_headers = if prepared.cache.is_some()
        && (!ctx.edits.headers.is_empty() || !prepared.request_headers.is_empty())
    {
        let mut effective = request.headers().clone();
        for (name, value) in &prepared.request_headers {
            if let Ok(value) = value.expand(ctx, &selected.backend.backend.host_header) {
                if value.is_empty() {
                    effective.remove(name);
                } else {
                    effective.insert(name.clone(), value);
                }
            }
        }
        crate::script::apply_header_ops(&mut effective, &ctx.edits.headers);
        std::borrow::Cow::Owned(effective)
    } else {
        std::borrow::Cow::Borrowed(request.headers())
    };
    let mut cache = match super::cache::begin(
        prepared.cache.as_ref(),
        &settings.proxy,
        ctx,
        &selected.backend.backend.host_header,
        request.headers(),
        &vary_headers,
        empty_for_cache,
        websocket || raw_connect,
    )
    .await
    {
        super::cache::Decision::Hit(hit) => {
            return Ok(super::cache::response(hit, ctx, cache_sendfile).await);
        }
        super::cache::Decision::MemoryHit(hit) => {
            return Ok(super::cache::memory_response(hit, &ctx.request.method));
        }
        super::cache::Decision::Forward(session) => session,
    };
    let backend = match guard.proxy.select_endpoint(ctx) {
        Ok(backend) => backend,
        Err(error) => {
            if let Some(session) = cache.as_mut()
                && let Some(response) = session.stale(&settings.proxy, 503, false, true).await
            {
                ctx.cache_status = Some("STALE");
                ctx.cache_origin_failed = true;
                return Ok(super::cache::response(response, ctx, cache_sendfile).await);
            }
            return Err(error);
        }
    };
    let address = ctx.upstream_address.unwrap();
    if raw_connect {
        let authority = request
            .uri()
            .authority()
            .ok_or_else(|| error(400, "CONNECT authority missing"))?;
        let target = authority.host().trim_matches(['[', ']']);
        let public = backend
            .host_header
            .parse::<http::uri::Authority>()
            .map_err(|_| error(503, "invalid configured backend authority"))?;
        let configured = target.eq_ignore_ascii_case(&backend.hostname)
            && authority.port_u16()
                == Some(
                    public
                        .port_u16()
                        .unwrap_or(if backend.tls { 443 } else { 80 }),
                );
        let endpoint =
            target == address.ip().to_string() && authority.port_u16() == Some(address.port());
        if !configured && !endpoint {
            return Err(error(403, "CONNECT target is not the configured backend"));
        }
        let started = Instant::now();
        let upstream = tokio::time::timeout(
            settings.connect_timeout,
            tokio::net::TcpStream::connect(address),
        )
        .await
        .map_err(|_| error(504, "CONNECT upstream timed out"))?
        .map_err(|e| error(502, format!("CONNECT upstream: {e}")))?;
        upstream
            .set_nodelay(true)
            .map_err(|e| error(502, e.to_string()))?;
        listener
            .shared
            .telemetry
            .traffic
            .upstream_connect
            .with_label_values(&[ctx.upstream_label.as_deref().unwrap(), "false"])
            .observe(started.elapsed().as_secs_f64());
        guard.upgrade = Some(super::tunnel::Tunnel {
            downstream: downstream_upgrade.unwrap(),
            upstream: super::tunnel::Peer::Tcp(upstream),
        });
        return Ok(reply(200, String::new(), None));
    }
    if route.script.is_some() || settings.gateway.is_some() || settings.security.external.is_some()
    {
        let (parts, body) = request.into_parts();
        let mut header = parts;
        guard.proxy.upstream_headers(&mut header, ctx)?;
        request = Request::from_parts(header, body);
    } else {
        if ctx.uri.is_some() || ctx.edits.path.is_some() || ctx.edits.query.is_some() {
            let path = planning::outbound_uri(
                &ctx.original_uri,
                &ctx.request,
                &ctx.edits,
                &route.matcher,
                ctx.uri.as_deref(),
            );
            *request.uri_mut() = path
                .parse()
                .map_err(|_| error(500, "invalid upstream path"))?;
        }
        strip_hop_headers(request.headers_mut());
        request
            .headers_mut()
            .insert(header::HOST, selected.backend.host.clone());
        for (name, value) in &prepared.request_headers {
            let value = value.expand(ctx, &backend.host_header)?;
            if value.is_empty() {
                request.headers_mut().remove(name);
            } else {
                request.headers_mut().insert(name.clone(), value);
            }
        }
        if let Some(trace) = &ctx.trace
            && trace.enabled
            && let Some(span) = &trace.upstream
        {
            span.inject(request.headers_mut());
        }
    }
    let path = request
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| http::uri::PathAndQuery::from_static("/"));
    *request.uri_mut() = http::Uri::builder()
        .scheme(if backend.tls {
            http::uri::Scheme::HTTPS
        } else {
            http::uri::Scheme::HTTP
        })
        .authority(
            selected
                .backend
                .authority(address)
                .map_err(|_| error(500, "invalid upstream authority"))?,
        )
        .path_and_query(path)
        .build()
        .map_err(|_| error(500, "invalid upstream URI"))?;
    let transport = if settings.gateway.is_some() {
        &backend.profile
    } else {
        &settings.upstream
    };
    *request.version_mut() = if transport.protocol == crate::upstream::Protocol::Http2 {
        http::Version::HTTP_2
    } else {
        http::Version::HTTP_11
    };
    if te_trailers {
        request
            .headers_mut()
            .insert(header::TE, http::HeaderValue::from_static("trailers"));
    }
    if let Some(trailer) = trailer {
        request.headers_mut().insert(header::TRAILER, trailer);
    }
    let handshake = if websocket {
        Some(super::websocket::Handshake::prepare(
            &mut request,
            extended.is_some(),
            &transport.protocol,
        )?)
    } else {
        None
    };
    if settings
        .gateway
        .as_ref()
        .is_some_and(|p| p.mirror.is_some())
        || route
            .rollout
            .as_ref()
            .is_some_and(|p| p.policy.mirror.is_some())
    {
        let empty = request.body().is_end_stream();
        let (parts, mut body) = request.into_parts();
        let header = parts;
        guard
            .proxy
            .prepare_mirror_headers(&header, ctx, websocket, empty);
        body.set_mirror(ctx.mirror.take());
        request = Request::from_parts(header, body);
    }
    #[cfg(feature = "http3")]
    let deadline = guard.response_deadline().map(super::h3::ResponseDeadline);
    let informational_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if let Some(sender) = request
        .extensions_mut()
        .remove::<hyper::ext::SendInformational>()
        .or_else(|| connection.informational_async())
    {
        let timeouts = hyper::ext::H2Timeouts {
            read: settings.client_body_timeout,
            write: settings.send_timeout,
        };
        let sent = informational_sent.clone();
        hyper::ext::on_informational(&mut request, move |response| {
            if response.status() != http::StatusCode::CONTINUE {
                sent.store(true, Ordering::Relaxed);
            }
            let mut interim = Response::new(());
            *interim.status_mut() = response.status();
            *interim.headers_mut() = response.headers().clone();
            strip_hop_headers(interim.headers_mut());
            interim.extensions_mut().insert(timeouts);
            #[cfg(feature = "http3")]
            if let Some(deadline) = deadline {
                interim.extensions_mut().insert(deadline);
            }
            let _ = sender.try_send(interim);
        });
    }
    if transport.protocol != crate::upstream::Protocol::Http1 {
        if let Some(host) = request.headers().get(header::HOST) {
            let authority = host
                .to_str()
                .ok()
                .and_then(|h| h.parse().ok())
                .ok_or_else(|| error(502, "invalid upstream HTTP/2 authority"))?;
            request
                .extensions_mut()
                .insert(hyper_util::client::legacy::RequestAuthority(authority));
        }
        request.extensions_mut().insert(hyper::ext::H2Timeouts {
            read: settings.read_timeout,
            write: settings.write_timeout,
        });
    }
    let result = super::retry::send(
        request,
        &upload,
        selected,
        listener,
        guard,
        informational_sent,
    )
    .await;
    let operation_expired = guard
        .response_deadline()
        .is_some_and(|at| Instant::now() >= at);
    let ctx = &mut guard.ctx;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => {
            if operation_expired {
                return Err(error);
            }
            let timeout = matches!(
                error.etype(),
                crate::error::ErrorType::HTTPStatus(504)
                    | crate::error::ErrorType::Custom("UpstreamTimedout")
                    | crate::error::ErrorType::ConnectTimedout
                    | crate::error::ErrorType::ReadTimedout
                    | crate::error::ErrorType::WriteTimedout
            );
            if let Some(session) = cache.as_mut()
                && let Some(response) = session
                    .stale(
                        &settings.proxy,
                        if timeout { 504 } else { 502 },
                        timeout,
                        true,
                    )
                    .await
            {
                ctx.cache_status = Some("STALE");
                ctx.cache_error = Some(error);
                return Ok(super::cache::response(response, ctx, cache_sendfile).await);
            }
            return Err(error);
        }
    };
    if let Some(span) = ctx.trace.as_mut().and_then(|t| t.upstream.as_mut()) {
        span.status = Some(response.status().as_u16());
    }
    listener
        .shared
        .telemetry
        .traffic
        .upstream_headers
        .observe_with_label_values(
            &[ctx.upstream_label.as_deref().unwrap()],
            ctx.upstream_started.unwrap().elapsed().as_secs_f64(),
        );
    if let Some(session) = cache.as_mut()
        && let Some(stale) = session
            .stale(&settings.proxy, response.status().as_u16(), false, false)
            .await
    {
        ctx.cache_status = Some("STALE");
        ctx.cache_origin_failed = response.status().is_server_error();
        return Ok(super::cache::response(stale, ctx, cache_sendfile).await);
    }
    let upstream_websocket = match &handshake {
        Some(handshake) => handshake.accept(&mut response)?,
        None => false,
    };
    if upstream_websocket {
        guard.upgrade = Some(super::tunnel::Tunnel {
            downstream: downstream_upgrade
                .ok_or_else(|| error(502, "unsolicited upstream upgrade"))?,
            upstream: super::tunnel::Peer::Upgrade(hyper::upgrade::on(&mut response)),
        });
    } else {
        if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            return Err(error(502, "unsolicited upstream upgrade"));
        }
        let trailers = response
            .headers()
            .get_all(header::TRAILER)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        strip_hop_headers(response.headers_mut());
        for trailer in trailers {
            response.headers_mut().append(header::TRAILER, trailer);
        }
    }
    let response = response.map(Payload::Incoming);
    if upstream_websocket {
        return Ok(response);
    }
    let writer = match cache {
        Some(session) => {
            session
                .writer(
                    &settings.proxy,
                    ctx,
                    &backend.host_header,
                    response.status().as_u16(),
                    response.headers(),
                )
                .await
        }
        None => None,
    };
    if response.body().is_end_stream() {
        if let Some(writer) = writer {
            let _ = writer.finish().await;
        }
        return Ok(super::buffering::wrap(
            response,
            &settings.proxy,
            settings.read_timeout,
            guard.response_deadline(),
            None,
        ));
    }
    Ok(super::buffering::wrap(
        response,
        &settings.proxy,
        settings.read_timeout,
        guard.response_deadline(),
        writer,
    ))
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
    if status == 401 {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            http::HeaderValue::from_static("Bearer"),
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn failure_response_propagates_rls_headers_before_default_retry_after() {
        let err = crate::error::Error::explain(
            crate::error::ErrorType::HTTPStatus(429),
            "external rate limit exceeded",
        )
        .with_headers(vec![
            ("x-ratelimit-remaining".into(), "0".into()),
            ("retry-after".into(), "42".into()),
        ]);
        let resp = failure_response(&err);
        assert_eq!(resp.status(), 429);
        assert_eq!(resp.headers().get("x-ratelimit-remaining").unwrap(), "0");
        assert_eq!(resp.headers().get(header::RETRY_AFTER).unwrap(), "42");

        let plain_429 = crate::error::Error::explain(
            crate::error::ErrorType::HTTPStatus(429),
            "local limit exceeded",
        );
        let fallback = failure_response(&plain_429);
        assert_eq!(fallback.headers().get(header::RETRY_AFTER).unwrap(), "1");
    }

    #[tokio::test]
    async fn v2_two_phase_plugin_does_not_exhaust_pool_on_slow_upstream_and_plain_fast_path_works()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use wasm_encoder::{
            CodeSection, CustomSection, DataSection, EntityType, ExportKind, ExportSection,
            Function, FunctionSection, ImportSection, Instruction as I, MemorySection, MemoryType,
            Module as WasmModule, TypeSection, ValType,
        };

        // Build a slow upstream that delays response headers by 150ms across 8 concurrent requests.
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let hold_shared = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let rx = hold_shared.1;
            let _ = hold_rx.await;
            let _ = hold_shared.0.send(true);
            drop(rx);
        });
        let barrier = Arc::new(tokio::sync::Notify::new());
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen_srv = seen.clone();
        let barrier_srv = barrier.clone();
        tokio::spawn(async move {
            let mut held_streams = Vec::new();
            for _ in 0..8 {
                let (mut s, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                held_streams.push(s);
                if seen_srv.fetch_add(1, Ordering::AcqRel) + 1 == 8 {
                    barrier_srv.notify_waiters();
                }
            }
            // Wait until all 8 requests arrived concurrently at the slow upstream before responding.
            tokio::time::sleep(Duration::from_millis(60)).await;
            for mut s in held_streams {
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        });
        let _ = hold_tx.send(());

        // V2 plugin with BOTH on_request (phase_ctx_set("p1"), decide_pass) AND on_response (phase_ctx_get -> resp_edit_header("x-phase", ...)).
        let mut mem = [0u8; 128];
        mem[0..7].copy_from_slice(b"x-phase");
        let imports = [
            (
                "rgnix_v2",
                "phase_ctx_set",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I32],
            ),
            ("rgnix_v2", "decide_pass", vec![], vec![ValType::I32]),
            (
                "rgnix_v2",
                "phase_ctx_get",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I64],
            ),
            (
                "rgnix_v2",
                "resp_edit_header",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ),
        ];
        let mut wm = WasmModule::new();
        let mut ts = TypeSection::new();
        for (_, _, p, r) in &imports {
            ts.ty().function(p.clone(), r.clone());
        }
        ts.ty().function([], [ValType::I32]);
        wm.section(&ts);
        let mut isec = ImportSection::new();
        for (idx, (m, n, _, _)) in imports.iter().enumerate() {
            isec.import(m, n, EntityType::Function(idx as u32));
        }
        wm.section(&isec);
        let mut fsec = FunctionSection::new();
        fsec.function(4);
        fsec.function(4);
        wm.section(&fsec);
        let mut msec = MemorySection::new();
        msec.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        wm.section(&msec);
        let mut esec = ExportSection::new();
        esec.export("memory", ExportKind::Memory, 0);
        esec.export("on_request", ExportKind::Func, 4);
        esec.export("on_response", ExportKind::Func, 5);
        wm.section(&esec);
        let mut csec = CodeSection::new();
        let mut fr = Function::new([]);
        fr.instruction(&I::I32Const(0));
        fr.instruction(&I::I32Const(7));
        fr.instruction(&I::Call(0));
        fr.instruction(&I::Drop);
        fr.instruction(&I::Call(1));
        fr.instruction(&I::End);
        csec.function(&fr);
        let mut fp = Function::new([]);
        fp.instruction(&I::I32Const(64));
        fp.instruction(&I::I32Const(16));
        fp.instruction(&I::Call(2));
        fp.instruction(&I::Drop);
        fp.instruction(&I::I32Const(0));
        fp.instruction(&I::I32Const(7));
        fp.instruction(&I::I32Const(64));
        fp.instruction(&I::I32Const(7));
        fp.instruction(&I::I32Const(0));
        fp.instruction(&I::Call(3));
        fp.instruction(&I::Drop);
        fp.instruction(&I::I32Const(0));
        fp.instruction(&I::End);
        csec.function(&fp);
        wm.section(&csec);
        let mut dsec = DataSection::new();
        dsec.active(
            0,
            &wasm_encoder::ConstExpr::i32_const(0),
            mem.iter().copied(),
        );
        wm.section(&dsec);
        wm.section(&CustomSection {
            name: "rgnix.abi".into(),
            data: b"2".as_slice().into(),
        });

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let backend = Arc::new(crate::model::Backend::new(
            vec![crate::model::Endpoint {
                address: upstream_addr,
                weight: 1,
            }],
            false,
            "127.0.0.1".into(),
            "127.0.0.1".into(),
        ));
        snapshot.backends.insert("slow".into(), backend);
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 2);
        let compiler = shared.compiler.clone();
        let two_phase_script = compiler.from_bytes(&wm.finish(), true).unwrap();

        // Also build a lightweight request-only V2 script to verify plain fast path!
        let mut wm_plain = WasmModule::new();
        let mut ts2 = TypeSection::new();
        ts2.ty().function(
            [
                ValType::I32,
                ValType::I32,
                ValType::I32,
                ValType::I32,
                ValType::I32,
            ],
            [ValType::I32],
        );
        ts2.ty().function([], [ValType::I32]);
        wm_plain.section(&ts2);
        let mut isec2 = ImportSection::new();
        isec2.import("rgnix_v2", "req_edit_header", EntityType::Function(0));
        isec2.import("rgnix_v2", "decide_pass", EntityType::Function(1));
        wm_plain.section(&isec2);
        let mut fsec2 = FunctionSection::new();
        fsec2.function(1);
        wm_plain.section(&fsec2);
        let mut msec2 = MemorySection::new();
        msec2.memory(MemoryType {
            minimum: 1,
            maximum: Some(2),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        wm_plain.section(&msec2);
        let mut esec2 = ExportSection::new();
        esec2.export("memory", ExportKind::Memory, 0);
        esec2.export("on_request", ExportKind::Func, 2);
        wm_plain.section(&esec2);
        let mut csec2 = CodeSection::new();
        let mut fp2 = Function::new([]);
        fp2.instruction(&I::I32Const(0));
        fp2.instruction(&I::I32Const(7));
        fp2.instruction(&I::I32Const(0));
        fp2.instruction(&I::I32Const(7));
        fp2.instruction(&I::I32Const(0));
        fp2.instruction(&I::Call(0));
        fp2.instruction(&I::Drop);
        fp2.instruction(&I::Call(1));
        fp2.instruction(&I::End);
        csec2.function(&fp2);
        wm_plain.section(&csec2);
        let mut dsec2 = DataSection::new();
        dsec2.active(
            0,
            &wasm_encoder::ConstExpr::i32_const(0),
            mem.iter().copied(),
        );
        wm_plain.section(&dsec2);
        wm_plain.section(&CustomSection {
            name: "rgnix.abi".into(),
            data: b"2".as_slice().into(),
        });
        let plain_script = compiler.from_bytes(&wm_plain.finish(), true).unwrap();

        let r_slow = Arc::new(crate::model::Route {
            id: "slow-two-phase".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::NginxPrefix("/slow".into()),
            action: Action::Proxy {
                backend: "slow".into(),
                uri: None,
            },
            settings: crate::model::Settings {
                access_log: None,
                ..Default::default()
            },
            script: Some(two_phase_script),
            plugin_config: None,
            allowed_backends: BTreeMap::from([("slow".into(), "slow".into())]),
        });
        let r_plain = Arc::new(crate::model::Route {
            id: "plain-script".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::NginxPrefix("/fast".into()),
            action: Action::Return {
                status: 200,
                text: "plain-ok".into(),
            },
            settings: crate::model::Settings {
                access_log: None,
                ..Default::default()
            },
            script: Some(plain_script),
            plugin_config: None,
            allowed_backends: Default::default(),
        });
        assert!(
            super::super::plain::Action::prepare(
                &r_plain,
                None,
                &std::collections::HashMap::new(),
                None,
                1,
            )
            .unwrap()
            .is_some(),
            "lightweight rgnix_v2 request-only route must enter plain fast path"
        );
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![r_slow, r_plain],
            rewrites: vec![],
        });
        snapshot.reindex();
        shared.publish(snapshot).unwrap();

        let server_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = server_sock.local_addr().unwrap();
        let listener = Arc::new(crate::proxy::hyper::Listener {
            worker: 0,
            shared: shared.clone(),
            worker_shared: Arc::new(crate::proxy::hyper::WorkerShared {
                shared: shared.clone(),
            }),
            address: listen_addr,
            socket: Arc::new(std::sync::Mutex::new(None)),
            drain_timeout: Duration::from_secs(1),
            config: crate::model::Listener {
                address: listen_addr,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        });
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = server_sock.accept().await else {
                    break;
                };
                let l = listener.clone();
                tokio::spawn(async move {
                    let state = Arc::new(super::super::io::Connection::default());
                    let io = super::super::io::TrackedIo::new(
                        super::super::tls::Stream::Plain(stream),
                        state.clone(),
                        Duration::from_secs(5),
                        false,
                    );
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            serve_h1(
                                &l,
                                req.map(super::super::body::Payload::Incoming),
                                peer,
                                &state,
                            )
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection_with_upgrades(io, svc)
                    .await;
                });
            }
        });

        // 1. Plain fast path request with lightweight rgnix_v2 script returns 200 "plain-ok".
        let mut plain_conn = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        plain_conn
            .write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut plain_resp = String::new();
        plain_conn.read_to_string(&mut plain_resp).await.unwrap();
        assert!(plain_resp.starts_with("HTTP/1.1 200 OK"), "{plain_resp}");
        assert!(plain_resp.ends_with("plain-ok"), "{plain_resp}");

        // 2. 8 concurrent slow-upstream requests with plugins=2 ALL pass without 503 exhaustion and receive phase_ctx header!
        let mut joins = Vec::new();
        for _ in 0..8 {
            joins.push(tokio::spawn(async move {
                let mut c = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
                c.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut out = String::new();
                c.read_to_string(&mut out).await.unwrap();
                out
            }));
        }
        for j in joins {
            let resp = j.await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
            assert!(
                resp.to_ascii_lowercase().contains("x-phase: x-phase"),
                "{resp}"
            );
        }
    }

    async fn spawn_http_mock(
        handler: impl Fn(usize, String) -> String + Send + Sync + 'static,
    ) -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = handler.clone();
                let count = count.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let idx = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let resp = handler(idx, req);
                        if stream.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                        if resp.to_ascii_lowercase().contains("connection: close") {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn start_test_proxy(
        shared: Arc<crate::runtime::Shared>,
        listen_addr: SocketAddr,
    ) -> (SocketAddr, Arc<Listener>) {
        let server_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = server_sock.local_addr().unwrap();
        let listener = Arc::new(crate::proxy::hyper::Listener {
            worker: 0,
            shared: shared.clone(),
            worker_shared: Arc::new(crate::proxy::hyper::WorkerShared {
                shared: shared.clone(),
            }),
            address: listen_addr,
            socket: Arc::new(std::sync::Mutex::new(None)),
            drain_timeout: Duration::from_secs(1),
            config: crate::model::Listener {
                address: listen_addr,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            },
        });
        let accept_listener = listener.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = server_sock.accept().await else {
                    break;
                };
                let l = accept_listener.clone();
                tokio::spawn(async move {
                    let state = Arc::new(super::super::io::Connection::default());
                    let io = super::super::io::TrackedIo::new(
                        super::super::tls::Stream::Plain(stream),
                        state.clone(),
                        Duration::from_secs(5),
                        false,
                    );
                    let svc = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            serve_h1(
                                &l,
                                req.map(super::super::body::Payload::Incoming),
                                peer,
                                &state,
                            )
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection_with_upgrades(io, svc)
                    .await;
                });
            }
        });
        (proxy_addr, listener)
    }

    async fn raw_http1_exchange(addr: SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        conn.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn script_upstream_override_preserves_retries_and_sticky_cookies_on_http1() {
        use std::collections::{BTreeMap, BTreeSet};

        let single_addr = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsingle".into()
        })
        .await;
        let bad_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let bad_hits_srv = bad_hits.clone();
        let bad_addr = spawn_http_mock(move |_, _| {
            bad_hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                .into()
        })
        .await;
        let good_addr = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngood".into()
        })
        .await;
        let sticky_a = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nA".into()
        })
        .await;
        let sticky_b = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nB".into()
        })
        .await;

        let listen_addr: SocketAddr = "127.0.0.1:18251".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let compiler = crate::script::Compiler::for_runtime(4).unwrap();
        let retry_script = compiler
            .from_bytes(
                b"function on_request() return route.proxy(\"dual\") end",
                false,
            )
            .unwrap();
        let sticky_script = compiler
            .from_bytes(
                b"function on_request() return route.proxy(\"sticky\") end",
                false,
            )
            .unwrap();
        let pass_script = compiler
            .from_bytes(
                b"function on_request() req.set_header(\"x-tag\", \"1\") return route.pass() end",
                false,
            )
            .unwrap();

        let mk_backend = |addrs: &[SocketAddr], balance: crate::backend::Balance| {
            let mut b = crate::backend::Backend::new(
                addrs
                    .iter()
                    .map(|a| crate::model::Endpoint {
                        address: *a,
                        weight: 1,
                    })
                    .collect(),
                false,
                "127.0.0.1".into(),
                "127.0.0.1".into(),
            );
            b.origins = addrs
                .iter()
                .map(|a| crate::backend::Origin {
                    host: a.ip().to_string(),
                    port: a.port(),
                    weight: 1,
                })
                .collect();
            b.options = crate::backend::Options {
                balance,
                ..Default::default()
            };
            Arc::new(b)
        };
        snapshot.backends.insert(
            "single".into(),
            mk_backend(&[single_addr], crate::backend::Balance::RoundRobin),
        );
        snapshot.backends.insert(
            "dual".into(),
            mk_backend(&[bad_addr, good_addr], crate::backend::Balance::RoundRobin),
        );
        snapshot.backends.insert(
            "sticky".into(),
            mk_backend(
                &[sticky_a, sticky_b],
                crate::backend::Balance::Sticky("srv".into()),
            ),
        );
        let all_allowed = BTreeMap::from([
            ("single".into(), "single".into()),
            ("dual".into(), "dual".into()),
            ("sticky".into(), "sticky".into()),
        ]);

        let mut retry_settings = crate::model::Settings {
            access_log: None,
            ..Default::default()
        };
        retry_settings.proxy_request.next = BTreeSet::from(["http_503".into(), "error".into()]);
        retry_settings.proxy_request.tries = 2;

        let plain_settings = crate::model::Settings {
            access_log: None,
            ..Default::default()
        };

        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![
                Arc::new(crate::model::Route {
                    id: "retry-override".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/retry".into()),
                    action: Action::Proxy {
                        backend: "single".into(),
                        uri: None,
                    },
                    settings: retry_settings,
                    script: Some(retry_script),
                    plugin_config: None,
                    allowed_backends: all_allowed.clone(),
                }),
                Arc::new(crate::model::Route {
                    id: "sticky-override".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/sticky".into()),
                    action: Action::Proxy {
                        backend: "single".into(),
                        uri: None,
                    },
                    settings: plain_settings.clone(),
                    script: Some(sticky_script),
                    plugin_config: None,
                    allowed_backends: all_allowed.clone(),
                }),
                Arc::new(crate::model::Route {
                    id: "pass-only".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/pass".into()),
                    action: Action::Proxy {
                        backend: "single".into(),
                        uri: None,
                    },
                    settings: plain_settings,
                    script: Some(pass_script),
                    plugin_config: None,
                    allowed_backends: all_allowed,
                }),
            ],
            rewrites: vec![],
        });
        snapshot.reindex();
        let mut shared = (*crate::runtime::Shared::for_test(snapshot)).preview();
        shared.upstream_max_fails = 100;
        let shared = Arc::new(shared);
        let (proxy_addr, listener) = start_test_proxy(shared, listen_addr).await;

        // Route whose script never calls route.proxy(...) stays on plain fast path.
        let pass_req = Request::builder()
            .uri("/pass")
            .header(header::HOST, "localhost")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(super::super::plain::selected_for_test(
            &listener, &pass_req, false
        ));

        // 6/6 requests to script-selected 2-node pool succeed via retry despite 1 node returning 503.
        for i in 0..6 {
            let resp = raw_http1_exchange(
                proxy_addr,
                "GET /retry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("good"),
                "attempt {i} failed: {resp}"
            );
        }
        assert!(
            bad_hits.load(std::sync::atomic::Ordering::SeqCst) >= 3,
            "expected round-robin to hit the 503 node and retry to the healthy peer"
        );

        // 6/6 requests to script-selected sticky pool issue the affinity Set-Cookie header.
        for i in 0..6 {
            let resp = raw_http1_exchange(
                proxy_addr,
                "GET /sticky HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK")
                    && resp.to_ascii_lowercase().contains("set-cookie: srv="),
                "sticky attempt {i} missing cookie: {resp}"
            );
        }
    }

    #[tokio::test]
    async fn atomic_symlink_release_switch_invalidates_static_fast_path_cache() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = dir.path().join("releases/v1");
        let v2 = dir.path().join("releases/v2");
        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::write(v1.join("index.txt"), "old").unwrap();
        std::fs::write(v2.join("index.txt"), "new").unwrap();
        std::fs::write(v1.join("other.txt"), "other-old").unwrap();
        std::fs::write(v2.join("other.txt"), "other-new").unwrap();
        let current = dir.path().join("current");
        std::os::unix::fs::symlink(&v1, &current).unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:18252".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "static-release".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Static,
                settings: crate::model::Settings {
                    root: current.clone(),
                    access_log: None,
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, listener) = start_test_proxy(shared, listen_addr).await;

        let req = Request::builder()
            .uri("/index.txt")
            .header(header::HOST, "localhost")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(super::super::plain::selected_for_test(
            &listener, &req, false
        ));

        // Warm up cache on v1 via plain fast path.
        let r1 = raw_http1_exchange(
            proxy_addr,
            "GET /index.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("old"),
            "{r1}"
        );

        // Atomically switch `current` symlink to v2 while keeping v1 intact for rollback.
        let next_link = dir.path().join("current.next");
        std::os::unix::fs::symlink(&v2, &next_link).unwrap();
        std::fs::rename(&next_link, &current).unwrap();

        // Subsequent plain fast-path request must immediately serve "new", not stale "old".
        let r2 = raw_http1_exchange(
            proxy_addr,
            "GET /index.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r2.starts_with("HTTP/1.1 200 OK") && r2.ends_with("new"),
            "{r2}"
        );

        // A file not previously cached in static_files must also resolve against v2, not stale static_dirs.
        let r3 = raw_http1_exchange(
            proxy_addr,
            "GET /other.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r3.starts_with("HTTP/1.1 200 OK") && r3.ends_with("other-new"),
            "{r3}"
        );
    }

    #[tokio::test]
    async fn cache_fast_path_preserves_origin_initial_age_on_hits() {
        let origin = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=3600\r\nAge: 3590\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                .into()
        })
        .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "testzone".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18253".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let mut origin_backend = crate::backend::Backend::new(
            vec![crate::model::Endpoint {
                address: origin,
                weight: 1,
            }],
            false,
            "127.0.0.1".into(),
            "127.0.0.1".into(),
        );
        origin_backend.origins = vec![crate::backend::Origin {
            host: origin.ip().to_string(),
            port: origin.port(),
            weight: 1,
        }];
        snapshot
            .backends
            .insert("origin".into(), Arc::new(origin_backend));
        let mut settings = crate::model::Settings {
            access_log: None,
            ..Default::default()
        };
        settings.proxy.cache = Some("testzone".into());
        settings.proxy.zone = Some(zone_cfg);
        settings.response_headers.push(crate::model::AddedHeader {
            name: "X-Cache".into(),
            value: "$upstream_cache_status".into(),
            always: true,
        });

        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "cached".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "origin".into(),
                    uri: None,
                },
                settings,
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, listener) = start_test_proxy(shared, listen_addr).await;

        // First request populates cache (MISS).
        let miss = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(miss.starts_with("HTTP/1.1 200 OK"), "{miss}");
        assert!(
            miss.to_ascii_lowercase().contains("x-cache: miss"),
            "{miss}"
        );

        tokio::time::sleep(Duration::from_millis(2100)).await;

        let probe = Request::builder()
            .uri("/item")
            .header(header::HOST, "localhost")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(
            super::super::plain::selected_for_test(&listener, &probe, false),
            "cached GET should hit HTTP/1.1 fast path"
        );

        let parse_age = |resp: &str| -> u64 {
            resp.lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("age")
                        .then(|| v.trim().parse::<u64>().ok())?
                })
                .unwrap_or_else(|| panic!("missing Age header in: {resp}"))
        };

        // First fast-path hit (populates HotCacheHit) and second fast-path hit (reads HotCacheHit).
        let hit1 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hit1.to_ascii_lowercase().contains("x-cache: hit"), "{hit1}");
        let age1 = parse_age(&hit1);
        assert!(
            (3592..=3595).contains(&age1),
            "fast path hit1 must preserve initial_age + elapsed, got Age: {age1}"
        );

        let hit2 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hit2.to_ascii_lowercase().contains("x-cache: hit"), "{hit2}");
        let age2 = parse_age(&hit2);
        assert!(
            (3592..=3596).contains(&age2),
            "fast path hit2 must not reset or double-count Age, got Age: {age2}"
        );

        // Full-path request (bypassing plain via traceparent) agrees with fast path.
        let full = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nTraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(full.to_ascii_lowercase().contains("x-cache: hit"), "{full}");
        let age_full = parse_age(&full);
        assert!(
            (3592..=3596).contains(&age_full) && age_full.abs_diff(age2) <= 1,
            "fast path ({age2}) and full path ({age_full}) must agree on Age"
        );
    }

    #[tokio::test]
    async fn retry_skips_second_upstream_when_backoff_exceeds_retry_window() {
        use std::collections::BTreeSet;
        use std::sync::atomic::AtomicUsize;

        let first_hits = Arc::new(AtomicUsize::new(0));
        let second_hits = Arc::new(AtomicUsize::new(0));
        let h1 = first_hits.clone();
        let h2 = second_hits.clone();
        let ep1 = spawn_http_mock(move |_, _| {
            h1.fetch_add(1, Ordering::SeqCst);
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 9\r\nConnection: close\r\n\r\nfirst-503"
                .into()
        })
        .await;
        let ep2 = spawn_http_mock(move |_, _| {
            h2.fetch_add(1, Ordering::SeqCst);
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nsecond-ok".into()
        })
        .await;

        let listen_addr: SocketAddr = "127.0.0.1:18254".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let mk_pair = || {
            let mut b = crate::backend::Backend::new(
                vec![
                    crate::model::Endpoint {
                        address: ep1,
                        weight: 1,
                    },
                    crate::model::Endpoint {
                        address: ep2,
                        weight: 1,
                    },
                ],
                false,
                "127.0.0.1".into(),
                "127.0.0.1".into(),
            );
            b.origins = vec![
                crate::backend::Origin {
                    host: ep1.ip().to_string(),
                    port: ep1.port(),
                    weight: 1,
                },
                crate::backend::Origin {
                    host: ep2.ip().to_string(),
                    port: ep2.port(),
                    weight: 1,
                },
            ];
            Arc::new(b)
        };
        snapshot.backends.insert("pair_blocked".into(), mk_pair());
        snapshot.backends.insert("pair_allowed".into(), mk_pair());

        let mut blocked_settings = crate::model::Settings::default();
        blocked_settings.proxy_request.next = BTreeSet::from(["http_503".into()]);
        blocked_settings.proxy_request.tries = 2;
        blocked_settings.proxy_request.timeout = Duration::from_millis(100);
        blocked_settings.proxy_request.backoff = Duration::from_secs(2);

        let mut allowed_settings = crate::model::Settings::default();
        allowed_settings.proxy_request.next = BTreeSet::from(["http_503".into()]);
        allowed_settings.proxy_request.tries = 2;
        allowed_settings.proxy_request.timeout = Duration::from_millis(500);
        allowed_settings.proxy_request.backoff = Duration::from_millis(40);

        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![
                Arc::new(crate::model::Route {
                    id: "retry-blocked".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/blocked".into()),
                    action: Action::Proxy {
                        backend: "pair_blocked".into(),
                        uri: None,
                    },
                    settings: blocked_settings,
                    script: None,
                    plugin_config: None,
                    allowed_backends: Default::default(),
                }),
                Arc::new(crate::model::Route {
                    id: "retry-allowed".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/allowed".into()),
                    action: Action::Proxy {
                        backend: "pair_allowed".into(),
                        uri: None,
                    },
                    settings: allowed_settings,
                    script: None,
                    plugin_config: None,
                    allowed_backends: Default::default(),
                }),
            ],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        // 1. Backoff (2s) exceeds retry window (100ms): must return ep1's 503 without calling ep2.
        let started = Instant::now();
        let resp = raw_http1_exchange(
            proxy_addr,
            "GET /blocked HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let elapsed = started.elapsed();
        assert!(
            resp.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{resp}"
        );
        assert_eq!(first_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            second_hits.load(Ordering::SeqCst),
            0,
            "second endpoint must never be contacted when backoff exceeds retry window"
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "abandoned retry should not sleep past retry window (took {elapsed:?})"
        );

        // 2. Backoff (40ms) fits within retry window (500ms): full backoff runs and ep2 succeeds.
        // Round-robin advances to ep2 on the next call, so hit once to reset RR back to ep1 if needed.
        // Even better: send two requests and verify at least one retries from ep1 -> ep2 after >=35ms.
        let mut retried_ok = false;
        for _ in 0..2 {
            let before_ep1 = first_hits.load(Ordering::SeqCst);
            let before_ep2 = second_hits.load(Ordering::SeqCst);
            let t0 = Instant::now();
            let resp = raw_http1_exchange(
                proxy_addr,
                "GET /allowed HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            let dt = t0.elapsed();
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("second-ok"),
                "{resp}"
            );
            if first_hits.load(Ordering::SeqCst) > before_ep1
                && second_hits.load(Ordering::SeqCst) > before_ep2
            {
                assert!(
                    dt >= Duration::from_millis(35),
                    "configured 40ms backoff must execute before retrying (took {dt:?})"
                );
                retried_ok = true;
            }
        }
        assert!(
            retried_ok,
            "expected an attempt starting on ep1 to retry to ep2"
        );
    }
}
