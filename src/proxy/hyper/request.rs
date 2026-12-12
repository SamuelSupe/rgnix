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
            Some(snapshot_override.unwrap_or_else(|| listener.shared.snapshot.load_full()));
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
    ctx.request_authority = crate::proxy::request_authority_str(request.headers(), request.uri())
        .unwrap_or(&ctx.request.host)
        .to_owned();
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
    let hyper_prepared = snapshot.hyper.as_ref().unwrap();
    let prepared = hyper_prepared.route(listener.address, &route);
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
    if deadline.is_some_and(|at| Instant::now() >= at) {
        return Err(error(504, "request deadline exceeded"));
    }
    let future = route_request(listener, request, peer, guard, connection, redirect);
    let response = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline.into(), future)
            .await
            .map_err(|_| error(504, "request deadline exceeded"))?,
        None => future.await,
    }?;
    // timeout_at polls the operation first. After a scheduler stall both the
    // headers and the timer can be ready, but we still owe a deliverable 504.
    if guard
        .response_deadline()
        .is_some_and(|at| Instant::now() >= at)
    {
        return Err(error(504, "request deadline exceeded"));
    }
    Ok(response)
}

async fn route_request(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    guard: &mut RequestGuard,
    connection: &Connection,
    redirect: bool,
) -> crate::error::Result<Response<Payload>> {
    let ctx = &mut guard.ctx;
    let route = ctx.route.as_ref().unwrap().clone();
    let settings = &route.settings;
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
    let content_length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if settings.max_body > 0 && content_length.is_some_and(|n| n > settings.max_body) {
        return Err(error(413, "request body too large"));
    }
    let mut request = request.map(|body| {
        RequestBody::new(
            body,
            guard.counts.clone(),
            settings.max_body,
            settings.client_body_timeout,
        )
    });
    let upload_timeout = if request.method() == http::Method::CONNECT
        || request
            .extensions()
            .get::<super::h2c::InitialBodyReceived>()
            .is_some()
    {
        None
    } else {
        request
            .body_mut()
            .limit_upload_time(settings.client_body_total_timeout)
    };
    if upload_timeout.is_some() && content_length == Some(0) {
        // HTTP/1 upstreams need never poll a zero-length body. Observe the
        // client FIN (and retain any trailers) while the upload clock is active.
        request.body_mut().probe_empty().await?;
    }
    let dispatch = dispatch_request(listener, request, guard, connection);
    let Some((at, received)) = upload_timeout else {
        return dispatch.await;
    };
    tokio::pin!(dispatch);
    // Backpressure can stop the upstream from polling the body. Keep the same
    // clock active in the request task until the original body reaches EOF.
    tokio::select! {
        biased;
        done = tokio::time::timeout_at(at, received) => {
            if done.is_err() {
                return Err(error(408, "request body upload deadline exceeded").into_down());
            }
        }
        result = &mut dispatch => return result,
    }
    dispatch.await
}

async fn dispatch_request(
    listener: &Listener,
    mut request: Request<RequestBody>,
    guard: &mut RequestGuard,
    connection: &Connection,
) -> crate::error::Result<Response<Payload>> {
    let ctx = &mut guard.ctx;
    let snapshot = ctx.snapshot.as_ref().unwrap().clone();
    let route = ctx.route.as_ref().unwrap().clone();
    let settings = &route.settings;
    let hyper_prepared = snapshot.hyper.as_ref().unwrap();
    let prepared = hyper_prepared.route(listener.address, &route);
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

    if websocket && !request.body().is_end_stream() {
        request.body_mut().reject_upgrade_body().await?;
    }
    if !valid_websocket {
        return Err(error(400, "invalid WebSocket upgrade"));
    }
    let (rollout_stage, rollout_epoch) = route
        .rollout
        .as_ref()
        .map_or((0, 0), |r| r.observation_window());
    ctx.rollout_stage = rollout_stage;
    ctx.rollout_epoch = rollout_epoch;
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
            request.body_mut().finish_upload_time();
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
            .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()));
    let body = std::mem::replace(request.body_mut(), RequestBody::empty());
    let upload = super::upload::Replay::prepare(
        body,
        buffered,
        &settings.proxy_request,
        guard.counts.clone(),
        listener.shared.upload_temp_remaining.as_ref(),
    )
    .await
    .inspect_err(|failure| {
        if failure.etype() == &crate::error::ErrorType::HTTPStatus(503) {
            // Spool admission failed before any backend attempt. Do not charge the rollout.
            ctx.backend = None;
            listener
                .shared
                .telemetry
                .rejected
                .with_label_values(&["upload_temp_bytes"])
                .inc();
        }
    })?;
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
        request.body_mut().probe_empty().await?
    } else {
        request.body().is_end_stream()
    };
    let cache_sendfile = sendfile;
    let has_gateway_header_edits = settings.gateway.as_ref().is_some_and(|policy| {
        !policy.request_headers.is_empty()
            || policy
                .rewrite
                .as_ref()
                .is_some_and(|r| r.hostname.is_some())
    });
    let needs_synthetic_host = !request.headers().contains_key(header::HOST)
        && (!ctx.request_authority.is_empty() || !ctx.request.host.is_empty());
    let vary_headers = if prepared.cache.is_some()
        && (has_gateway_header_edits
            || !ctx.edits.headers.is_empty()
            || !prepared.request_headers.is_empty()
            || needs_synthetic_host)
    {
        let mut effective = request.headers().clone();
        if !effective.contains_key(header::HOST) {
            let authority = if !ctx.request_authority.is_empty() {
                ctx.request_authority.as_str()
            } else {
                ctx.request.host.as_str()
            };
            if !authority.is_empty()
                && let Ok(value) = http::HeaderValue::from_str(authority)
            {
                effective.insert(header::HOST, value);
            }
        }
        if let Some(policy) = &settings.gateway {
            if let Some(host) = policy.rewrite.as_ref().and_then(|r| r.hostname.as_deref())
                && let Ok(value) = http::HeaderValue::from_str(host)
            {
                effective.insert(header::HOST, value);
            }
            policy.request_headers.apply_map(&mut effective);
        }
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
    let (gateway_rewrite_path, gateway_rewrite_encoded) = if ctx.edits.path.is_none()
        && let Some(path) = settings
            .gateway
            .as_ref()
            .and_then(|policy| policy.rewrite.as_ref())
            .and_then(|rewrite| rewrite.path.as_ref())
    {
        (
            Some(path.apply(&ctx.request.path, &route.matcher)),
            Some(path.apply_encoded_uri(&ctx.original_uri, &ctx.request.path, &route.matcher)),
        )
    } else {
        (None, None)
    };
    let rewritten_uri = if gateway_rewrite_encoded.is_some()
        || ctx.edits.path.is_some()
        || ctx.edits.query.is_some()
        || ctx.uri.is_some()
    {
        Some(planning::outbound_uri_with_encoded(
            &ctx.original_uri,
            &ctx.request,
            &ctx.edits,
            gateway_rewrite_encoded.as_deref(),
            &route.matcher,
            ctx.uri.as_deref(),
        ))
    } else {
        None
    };
    let rewritten_host = settings
        .gateway
        .as_ref()
        .and_then(|policy| policy.rewrite.as_ref())
        .and_then(|rewrite| rewrite.hostname.as_deref());
    let request_authority = crate::proxy::request_authority_str(request.headers(), request.uri());
    let cache_target = super::cache::Target {
        proxy_host: &selected.backend.backend.host_header,
        request_authority,
        rewritten_uri: rewritten_uri.as_deref(),
        rewritten_host,
        rewrite_path: gateway_rewrite_path.as_deref(),
    };
    let mut cache = match super::cache::begin(
        prepared.cache.as_ref(),
        &hyper_prepared.all_zones,
        &settings.proxy,
        ctx,
        &cache_target,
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

    #[tokio::test]
    async fn streaming_retry_transfers_the_unread_upload_before_backoff() {
        use http_body_util::BodyExt;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stream.conf");
        std::fs::write(
            &path,
            format!(
                "http {{
                upstream pair {{ server {}; server {}; }}
                server {{ listen 127.0.0.1:18267; location / {{
                    proxy_pass http://pair;
                    proxy_http_version 2;
                    proxy_request_buffering off;
                    proxy_next_upstream http_503;
                }} }}
            }}",
                first.local_addr().unwrap(),
                second.local_addr().unwrap()
            ),
        )
        .unwrap();
        for (listener, early) in [(first, true), (second, false)] {
            tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |req: Request<hyper::body::Incoming>| async move {
                        let response = if early {
                            // HTTP/2 permits a final response while the upload pipe is still polling.
                            tokio::spawn(req.into_body().collect());
                            Response::builder()
                                .status(503)
                                .body(Full::new(Bytes::new()))
                                .unwrap()
                        } else {
                            let body = req.into_body().collect().await?.to_bytes();
                            Response::new(Full::new(body))
                        };
                        Ok::<_, hyper::Error>(response)
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(socket), service)
                    .await;
            });
        }
        let mut snapshot =
            crate::config::load(&path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
        let address = snapshot.listeners[0].address;
        let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
        route.settings.proxy_request.backoff = Duration::from_millis(200);
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy, _) = start_test_proxy(shared.clone(), address).await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        client.write_all(b"PUT / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 6\r\nConnection: close\r\n\r\n").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while shared.telemetry.upstream_ejections.get() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        client.write_all(b"upload").await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200") && response.ends_with("upload"),
            "{response}"
        );
    }

    #[tokio::test]
    async fn expired_gateway_deadline_wins_over_ready_upstream_headers() {
        use http_body_util::BodyExt;

        let dispatched = Arc::new(tokio::sync::Notify::new());
        let notify = dispatched.clone();
        let origin = spawn_http_mock(move |_, _| {
            notify.notify_one();
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlate".into()
        })
        .await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deadline.conf");
        std::fs::write(&path, format!(
            "http {{ server {{ listen 127.0.0.1:18268; location / {{ proxy_pass http://{origin}; }} }} }}"
        )).unwrap();
        let mut snapshot =
            crate::config::load(&path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
        let config = snapshot.listeners[0].clone();
        let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
        let Action::Proxy { backend, .. } = &route.action else {
            panic!()
        };
        let mut policy = crate::gateway::Policy::default();
        policy.backends.push((Some(backend.clone()), 1));
        policy.timeouts.backend_request = Some(Duration::from_millis(150));
        route.settings.gateway = Some(policy);
        let listener = Listener::for_test(crate::runtime::Shared::for_test(snapshot), config);
        let request = Request::builder()
            .version(http::Version::HTTP_2)
            .uri("http://app.test/")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        let response = serve(&listener, request, origin, Arc::new(Connection::default()));
        tokio::pin!(response);
        tokio::select! {
            biased;
            _ = dispatched.notified() => {}
            result = &mut response => panic!("unexpected early status {}", result.unwrap().status()),
        }
        // The HTTP client driver can receive a complete response while the
        // request task is not scheduled. No downstream headers have been sent.
        tokio::time::sleep(Duration::from_millis(180)).await;
        let response = response.await.unwrap();
        assert_eq!(response.status(), 504);
        response.into_body().collect().await.unwrap();
    }

    #[tokio::test]
    async fn only_native_gateway_status_retries_can_reuse_a_single_endpoint() {
        use std::sync::atomic::AtomicUsize;

        for native in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let origin = spawn_http_mock(move |_, _| {
                let status = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    "503 Service Unavailable"
                } else {
                    "200 OK"
                };
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            })
            .await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("retry.conf");
            std::fs::write(&path, format!(
                "http {{ server {{ listen 127.0.0.1:18265; location / {{ proxy_pass http://{origin}; proxy_next_upstream http_503; proxy_next_upstream_tries 2; }} }} }}"
            )).unwrap();
            let mut snapshot =
                crate::config::load(&path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
            let address = snapshot.listeners[0].address;
            let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
            let Action::Proxy { backend, .. } = &route.action else {
                panic!()
            };
            let rule = serde_json::from_value(serde_json::json!({
                "retry": native.then(|| serde_json::json!({"codes":[503], "attempts":1}))
            }))
            .unwrap();
            let mut policy = crate::gateway::routes::filters(&rule, 80, true).unwrap();
            policy.backends.push((Some(backend.clone()), 1));
            route.settings.gateway = Some(policy);
            let shared = crate::runtime::Shared::for_test(snapshot);
            let (proxy, _) = start_test_proxy(shared.clone(), address).await;
            let response = raw_http1_exchange(
                proxy,
                "GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), if native { 2 } else { 1 });
            assert!(
                response.starts_with(if native {
                    "HTTP/1.1 200"
                } else {
                    "HTTP/1.1 503"
                }),
                "{response}"
            );
            assert_eq!(
                shared.telemetry.upstream_ejections.get(),
                u64::from(!native)
            );
        }
    }

    #[tokio::test]
    async fn gateway_default_cache_key_isolates_different_ports_of_same_service() {
        let ep80 = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfrom-80"
                .into()
        })
        .await;
        let ep81 = spawn_http_mock(|_, _| {
            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfrom-81"
                .into()
        })
        .await;

        let service: Arc<k8s_openapi::api::core::v1::Service> = Arc::new(
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": "catalog", "namespace": "default", "uid": "cat-uid"},
                "spec": {"ports": [
                    {"name": "p80", "port": 80},
                    {"name": "p81", "port": 81}
                ]}
            }))
            .unwrap(),
        );
        let slice: Arc<k8s_openapi::api::discovery::v1::EndpointSlice> = Arc::new(
            serde_json::from_value(serde_json::json!({
                "metadata": {
                    "namespace": "default",
                    "labels": {"kubernetes.io/service-name": "catalog"},
                    "ownerReferences": [{"apiVersion": "v1", "kind": "Service", "name": "catalog", "uid": "cat-uid"}]
                },
                "addressType": "IPv4",
                "ports": [
                    {"name": "p80", "port": ep80.port()},
                    {"name": "p81", "port": ep81.port()}
                ],
                "endpoints": [{"addresses": ["127.0.0.1"]}]
            }))
            .unwrap(),
        );
        let services = [service];
        let slices = [slice];
        let index = crate::ingress::BackendResources::new(&services, &slices);
        let ref80 =
            serde_json::from_value(serde_json::json!({"name": "catalog", "port": {"number": 80}}))
                .unwrap();
        let ref81 =
            serde_json::from_value(serde_json::json!({"name": "catalog", "port": {"number": 81}}))
                .unwrap();
        let (b80, w80) = index.resolve("default", &ref80);
        let (b81, w81) = index.resolve("default", &ref81);
        assert!(w80.is_none() && w81.is_none());

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "gwzone".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18255".parse().unwrap();
        let build_snap = |backend_key: &str| {
            let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
                address: listen_addr,
                tls: false,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            }]);
            snapshot.backends.insert(
                "cat80".into(),
                Arc::new(b80.transport(false, b80.hostname.clone(), b80.host_header.clone())),
            );
            snapshot.backends.insert(
                "cat81".into(),
                Arc::new(b81.transport(false, b81.hostname.clone(), b81.host_header.clone())),
            );
            let mut settings = crate::model::Settings::default();
            settings.proxy.cache = Some("gwzone".into());
            settings.proxy.zone = Some(zone_cfg.clone());
            settings.response_headers.push(crate::model::AddedHeader {
                name: "X-Cache".into(),
                value: "$upstream_cache_status".into(),
                always: true,
            });
            let gw_policy = crate::gateway::routes::Policy {
                backends: vec![(Some(backend_key.into()), 1)],
                ..Default::default()
            };
            settings.gateway = Some(gw_policy);
            snapshot.hosts.push(crate::model::VirtualHost {
                listener: listen_addr,
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes: vec![Arc::new(crate::model::Route {
                    id: format!("gw-{backend_key}"),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/catalog".into()),
                    action: Action::Unavailable,
                    settings,
                    script: None,
                    plugin_config: None,
                    allowed_backends: Default::default(),
                })],
                rewrites: vec![],
            });
            snapshot.reindex();
            snapshot
        };

        let shared = crate::runtime::Shared::for_test(build_snap("cat80"));
        let (proxy_addr, _listener) = start_test_proxy(shared.clone(), listen_addr).await;

        let r1 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r1.ends_with("from-80") && r1.to_ascii_lowercase().contains("x-cache: miss"),
            "{r1}"
        );
        let r2 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r2.ends_with("from-80") && r2.to_ascii_lowercase().contains("x-cache: hit"),
            "{r2}"
        );

        // Switch the route to port 81 of the same Service; must NOT serve port 80's cached body.
        shared.publish(build_snap("cat81")).unwrap();
        let r3 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r3.ends_with("from-81") && r3.to_ascii_lowercase().contains("x-cache: miss"),
            "{r3}"
        );
        let r4 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r4.ends_with("from-81") && r4.to_ascii_lowercase().contains("x-cache: hit"),
            "{r4}"
        );
    }

    #[tokio::test]
    async fn pass_script_preserves_rewrite_break_path_and_query() {
        let seen_uri = Arc::new(std::sync::Mutex::new(String::new()));
        let seen_srv = seen_uri.clone();
        let upstream = spawn_http_mock(move |_, req| {
            let line = req.lines().next().unwrap_or("").to_owned();
            *seen_srv.lock().unwrap() = line;
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()
        })
        .await;

        let listen_addr: SocketAddr = "127.0.0.1:18256".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let mut backend = crate::backend::Backend::new(
            vec![crate::model::Endpoint {
                address: upstream,
                weight: 1,
            }],
            false,
            "127.0.0.1".into(),
            "127.0.0.1".into(),
        );
        backend.origins = vec![crate::backend::Origin {
            host: upstream.ip().to_string(),
            port: upstream.port(),
            weight: 1,
        }];
        snapshot.backends.insert("api".into(), Arc::new(backend));

        let compiler = crate::script::Compiler::for_runtime(4).unwrap();
        let pass_script = compiler
            .from_bytes(b"function on_request() return route.pass() end", false)
            .unwrap();
        let mut settings = crate::model::Settings::default();
        settings.rewrites.push(crate::model::RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile("^/with/(.+)$", false).unwrap(),
            replacement: "/orders/$1?v=2".into(),
            flag: crate::model::RewriteFlag::Break,
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "rewrite-pass-script".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/with/".into()),
                action: Action::Proxy {
                    backend: "api".into(),
                    uri: None,
                },
                settings,
                script: Some(pass_script),
                plugin_config: None,
                allowed_backends: Default::default(),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let resp = raw_http1_exchange(
            proxy_addr,
            "POST /with/42?src=web HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert_eq!(
            *seen_uri.lock().unwrap(),
            "POST /orders/42?v=2&src=web HTTP/1.1",
            "pass-through script must not wipe rewrite...break path and query"
        );
    }

    #[tokio::test]
    async fn plain_fast_path_preserves_script_upstream_header_overrides() {
        let captured = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let cap_srv = captured.clone();
        let upstream = spawn_http_mock(move |_, req| {
            cap_srv.lock().unwrap().push(req);
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".into()
        })
        .await;

        let listen_addr: SocketAddr = "127.0.0.1:18257".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let mut backend = crate::backend::Backend::new(
            vec![crate::model::Endpoint {
                address: upstream,
                weight: 1,
            }],
            false,
            "app".into(),
            "app".into(),
        );
        backend.origins = vec![crate::backend::Origin {
            host: upstream.ip().to_string(),
            port: upstream.port(),
            weight: 1,
        }];
        snapshot.backends.insert("app".into(), Arc::new(backend));

        let compiler = crate::script::Compiler::for_runtime(4).unwrap();
        let script = compiler
            .from_bytes(
                br#"
                function on_request()
                    req.set_header("Host", "catalog-v2.local")
                    req.set_header("X-Format", "json")
                    req.remove_header("X-Legacy")
                    return route.pass()
                end
                "#,
                false,
            )
            .unwrap();
        let mut settings = crate::model::Settings {
            access_log: None,
            ..Default::default()
        };
        settings.request_headers = vec![
            ("Host".into(), "app".into()),
            ("X-Format".into(), "csv".into()),
            ("X-Legacy".into(), "yes".into()),
        ];

        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "script-headers".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "app".into(),
                    uri: None,
                },
                settings,
                script: Some(script),
                plugin_config: None,
                allowed_backends: Default::default(),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, listener) = start_test_proxy(shared, listen_addr).await;

        let probe = Request::builder()
            .uri("/items")
            .header(header::HOST, "public.local")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(
            super::super::plain::selected_for_test(&listener, &probe, false),
            "route must stay on HTTP/1.1 fast path"
        );

        // Plain HTTP/1.1 fast path
        let r_fast = raw_http1_exchange(
            proxy_addr,
            "GET /items HTTP/1.1\r\nHost: public.local\r\nX-Legacy: client\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_fast.starts_with("HTTP/1.1 200 OK"), "{r_fast}");

        // Full path via traceparent
        let r_full = raw_http1_exchange(
            proxy_addr,
            "GET /items HTTP/1.1\r\nHost: public.local\r\nX-Legacy: client\r\nTraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_full.starts_with("HTTP/1.1 200 OK"), "{r_full}");

        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for (label, raw) in [("fast", &seen[0]), ("full", &seen[1])] {
            let lower = raw.to_ascii_lowercase();
            assert!(
                lower.contains("host: catalog-v2.local\r\n"),
                "{label} path lost script Host override: {raw}"
            );
            assert!(
                lower.contains("x-format: json\r\n"),
                "{label} path lost script X-Format override: {raw}"
            );
            assert!(
                !lower.contains("x-legacy:"),
                "{label} path failed to remove X-Legacy: {raw}"
            );
        }
    }

    #[tokio::test]
    async fn static_fast_path_with_script_serves_decoded_percent_encoded_filename() {
        let dir = tempfile::tempdir().unwrap();
        let files = dir.path().join("files");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join("daily report.txt"), "space-file").unwrap();
        std::fs::write(files.join("daily%20report.txt"), "literal-percent-file").unwrap();
        std::fs::write(files.join("renamed target.txt"), "rewritten-space-file").unwrap();

        let compiler = crate::script::Compiler::for_runtime(4).unwrap();
        let pass_script = compiler
            .from_bytes(b"function on_request() return route.pass() end", false)
            .unwrap();
        let rewrite_script = compiler
            .from_bytes(
                b"function on_request() req.set_path(\"/files/renamed target.txt\") return route.pass() end",
                false,
            )
            .unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:18258".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let settings = crate::model::Settings {
            root: dir.path().to_path_buf(),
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
                    id: "static-pass".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/files/".into()),
                    action: Action::Static,
                    settings: settings.clone(),
                    script: Some(pass_script),
                    plugin_config: None,
                    allowed_backends: Default::default(),
                }),
                Arc::new(crate::model::Route {
                    id: "static-rewrite".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/rewrite/".into()),
                    action: Action::Static,
                    settings,
                    script: Some(rewrite_script),
                    plugin_config: None,
                    allowed_backends: Default::default(),
                }),
            ],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, listener) = start_test_proxy(shared, listen_addr).await;

        let probe = Request::builder()
            .uri("/files/daily%20report.txt")
            .header(header::HOST, "localhost")
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        assert!(super::super::plain::selected_for_test(
            &listener, &probe, false
        ));

        // Plain HTTP/1.1 fast path must serve "daily report.txt", not "daily%20report.txt".
        let r_fast = raw_http1_exchange(
            proxy_addr,
            "GET /files/daily%20report.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r_fast.starts_with("HTTP/1.1 200 OK") && r_fast.ends_with("space-file"),
            "fast path returned wrong file: {r_fast}"
        );

        // Full path via traceparent agrees.
        let r_full = raw_http1_exchange(
            proxy_addr,
            "GET /files/daily%20report.txt HTTP/1.1\r\nHost: localhost\r\nTraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r_full.starts_with("HTTP/1.1 200 OK") && r_full.ends_with("space-file"),
            "full path returned wrong file: {r_full}"
        );

        // Script explicitly rewriting to a path containing spaces serves the decoded target file.
        let r_rewritten = raw_http1_exchange(
            proxy_addr,
            "GET /rewrite/anything HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r_rewritten.starts_with("HTTP/1.1 200 OK")
                && r_rewritten.ends_with("rewritten-space-file"),
            "rewritten static path failed: {r_rewritten}"
        );
    }

    #[tokio::test]
    async fn rollout_trips_automatic_rollback_on_canary_503_no_endpoints_and_504_backend_deadline()
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Healthy fallback upstream returning 200 "fallback".
        let fallback_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_addr = fallback_sock.local_addr().unwrap();
        let fallback_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = fallback_sock.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nfallback",
                        )
                        .await;
                });
            }
        });

        // Slow canary upstream that exceeds 80 ms backendRequest deadline.
        let slow_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_sock.local_addr().unwrap();
        let slow_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = slow_sock.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncanary",
                        )
                        .await;
                });
            }
        });

        let rollouts = crate::rollout::Rollouts::default();
        let policy = crate::rollout::Policy::parse(
            r#"{
                "revision": "rev-1",
                "backends": [
                    {"service": "stable", "weight": 0},
                    {"service": "canary", "weight": 100}
                ],
                "rollback": {
                    "fallback": "stable",
                    "min_requests": 2,
                    "error_percent": 50,
                    "window_seconds": 60
                }
            }"#,
        )
        .unwrap();
        let rollout_503 = rollouts.get_for(
            "HTTPRoute",
            "default/no-ep",
            "uid-503",
            policy.clone(),
            BTreeMap::from([
                ("stable".into(), "stable".into()),
                ("canary".into(), "canary_empty".into()),
            ]),
        );
        let rollout_504 = rollouts.get_for(
            "HTTPRoute",
            "default/timeout",
            "uid-504",
            policy,
            BTreeMap::from([
                ("stable".into(), "stable".into()),
                ("canary".into(), "canary_slow".into()),
            ]),
        );

        let listen_addr: SocketAddr = "127.0.0.1:18259".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "stable".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: fallback_addr,
                    weight: 1,
                }],
                false,
                "stable".into(),
                "stable".into(),
            )),
        );
        snapshot.backends.insert(
            "canary_empty".into(),
            Arc::new(crate::backend::Backend::new(
                vec![],
                false,
                "canary-empty".into(),
                "canary-empty".into(),
            )),
        );
        snapshot.backends.insert(
            "canary_slow".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: slow_addr,
                    weight: 1,
                }],
                false,
                "canary-slow".into(),
                "canary-slow".into(),
            )),
        );

        let mut gw_504_policy = crate::gateway::Policy::default();
        gw_504_policy.timeouts.backend_request = Some(Duration::from_millis(80));
        gw_504_policy.backends = vec![(Some("canary_slow".into()), 1)];

        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![
                Arc::new(crate::model::Route {
                    id: "rollout-503".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: Some(rollout_503.clone()),
                    matcher: PathMatch::NginxPrefix("/no-ep".into()),
                    action: Action::Proxy {
                        backend: "canary_empty".into(),
                        uri: None,
                    },
                    settings: crate::model::Settings {
                        access_log: None,
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::from([
                        ("stable".into(), "stable".into()),
                        ("canary_empty".into(), "canary_empty".into()),
                    ]),
                }),
                Arc::new(crate::model::Route {
                    id: "rollout-504".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: Some(rollout_504.clone()),
                    matcher: PathMatch::NginxPrefix("/timeout".into()),
                    action: Action::Unavailable,
                    settings: crate::model::Settings {
                        gateway: Some(gw_504_policy),
                        access_log: None,
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::from([
                        ("stable".into(), "stable".into()),
                        ("canary_slow".into(), "canary_slow".into()),
                    ]),
                }),
            ],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        // 503 (no ready endpoints): 2 failures must trip automatic rollback, 3rd hits fallback.
        for _ in 0..2 {
            let r = raw_http1_exchange(
                proxy_addr,
                "GET /no-ep HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 503"), "expected 503, got: {r}");
        }
        assert!(
            rollout_503.diagnostic()["rolled_back"].as_bool().unwrap(),
            "expected rollback after 503s: {}",
            rollout_503.diagnostic()
        );
        assert_eq!(rollout_503.diagnostic()["samples"], 2);
        let r_after_503 = raw_http1_exchange(
            proxy_addr,
            "GET /no-ep HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r_after_503.starts_with("HTTP/1.1 200 OK") && r_after_503.ends_with("fallback"),
            "expected fallback 200 after rollback, got: {r_after_503}"
        );

        // 504 (backendRequest deadline exceeded): 2 failures must trip rollback, 3rd hits fallback.
        for _ in 0..2 {
            let r = raw_http1_exchange(
                proxy_addr,
                "GET /timeout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 504"), "expected 504, got: {r}");
        }
        assert!(
            rollout_504.diagnostic()["rolled_back"].as_bool().unwrap(),
            "expected rollback after 504s: {}",
            rollout_504.diagnostic()
        );
        assert_eq!(rollout_504.diagnostic()["samples"], 2);
        let r_after_504 = raw_http1_exchange(
            proxy_addr,
            "GET /timeout HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r_after_504.starts_with("HTTP/1.1 200 OK") && r_after_504.ends_with("fallback"),
            "expected fallback 200 after 504 rollback, got: {r_after_504}"
        );

        fallback_srv.abort();
        slow_srv.abort();
    }

    #[tokio::test]
    async fn health_checked_upstream_shares_inflight_budget_between_proxy_and_script() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let arrived_srv = arrived.clone();
        let release_srv = release.clone();
        let in_flight_srv = in_flight.clone();
        let max_seen_srv = max_seen.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let arrived = arrived_srv.clone();
                let release = release_srv.clone();
                let in_flight = in_flight_srv.clone();
                let max_seen = max_seen_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /health ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                        return;
                    }
                    let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    max_seen.fetch_max(cur, Ordering::AcqRel);
                    if req.starts_with("GET /normal/slow ") {
                        arrived.notify_one();
                        release.notified().await;
                    }
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let script_path = dir.path().join("select.rgl");
        std::fs::write(
            &script_path,
            "function on_request() return route.proxy(\"app\") end\n",
        )
        .unwrap();
        let conf_path = dir.path().join("rgnix.conf");
        let listen_addr: SocketAddr = "127.0.0.1:18260".parse().unwrap();
        std::fs::write(
            &conf_path,
            format!(
                r#"
events {{}}
http {{
    upstream app {{
        server {up_addr};
        rgnix_health_check /health interval=1s timeout=1s status=200;
        rgnix_max_inflight 1;
    }}
    server {{
        listen {listen_addr};
        access_log off;
        location /normal {{
            proxy_pass http://app;
        }}
        location /script {{
            rgnix_script select.rgl;
        }}
    }}
}}
"#
            ),
        )
        .unwrap();

        let compiler = crate::script::Compiler::for_runtime(4).unwrap();
        let snapshot = crate::config::load(&conf_path, &compiler, 1).unwrap();
        let normal_key = match &snapshot.hosts[0].routes[0].action {
            Action::Proxy { backend, .. } => backend.clone(),
            _ => panic!("expected proxy route"),
        };
        let script_key = snapshot.hosts[0].routes[1].allowed_backends["app"].clone();
        assert_eq!(normal_key, script_key);
        assert!(Arc::ptr_eq(
            &snapshot.backends[&normal_key],
            &snapshot.backends[&script_key]
        ));

        // Run one health probe so the active-health-checked backend becomes ready.
        snapshot.backends[&normal_key].maintain(None).await;

        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        // Hold the sole inflight slot with a slow /normal request.
        let slow_task = tokio::spawn(raw_http1_exchange(
            proxy_addr,
            "GET /normal/slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ));
        arrived.notified().await;

        let normal_blocked = raw_http1_exchange(
            proxy_addr,
            "GET /normal/second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            normal_blocked.starts_with("HTTP/1.1 503"),
            "expected normal proxy 503 while slot held, got: {normal_blocked}"
        );

        let script_blocked = raw_http1_exchange(
            proxy_addr,
            "GET /script/second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            script_blocked.starts_with("HTTP/1.1 503"),
            "expected script proxy 503 while slot held, got: {script_blocked}"
        );

        release.notify_one();
        let slow_resp = slow_task.await.unwrap();
        assert!(slow_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(max_seen.load(Ordering::Acquire), 1);

        let script_after = raw_http1_exchange(
            proxy_addr,
            "GET /script/after HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            script_after.starts_with("HTTP/1.1 200 OK"),
            "expected script proxy 200 after slot freed, got: {script_after}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn gateway_request_header_modifier_isolates_vary_cache_variants() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let lang = text
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("accept-language")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_else(|| "none".into());
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nVary: Accept-Language\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        lang.len(),
                        lang
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "gw_vary".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18261".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "svc".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "svc.default.svc".into(),
                "svc.default.svc:80".into(),
            )),
        );

        let make_route = |id: &str, lang: &str| {
            let mut gw_policy = crate::gateway::Policy {
                backends: vec![(Some("svc".into()), 1)],
                ..Default::default()
            };
            gw_policy
                .request_headers
                .set
                .push(crate::gateway::spec::Header {
                    name: "Accept-Language".into(),
                    value: lang.into(),
                });
            let mut cache_policy = crate::cache::Policy {
                configured: true,
                cache: Some("gw_vary".into()),
                zone: Some(zone_cfg.clone()),
                ..Default::default()
            };
            cache_policy.valid.insert(200, Duration::from_secs(60));
            Arc::new(crate::model::Route {
                id: id.into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::IngressPrefix("/doc".into()),
                action: Action::Unavailable,
                settings: crate::model::Settings {
                    gateway: Some(gw_policy),
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("svc".into(), "svc".into())]),
            })
        };
        let route_en = make_route("gw-en", "en");
        let route_fr = make_route("gw-fr", "fr");
        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/doc".into(),
                        }),
                        headers: vec![crate::gateway::spec::NamedMatch {
                            type_: "Exact".into(),
                            name: "X-Site".into(),
                            value: "en".into(),
                        }],
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "r".into(),
                        0,
                        0,
                    ),
                    route_id: route_en.id.clone(),
                    route: route_en.clone(),
                },
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/doc".into(),
                        }),
                        headers: vec![crate::gateway::spec::NamedMatch {
                            type_: "Exact".into(),
                            name: "X-Site".into(),
                            value: "fr".into(),
                        }],
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "r".into(),
                        1,
                        0,
                    ),
                    route_id: route_fr.id.clone(),
                    route: route_fr.clone(),
                },
            ],
        }];
        snapshot.gateway = Some(routing);
        for route in [route_en, route_fr] {
            snapshot.hosts.push(crate::model::VirtualHost {
                listener: listen_addr,
                names: vec![String::new()],
                default: true,
                ingress: false,
                routes: vec![route],
                rewrites: vec![],
            });
        }
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let en1 = raw_http1_exchange(
            proxy_addr,
            "GET /doc HTTP/1.1\r\nHost: localhost\r\nX-Site: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            en1.contains("x-cache: MISS") && en1.ends_with("\r\n\r\nen"),
            "{en1}"
        );

        let fr1 = raw_http1_exchange(
            proxy_addr,
            "GET /doc HTTP/1.1\r\nHost: localhost\r\nX-Site: fr\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            fr1.contains("x-cache: MISS") && fr1.ends_with("\r\n\r\nfr"),
            "fr request wrongly hit en variant: {fr1}"
        );

        let en2 = raw_http1_exchange(
            proxy_addr,
            "GET /doc HTTP/1.1\r\nHost: localhost\r\nX-Site: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            en2.contains("x-cache: HIT") && en2.ends_with("\r\n\r\nen"),
            "{en2}"
        );

        let fr2 = raw_http1_exchange(
            proxy_addr,
            "GET /doc HTTP/1.1\r\nHost: localhost\r\nX-Site: fr\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            fr2.contains("x-cache: HIT") && fr2.ends_with("\r\n\r\nfr"),
            "{fr2}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn slow_cache_fill_does_not_regress_newer_cached_version() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let headers_sent = Arc::new(tokio::sync::Notify::new());
        let release_slow = Arc::new(tokio::sync::Notify::new());
        let req_count_srv = req_count.clone();
        let headers_sent_srv = headers_sent.clone();
        let release_slow_srv = release_slow.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let n = req_count_srv.fetch_add(1, Ordering::AcqRel);
                let headers_sent = headers_sent_srv.clone();
                let release_slow = release_slow_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    if n == 0 {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 8\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        headers_sent.notify_one();
                        release_slow.notified().await;
                        let _ = s.write_all(b"version1").await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: 8\r\nConnection: close\r\n\r\nversion2",
                            )
                            .await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "race_zone".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18262".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let mut cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("race_zone".into()),
            zone: Some(zone_cfg),
            ..Default::default()
        };
        cache_policy.valid.insert(200, Duration::from_secs(60));
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "cache-race".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let slow_get = tokio::spawn(raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ));
        headers_sent.notified().await;

        let fast_get = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(fast_get.ends_with("version2"), "{fast_get}");

        let hit_before = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            hit_before.contains("x-cache: HIT") && hit_before.ends_with("version2"),
            "{hit_before}"
        );

        release_slow.notify_one();
        let slow_resp = slow_get.await.unwrap();
        assert!(slow_resp.ends_with("version1"), "{slow_resp}");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let hit_after = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            hit_after.contains("x-cache: HIT") && hit_after.ends_with("version2"),
            "slow GET regressed cached entry to version1: {hit_after}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn successful_put_invalidates_cached_get_on_fast_and_full_paths() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let version = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let version_srv = version.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let version = version_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("PUT /item ") {
                        if text.contains("x-fail: 1") {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        } else {
                            version.store(2, Ordering::Release);
                            let _ = s
                                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    } else {
                        let body = format!("version{}", version.load(Ordering::Acquire));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "put_inval".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18263".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let mut cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("put_inval".into()),
            zone: Some(zone_cfg),
            ..Default::default()
        };
        cache_policy.valid.insert(200, Duration::from_secs(60));
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "put-cache".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        // Warm both zone and HTTP/1.1 fast-path worker cache with version1.
        let g1 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        // Error response (500) to PUT must NOT invalidate cache.
        let put_err = raw_http1_exchange(
            proxy_addr,
            "PUT /item HTTP/1.1\r\nHost: localhost\r\nx-fail: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        )
        .await;
        assert!(put_err.starts_with("HTTP/1.1 500"), "{put_err}");
        let g_still = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g_still.contains("x-cache: HIT") && g_still.ends_with("version1"),
            "{g_still}"
        );

        // Successful PUT (204) must invalidate both zone and worker hot cache.
        let put_ok = raw_http1_exchange(
            proxy_addr,
            "PUT /item HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\nversion2",
        )
        .await;
        assert!(put_ok.starts_with("HTTP/1.1 204"), "{put_ok}");

        let g3 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "GET after PUT 204 returned stale cache: {g3}"
        );
        let g4 = raw_http1_exchange(
            proxy_addr,
            "GET /item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g4.contains("x-cache: HIT") && g4.ends_with("version2"),
            "{g4}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn origin_response_expired_by_date_header_is_not_cached_as_fresh() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let seq_srv = seq.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let n = seq_srv.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let req = String::from_utf8_lossy(&buf);
                    if req.starts_with("GET /aged ") {
                        let date = httpdate::fmt_http_date(
                            std::time::SystemTime::now() - Duration::from_secs(20),
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date}\r\nCache-Control: max-age=60\r\nContent-Length: 4\r\nConnection: close\r\n\r\naged"
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let date = httpdate::fmt_http_date(
                            std::time::SystemTime::now() - Duration::from_secs(150),
                        );
                        let body = if n == 0 { "version1" } else { "version2" };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nDate: {date}\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "date_age".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18264".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let mut cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("date_age".into()),
            zone: Some(zone_cfg),
            ..Default::default()
        };
        cache_policy.valid.insert(200, Duration::from_secs(60));
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "date-age".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let r1 = raw_http1_exchange(
            proxy_addr,
            "GET /expired HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r1.ends_with("version1"), "{r1}");

        // Must NOT have been cached as fresh; second request hits origin for version2.
        let r2 = raw_http1_exchange(
            proxy_addr,
            "GET /expired HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r2.contains("x-cache: MISS") && r2.ends_with("version2"),
            "already-expired origin response was cached as fresh: {r2}"
        );

        // Partially aged response (Date 20s ago, max-age=60) reports apparent Age >= 20 on fast-path HIT.
        let a1 = raw_http1_exchange(
            proxy_addr,
            "GET /aged HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(a1.contains("x-cache: MISS"), "{a1}");
        let a2 = raw_http1_exchange(
            proxy_addr,
            "GET /aged HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let age: u64 = a2
            .lines()
            .find_map(|l| l.strip_prefix("age: "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        assert!(
            a2.contains("x-cache: HIT") && age >= 19,
            "expected HIT with apparent Age >= 19, got age={age}: {a2}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn must_revalidate_forbids_serving_stale_on_upstream_503() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let fail_srv = fail.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let fail = fail_srv.load(Ordering::Acquire);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if fail {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown",
                            )
                            .await;
                    } else if req.starts_with("GET /strict ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=1, must-revalidate\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstrict",
                            )
                            .await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nloose",
                            )
                            .await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "stale_mr".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18265".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("stale_mr".into()),
            zone: Some(zone_cfg),
            stale: vec!["http_503".into()],
            ..Default::default()
        };
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "stale-mr".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let s1 = raw_http1_exchange(
            proxy_addr,
            "GET /strict HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            s1.starts_with("HTTP/1.1 200 OK") && s1.ends_with("strict"),
            "{s1}"
        );
        let l1 = raw_http1_exchange(
            proxy_addr,
            "GET /loose HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            l1.starts_with("HTTP/1.1 200 OK") && l1.ends_with("loose"),
            "{l1}"
        );

        tokio::time::sleep(Duration::from_millis(1200)).await;
        fail.store(true, Ordering::Release);

        // must-revalidate entry must NOT be served stale as 200 STALE when origin returns 503.
        let s2 = raw_http1_exchange(
            proxy_addr,
            "GET /strict HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            s2.starts_with("HTTP/1.1 503"),
            "must-revalidate response wrongly served stale: {s2}"
        );

        // Control: entry without must-revalidate still serves 200 STALE under proxy_cache_use_stale http_503.
        let l2 = raw_http1_exchange(
            proxy_addr,
            "GET /loose HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            l2.starts_with("HTTP/1.1 200 OK")
                && l2.contains("x-cache: STALE")
                && l2.ends_with("loose"),
            "control without must-revalidate should serve STALE: {l2}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn rewrite_path_capture_into_query_percent_encodes_spaces_ampersand_and_plus() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let line = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    let uri = line.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        uri.len(),
                        uri
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let listen_addr: SocketAddr = "127.0.0.1:18266".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "rewrite-query".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/items/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    access_log: None,
                    rewrites: vec![crate::model::RewriteRule {
                        regex: crate::regex_util::BoundedRegex::compile(r"^/items/([^/]+)$", false)
                            .unwrap(),
                        replacement: "/lookup?name=$1".into(),
                        flag: crate::model::RewriteFlag::Break,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        for (input, expected) in [
            ("/items/North%20Lake", "/lookup?name=North%20Lake"),
            ("/items/R%26D", "/lookup?name=R%26D"),
            ("/items/A%2BB", "/lookup?name=A%2BB"),
            ("/items/plain", "/lookup?name=plain"),
        ] {
            let resp = raw_http1_exchange(
                proxy_addr,
                &format!("GET {input} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with(expected),
                "input {input} expected {expected}, got: {resp}"
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn custom_cache_key_with_request_header_invalidates_all_variants_on_put() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let version = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let version_srv = version.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let version = version_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("PUT /catalog ") {
                        version.store(2, Ordering::Release);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let lang = text
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("accept-language")
                                    .then(|| v.trim().to_owned())
                            })
                            .unwrap_or_else(|| "none".into());
                        let body = format!("{lang}-v{}", version.load(Ordering::Acquire));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "custom_key".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18267".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let mut cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("custom_key".into()),
            zone: Some(zone_cfg),
            key: "$scheme$proxy_host$request_uri$http_accept_language".into(),
            ..Default::default()
        };
        cache_policy.valid.insert(200, Duration::from_secs(60));
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "custom-cache-key".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let en1 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            en1.contains("x-cache: MISS") && en1.ends_with("en-v1"),
            "{en1}"
        );
        let fr1 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: fr\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            fr1.contains("x-cache: MISS") && fr1.ends_with("fr-v1"),
            "{fr1}"
        );

        // Confirm both variants are cached.
        let en_hit = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            en_hit.contains("x-cache: HIT") && en_hit.ends_with("en-v1"),
            "{en_hit}"
        );

        // PUT with Accept-Language: fr must invalidate BOTH fr and en cached variants.
        let put = raw_http1_exchange(
            proxy_addr,
            "PUT /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: fr\r\nContent-Length: 2\r\nConnection: close\r\n\r\nv2",
        )
        .await;
        assert!(put.starts_with("HTTP/1.1 204"), "{put}");

        let fr2 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: fr\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            fr2.contains("x-cache: MISS") && fr2.ends_with("fr-v2"),
            "{fr2}"
        );

        let en2 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: localhost\r\nAccept-Language: en\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            en2.contains("x-cache: MISS") && en2.ends_with("en-v2"),
            "en variant remained stale after fr PUT: {en2}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn s_maxage_forbids_serving_stale_on_upstream_503() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let fail_srv = fail.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let fail = fail_srv.load(Ordering::Acquire);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    if fail {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndown",
                            )
                            .await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nCache-Control: max-age=600, s-maxage=1\r\nContent-Length: 6\r\nConnection: close\r\n\r\nshared",
                            )
                            .await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "smaxage_stale".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18268".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "up".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "up".into(),
                "up".into(),
            )),
        );
        let cache_policy = crate::cache::Policy {
            configured: true,
            cache: Some("smaxage_stale".into()),
            zone: Some(zone_cfg),
            stale: vec!["http_503".into()],
            ..Default::default()
        };
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(crate::model::Route {
                id: "smaxage-stale".into(),
                metrics: Default::default(),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/".into()),
                action: Action::Proxy {
                    backend: "up".into(),
                    uri: None,
                },
                settings: crate::model::Settings {
                    proxy: cache_policy,
                    access_log: None,
                    response_headers: vec![crate::model::AddedHeader {
                        name: "X-Cache".into(),
                        value: "$upstream_cache_status".into(),
                        always: true,
                    }],
                    ..Default::default()
                },
                script: None,
                plugin_config: None,
                allowed_backends: BTreeMap::from([("up".into(), "up".into())]),
            })],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let r1 = raw_http1_exchange(
            proxy_addr,
            "GET /shared HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("shared"),
            "{r1}"
        );

        tokio::time::sleep(Duration::from_millis(1200)).await;
        fail.store(true, Ordering::Release);

        let r2 = raw_http1_exchange(
            proxy_addr,
            "GET /shared HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            r2.starts_with("HTTP/1.1 503"),
            "expired s-maxage entry wrongly served stale 200: {r2}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn h2c_upgrade_initial_request_uses_rewritten_decoded_limits_and_gateway_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // --- Part A: rewrite + percent-encoded path route body limit ---
        let listen_addr: SocketAddr = "127.0.0.1:18269".parse().unwrap();
        let lcfg = crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![lcfg.clone()]);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            rewrites: vec![crate::model::RewriteRule {
                regex: crate::regex_util::BoundedRegex::compile(r"^/submit$", false).unwrap(),
                replacement: "/upload".into(),
                flag: crate::model::RewriteFlag::Last,
            }],
            routes: vec![
                Arc::new(crate::model::Route {
                    id: "default-small".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/".into()),
                    action: Action::Return {
                        status: 200,
                        text: "default".into(),
                    },
                    settings: crate::model::Settings {
                        max_body: 4,
                        access_log: None,
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::new(),
                }),
                Arc::new(crate::model::Route {
                    id: "upload-large".into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::NginxPrefix("/upload".into()),
                    action: Action::Return {
                        status: 200,
                        text: "uploaded".into(),
                    },
                    settings: crate::model::Settings {
                        max_body: 512 * 1024,
                        access_log: None,
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::new(),
                }),
            ],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let listener = super::super::Listener::for_test(shared, lcfg.clone());

        let send_h2c = |listener: Arc<super::super::Listener>, raw_req: Vec<u8>| async move {
            let conn = Arc::new(super::super::io::Connection::default());
            let (_tx, rx) = tokio::sync::watch::channel(false);
            let (mut client_io, server_io) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let service =
                    hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                        let listener = listener.clone();
                        let conn = conn.clone();
                        let rx = rx.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                super::super::h2c::upgrade(
                                    listener,
                                    req,
                                    "127.0.0.1:50000".parse().unwrap(),
                                    conn,
                                    rx,
                                )
                                .await,
                            )
                        }
                    });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
                    .with_upgrades()
                    .await;
            });
            client_io.write_all(&raw_req).await.unwrap();
            let mut buf = vec![0u8; 1024];
            let n = client_io.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            drop(client_io);
            let _ = server.await;
            head
        };

        for path in ["/submit", "/upl%6fad"] {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 16\r\n\r\n0123456789abcdef"
            );
            let resp = send_h2c(listener.clone(), req.into_bytes()).await;
            assert!(
                resp.starts_with("HTTP/1.1 101 Switching Protocols"),
                "h2c POST {path} should upgrade after matching /upload (512 KiB), got: {resp}"
            );
        }
        // Control: unrewritten default route still enforces max_body = 4 -> 413.
        let req_default = "POST /other HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
        let resp_default = send_h2c(listener, req_default.as_bytes().to_vec()).await;
        assert!(
            resp_default.starts_with("HTTP/1.1 413"),
            "default route should enforce 4-byte limit, got: {resp_default}"
        );

        // --- Part B: Gateway total request deadline covers h2c initial body collection ---
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let hits_srv = upstream_hits.clone();
        let up_srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                hits_srv.fetch_add(1, Ordering::AcqRel);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let gw_addr: SocketAddr = "127.0.0.1:18270".parse().unwrap();
        let gw_lcfg = crate::model::Listener {
            address: gw_addr,
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut gw_snap = crate::model::RuntimeSnapshot::empty(vec![gw_lcfg.clone()]);
        gw_snap.backends.insert(
            "svc".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "svc".into(),
                "svc".into(),
            )),
        );
        let mut gw_policy = crate::gateway::Policy {
            backends: vec![(Some("svc".into()), 1)],
            ..Default::default()
        };
        gw_policy.timeouts.request = Some(Duration::from_millis(100));
        let gw_route = Arc::new(crate::model::Route {
            id: "gw-deadline".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/gw".into()),
            action: Action::Unavailable,
            settings: crate::model::Settings {
                gateway: Some(gw_policy),
                access_log: None,
                ..Default::default()
            },
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("svc".into(), "svc".into())]),
        });
        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: gw_addr,
            hostname: String::new(),
            entries: vec![crate::gateway::routes::Entry {
                hostname: String::new(),
                matcher: crate::gateway::spec::Match {
                    path: Some(crate::gateway::spec::Path {
                        type_: "PathPrefix".into(),
                        value: "/gw".into(),
                    }),
                    method: Some(serde_json::json!("POST")),
                    ..Default::default()
                },
                grpc: false,
                order: (
                    "2026-01-01T00:00:00Z".into(),
                    "default".into(),
                    "gw".into(),
                    0,
                    0,
                ),
                route_id: gw_route.id.clone(),
                route: gw_route.clone(),
            }],
        }];
        gw_snap.gateway = Some(routing);
        gw_snap.hosts.push(crate::model::VirtualHost {
            listener: gw_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![gw_route],
            rewrites: vec![],
        });
        gw_snap.reindex();
        let gw_shared = crate::runtime::Shared::for_test(gw_snap);
        let gw_listener = super::super::Listener::for_test(gw_shared, gw_lcfg);

        let conn = Arc::new(super::super::io::Connection::default());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let (mut client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let listener = gw_listener.clone();
                let conn = conn.clone();
                let rx = rx.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        super::super::h2c::upgrade(
                            listener,
                            req,
                            "127.0.0.1:50000".parse().unwrap(),
                            conn,
                            rx,
                        )
                        .await,
                    )
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(server_io), service)
                .with_upgrades()
                .await;
        });

        // Send headers only, then stall longer than the 100ms Gateway request deadline.
        client_io
            .write_all(
                b"POST /gw HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\nContent-Length: 4\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_millis(500), client_io.read(&mut buf))
            .await
            .expect("expected 504 before stalling body")
            .unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 504"),
            "expected 504 after Gateway request deadline during h2c body read, got: {resp}"
        );
        assert_eq!(
            upstream_hits.load(Ordering::Acquire),
            0,
            "timed-out h2c request must not reach upstream"
        );
        drop(client_io);
        let _ = server.await;
        up_srv.abort();
    }

    #[tokio::test]
    async fn gateway_url_rewrite_isolates_default_cache_keys_and_hostname_rewrites() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let req_path = text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let req_host = text
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let body = format!("{req_host}{req_path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "gw-rewrite-cache".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18275".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "catalog".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog.default.svc".into(),
                "catalog.default.svc:80".into(),
            )),
        );

        let make_rule =
            |id: &str, tier: &str, rule_idx: usize, rewrite: crate::gateway::spec::Rewrite| {
                let mut settings = crate::model::Settings::default();
                settings.proxy.cache = Some("gw-rewrite-cache".into());
                settings.proxy.zone = Some(zone_cfg.clone());
                settings.response_headers.push(crate::model::AddedHeader {
                    name: "X-Cache".into(),
                    value: "$upstream_cache_status".into(),
                    always: true,
                });
                settings.gateway = Some(crate::gateway::Policy {
                    backends: vec![(Some("catalog".into()), 1)],
                    rewrite: Some(rewrite),
                    ..Default::default()
                });
                let route = Arc::new(crate::model::Route {
                    id: id.into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::IngressPrefix("/catalog".into()),
                    action: Action::Unavailable,
                    settings,
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::from([("catalog".into(), "catalog".into())]),
                });
                let entry = crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/catalog".into(),
                        }),
                        headers: vec![crate::gateway::spec::NamedMatch {
                            type_: "Exact".into(),
                            name: "x-tier".into(),
                            value: tier.into(),
                        }],
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "catalog".into(),
                        rule_idx,
                        0,
                    ),
                    route_id: route.id.clone(),
                    route: route.clone(),
                };
                (route, entry)
            };

        let (r_retail, e_retail) = make_rule(
            "gw-retail",
            "retail",
            0,
            crate::gateway::spec::Rewrite {
                hostname: None,
                path: Some(crate::gateway::spec::PathModifier {
                    type_: "ReplaceFullPath".into(),
                    replace_full_path: Some("/retail".into()),
                    replace_prefix_match: None,
                }),
            },
        );
        let (r_wholesale, e_wholesale) = make_rule(
            "gw-wholesale",
            "wholesale",
            1,
            crate::gateway::spec::Rewrite {
                hostname: None,
                path: Some(crate::gateway::spec::PathModifier {
                    type_: "ReplaceFullPath".into(),
                    replace_full_path: Some("/wholesale".into()),
                    replace_prefix_match: None,
                }),
            },
        );
        let (r_host_a, e_host_a) = make_rule(
            "gw-host-a",
            "host-a",
            2,
            crate::gateway::spec::Rewrite {
                hostname: Some("a.internal".into()),
                path: None,
            },
        );
        let (r_host_b, e_host_b) = make_rule(
            "gw-host-b",
            "host-b",
            3,
            crate::gateway::spec::Rewrite {
                hostname: Some("b.internal".into()),
                path: None,
            },
        );

        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![e_retail, e_wholesale, e_host_a, e_host_b],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![r_retail, r_wholesale, r_host_a, r_host_b],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let req = |tier: &str| {
            format!(
                "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nX-Tier: {tier}\r\nConnection: close\r\n\r\n"
            )
        };

        let r1 = raw_http1_exchange(proxy_addr, &req("retail")).await;
        assert!(
            r1.contains("x-cache: MISS") && r1.ends_with("shop.test/retail"),
            "{r1}"
        );
        let r2 = raw_http1_exchange(proxy_addr, &req("retail")).await;
        assert!(
            r2.contains("x-cache: HIT") && r2.ends_with("shop.test/retail"),
            "{r2}"
        );

        // Wholesale rule rewrites the same /catalog to /wholesale and must not hit /retail cache.
        let w1 = raw_http1_exchange(proxy_addr, &req("wholesale")).await;
        assert!(
            w1.contains("x-cache: MISS") && w1.ends_with("shop.test/wholesale"),
            "wholesale must not receive cached retail response: {w1}"
        );
        let w2 = raw_http1_exchange(proxy_addr, &req("wholesale")).await;
        assert!(
            w2.contains("x-cache: HIT") && w2.ends_with("shop.test/wholesale"),
            "{w2}"
        );

        // Hostname-only rewrites on the same /catalog and Service must also be isolated.
        let ha = raw_http1_exchange(proxy_addr, &req("host-a")).await;
        assert!(
            ha.contains("x-cache: MISS") && ha.ends_with("a.internal/catalog"),
            "{ha}"
        );
        let hb = raw_http1_exchange(proxy_addr, &req("host-b")).await;
        assert!(
            hb.contains("x-cache: MISS") && hb.ends_with("b.internal/catalog"),
            "host-b must not receive cached host-a response: {hb}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn gateway_split_read_write_routes_invalidate_get_cache_on_put() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let version = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let version_srv = version.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let version = version_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("PUT /catalog ") {
                        version.store(2, Ordering::Release);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let body = format!("version{}", version.load(Ordering::Acquire));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "gw-split-rw".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18276".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "catalog".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog.default.svc".into(),
                "catalog.default.svc:80".into(),
            )),
        );

        let mut get_settings = crate::model::Settings::default();
        get_settings.proxy.cache = Some("gw-split-rw".into());
        get_settings.proxy.zone = Some(zone_cfg);
        get_settings
            .response_headers
            .push(crate::model::AddedHeader {
                name: "X-Cache".into(),
                value: "$upstream_cache_status".into(),
                always: true,
            });
        get_settings.gateway = Some(crate::gateway::Policy {
            backends: vec![(Some("catalog".into()), 1)],
            ..Default::default()
        });
        let get_route = Arc::new(crate::model::Route {
            id: "gw-get".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/catalog".into()),
            action: Action::Unavailable,
            settings: get_settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("catalog".into(), "catalog".into())]),
        });

        // Separate PUT route with default settings (no cache zone configured).
        let put_settings = crate::model::Settings {
            gateway: Some(crate::gateway::Policy {
                backends: vec![(Some("catalog".into()), 1)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let put_route = Arc::new(crate::model::Route {
            id: "gw-put".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/catalog".into()),
            action: Action::Unavailable,
            settings: put_settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("catalog".into(), "catalog".into())]),
        });

        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/catalog".into(),
                        }),
                        method: Some(serde_json::json!("GET")),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "get-route".into(),
                        0,
                        0,
                    ),
                    route_id: get_route.id.clone(),
                    route: get_route.clone(),
                },
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/catalog".into(),
                        }),
                        method: Some(serde_json::json!("PUT")),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "put-route".into(),
                        0,
                        0,
                    ),
                    route_id: put_route.id.clone(),
                    route: put_route.clone(),
                },
            ],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![get_route, put_route],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let g1 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        let put = raw_http1_exchange(
            proxy_addr,
            "PUT /catalog HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nv2",
        )
        .await;
        assert!(put.starts_with("HTTP/1.1 204"), "{put}");

        let g3 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "PUT on uncached route must invalidate GET route cache: {g3}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn gateway_split_services_for_same_resource_invalidate_get_cache_on_put() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let version = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let version_srv = version.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let version = version_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("PUT /catalog ") {
                        version.store(2, Ordering::Release);
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let body = format!("version{}", version.load(Ordering::Acquire));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "gw-split-svc".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18277".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        // Two distinct Service backends pointing at the same upstream address/port.
        snapshot.backends.insert(
            "catalog-read".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog-read.default.svc".into(),
                "catalog-read.default.svc:80".into(),
            )),
        );
        snapshot.backends.insert(
            "catalog-write".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog-write.default.svc".into(),
                "catalog-write.default.svc:80".into(),
            )),
        );

        let mut get_settings = crate::model::Settings::default();
        get_settings.proxy.cache = Some("gw-split-svc".into());
        get_settings.proxy.zone = Some(zone_cfg);
        get_settings
            .response_headers
            .push(crate::model::AddedHeader {
                name: "X-Cache".into(),
                value: "$upstream_cache_status".into(),
                always: true,
            });
        get_settings.gateway = Some(crate::gateway::Policy {
            backends: vec![(Some("catalog-read".into()), 1)],
            ..Default::default()
        });
        let get_route = Arc::new(crate::model::Route {
            id: "gw-read-svc".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/catalog".into()),
            action: Action::Unavailable,
            settings: get_settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("catalog-read".into(), "catalog-read".into())]),
        });

        let put_settings = crate::model::Settings {
            gateway: Some(crate::gateway::Policy {
                backends: vec![(Some("catalog-write".into()), 1)],
                ..Default::default()
            }),
            ..Default::default()
        };
        let put_route = Arc::new(crate::model::Route {
            id: "gw-write-svc".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/catalog".into()),
            action: Action::Unavailable,
            settings: put_settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("catalog-write".into(), "catalog-write".into())]),
        });

        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/catalog".into(),
                        }),
                        method: Some(serde_json::json!("GET")),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "read".into(),
                        0,
                        0,
                    ),
                    route_id: get_route.id.clone(),
                    route: get_route.clone(),
                },
                crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: "/catalog".into(),
                        }),
                        method: Some(serde_json::json!("PUT")),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "write".into(),
                        0,
                        0,
                    ),
                    route_id: put_route.id.clone(),
                    route: put_route.clone(),
                },
            ],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![get_route, put_route],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let g1 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        let put = raw_http1_exchange(
            proxy_addr,
            "PUT /catalog HTTP/1.1\r\nHost: shop.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nv2",
        )
        .await;
        assert!(put.starts_with("HTTP/1.1 204"), "{put}");

        let g3 = raw_http1_exchange(
            proxy_addr,
            "GET /catalog HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "PUT via different Service must invalidate cached GET for same client resource: {g3}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn gateway_url_rewrite_and_redirect_do_not_double_encode_percent_escapes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let req_path = text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match req_path {
                        "/reports/Q1%20summary"
                        | "/reports/Q1%20dir/sub%20file"
                        | "/reports/Q1%20dir/lit%2520file" => ("200 OK", req_path),
                        _ => ("404 Not Found", req_path),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let listen_addr: SocketAddr = "127.0.0.1:18278".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "reports".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "reports.default.svc".into(),
                "reports.default.svc:80".into(),
            )),
        );

        let make_gw_route =
            |id: &str, prefix: &str, rule_idx: usize, policy: crate::gateway::Policy| {
                let route = Arc::new(crate::model::Route {
                    id: id.into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::IngressPrefix(prefix.into()),
                    action: Action::Unavailable,
                    settings: crate::model::Settings {
                        gateway: Some(policy),
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::from([("reports".into(), "reports".into())]),
                });
                let entry = crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: prefix.into(),
                        }),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "reports".into(),
                        rule_idx,
                        0,
                    ),
                    route_id: route.id.clone(),
                    route: route.clone(),
                };
                (route, entry)
            };

        let (r_full, e_full) = make_gw_route(
            "gw-rw-full",
            "/full",
            0,
            crate::gateway::Policy {
                backends: vec![(Some("reports".into()), 1)],
                rewrite: Some(crate::gateway::spec::Rewrite {
                    hostname: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplaceFullPath".into(),
                        replace_full_path: Some("/reports/Q1%20summary".into()),
                        replace_prefix_match: None,
                    }),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );
        let (r_prefix, e_prefix) = make_gw_route(
            "gw-rw-prefix",
            "/old",
            1,
            crate::gateway::Policy {
                backends: vec![(Some("reports".into()), 1)],
                rewrite: Some(crate::gateway::spec::Rewrite {
                    hostname: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplacePrefixMatch".into(),
                        replace_full_path: None,
                        replace_prefix_match: Some("/reports/Q1%20dir".into()),
                    }),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );
        let (r_redir_full, e_redir_full) = make_gw_route(
            "gw-redir-full",
            "/redir-full",
            2,
            crate::gateway::Policy {
                redirect: Some(crate::gateway::spec::Redirect {
                    scheme: None,
                    hostname: None,
                    port: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplaceFullPath".into(),
                        replace_full_path: Some("/reports/Q1%20summary".into()),
                        replace_prefix_match: None,
                    }),
                    status_code: Some(302),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );
        let (r_redir_prefix, e_redir_prefix) = make_gw_route(
            "gw-redir-prefix",
            "/redir-prefix",
            3,
            crate::gateway::Policy {
                redirect: Some(crate::gateway::spec::Redirect {
                    scheme: None,
                    hostname: None,
                    port: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplacePrefixMatch".into(),
                        replace_full_path: None,
                        replace_prefix_match: Some("/reports/Q1%20dir".into()),
                    }),
                    status_code: Some(302),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );

        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![e_full, e_prefix, e_redir_full, e_redir_prefix],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![r_full, r_prefix, r_redir_full, r_redir_prefix],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let resp_full = raw_http1_exchange(
            proxy_addr,
            "GET /full HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_full.starts_with("HTTP/1.1 200 OK")
                && resp_full.ends_with("/reports/Q1%20summary"),
            "ReplaceFullPath double-encoded percent escape: {resp_full}"
        );

        let resp_prefix = raw_http1_exchange(
            proxy_addr,
            "GET /old/sub%20file HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_prefix.starts_with("HTTP/1.1 200 OK")
                && resp_prefix.ends_with("/reports/Q1%20dir/sub%20file"),
            "ReplacePrefixMatch double-encoded prefix or mis-encoded suffix: {resp_prefix}"
        );

        // Literal %20 in client path (/old/lit%2520file -> decoded /old/lit%20file) must still encode once to %2520.
        let resp_lit = raw_http1_exchange(
            proxy_addr,
            "GET /old/lit%2520file HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_lit.starts_with("HTTP/1.1 200 OK")
                && resp_lit.ends_with("/reports/Q1%20dir/lit%2520file"),
            "ReplacePrefixMatch failed to preserve single encoding of literal percent in suffix: {resp_lit}"
        );

        let redir_full = raw_http1_exchange(
            proxy_addr,
            "GET /redir-full HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            redir_full.starts_with("HTTP/1.1 302")
                && redir_full.contains("location: http://shop.test/reports/Q1%20summary\r\n"),
            "RequestRedirect ReplaceFullPath double-encoded Location: {redir_full}"
        );

        let redir_prefix = raw_http1_exchange(
            proxy_addr,
            "GET /redir-prefix/sub%20file HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            redir_prefix.starts_with("HTTP/1.1 302")
                && redir_prefix
                    .contains("location: http://shop.test/reports/Q1%20dir/sub%20file\r\n"),
            "RequestRedirect ReplacePrefixMatch double-encoded Location: {redir_prefix}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn static_file_if_match_rejects_stale_etag_on_range_and_plain_get_with_412() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("asset.bin");
        std::fs::write(&file_path, b"AAAABBBB").unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:18279".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let route = Arc::new(crate::model::Route {
            id: "static-if-match".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::NginxPrefix("/".into()),
            action: Action::Static,
            settings: crate::model::Settings {
                root: dir.path().to_path_buf(),
                access_log: None,
                ..Default::default()
            },
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::new(),
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![route],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let first = raw_http1_exchange(
            proxy_addr,
            "GET /asset.bin HTTP/1.1\r\nHost: static.test\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            first.starts_with("HTTP/1.1 206") && first.ends_with("AAAA"),
            "{first}"
        );
        let etag_v1 = first
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("etag").then(|| v.trim().to_owned())
            })
            .expect("missing ETag");

        // Atomically replace with CCCCDDDD.
        let tmp = dir.path().join("asset.tmp");
        std::fs::write(&tmp, b"CCCCDDDD").unwrap();
        std::fs::rename(&tmp, &file_path).unwrap();

        // Range request with stale If-Match must return 412 (never 206 DDDD).
        let stale_range = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /asset.bin HTTP/1.1\r\nHost: static.test\r\nIf-Match: {etag_v1}\r\nRange: bytes=4-7\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            stale_range.starts_with("HTTP/1.1 412"),
            "stale If-Match with Range must return 412, got: {stale_range}"
        );

        // Plain GET (without Range) with stale If-Match must also bypass fast path and return 412.
        let stale_plain = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /asset.bin HTTP/1.1\r\nHost: static.test\r\nIf-Match: {etag_v1}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            stale_plain.starts_with("HTTP/1.1 412"),
            "stale If-Match on plain GET must return 412, got: {stale_plain}"
        );
    }

    #[tokio::test]
    async fn gateway_prefix_rewrite_and_host_redirect_preserve_encoded_slashes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let req_path = text
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = if req_path == "/archive/acct%2F42" {
                        ("200 OK", req_path)
                    } else {
                        ("404 Not Found", req_path)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let listen_addr: SocketAddr = "127.0.0.1:18280".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "archive".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "archive.default.svc".into(),
                "archive.default.svc:80".into(),
            )),
        );

        let make_route =
            |id: &str, prefix: &str, rule_idx: usize, policy: crate::gateway::Policy| {
                let route = Arc::new(crate::model::Route {
                    id: id.into(),
                    metrics: Default::default(),
                    tenant: None,
                    rollout: None,
                    matcher: PathMatch::IngressPrefix(prefix.into()),
                    action: Action::Unavailable,
                    settings: crate::model::Settings {
                        gateway: Some(policy),
                        ..Default::default()
                    },
                    script: None,
                    plugin_config: None,
                    allowed_backends: BTreeMap::from([("archive".into(), "archive".into())]),
                });
                let entry = crate::gateway::routes::Entry {
                    hostname: String::new(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: prefix.into(),
                        }),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "archive".into(),
                        rule_idx,
                        0,
                    ),
                    route_id: route.id.clone(),
                    route: route.clone(),
                };
                (route, entry)
            };

        let (r_rw, e_rw) = make_route(
            "gw-prefix-slash",
            "/prefix",
            0,
            crate::gateway::Policy {
                backends: vec![(Some("archive".into()), 1)],
                rewrite: Some(crate::gateway::spec::Rewrite {
                    hostname: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplacePrefixMatch".into(),
                        replace_full_path: None,
                        replace_prefix_match: Some("/archive".into()),
                    }),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );
        let (r_host_redir, e_host_redir) = make_route(
            "gw-host-redir",
            "/keep",
            1,
            crate::gateway::Policy {
                redirect: Some(crate::gateway::spec::Redirect {
                    scheme: None,
                    hostname: Some("moved.test".into()),
                    port: None,
                    path: None,
                    status_code: Some(302),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );
        let (r_prefix_redir, e_prefix_redir) = make_route(
            "gw-prefix-redir",
            "/redir-prefix",
            2,
            crate::gateway::Policy {
                redirect: Some(crate::gateway::spec::Redirect {
                    scheme: None,
                    hostname: Some("moved.test".into()),
                    port: None,
                    path: Some(crate::gateway::spec::PathModifier {
                        type_: "ReplacePrefixMatch".into(),
                        replace_full_path: None,
                        replace_prefix_match: Some("/archive".into()),
                    }),
                    status_code: Some(302),
                }),
                listener_port: 80,
                ..Default::default()
            },
        );

        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![e_rw, e_host_redir, e_prefix_redir],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![r_rw, r_host_redir, r_prefix_redir],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let resp_rw = raw_http1_exchange(
            proxy_addr,
            "GET /prefix/acct%2F42 HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_rw.starts_with("HTTP/1.1 200 OK") && resp_rw.ends_with("/archive/acct%2F42"),
            "ReplacePrefixMatch decoded %2F in suffix: {resp_rw}"
        );

        let resp_enc_prefix = raw_http1_exchange(
            proxy_addr,
            "GET /pre%66ix/acct%2F42 HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_enc_prefix.starts_with("HTTP/1.1 200 OK")
                && resp_enc_prefix.ends_with("/archive/acct%2F42"),
            "encoded prefix rewrite lost %2F in suffix: {resp_enc_prefix}"
        );

        let resp_host = raw_http1_exchange(
            proxy_addr,
            "GET /keep/acct%2F42?x=1 HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_host.starts_with("HTTP/1.1 302")
                && resp_host.contains("location: http://moved.test/keep/acct%2F42?x=1\r\n"),
            "host-only redirect decoded %2F: {resp_host}"
        );

        let resp_predir = raw_http1_exchange(
            proxy_addr,
            "GET /redir-prefix/acct%2F42 HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp_predir.starts_with("HTTP/1.1 302")
                && resp_predir.contains("location: http://moved.test/archive/acct%2F42\r\n"),
            "prefix redirect decoded %2F: {resp_predir}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn write_location_relative_and_full_url_with_port_invalidate_cached_entry() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let version = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let next_location = Arc::new(std::sync::Mutex::new(String::from("item")));
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let version_srv = version.clone();
        let location_srv = next_location.clone();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = upstream.accept().await {
                let version = version_srv.clone();
                let location = location_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.starts_with("POST /catalog/edit ") {
                        version.fetch_add(1, Ordering::AcqRel);
                        let loc = location.lock().unwrap().clone();
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    } else {
                        let body = format!("version{}", version.load(Ordering::Acquire));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "loc-inval".into(),
            path: cache_dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
            levels: vec![1, 2],
        };
        let listen_addr: SocketAddr = "127.0.0.1:18281".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "catalog".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog".into(),
                "catalog".into(),
            )),
        );
        let mut settings = crate::model::Settings::default();
        settings.proxy.cache = Some("loc-inval".into());
        settings.proxy.zone = Some(zone_cfg);
        settings.response_headers.push(crate::model::AddedHeader {
            name: "X-Cache".into(),
            value: "$upstream_cache_status".into(),
            always: true,
        });
        let route = Arc::new(crate::model::Route {
            id: "catalog".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::NginxPrefix("/catalog".into()),
            action: Action::Proxy {
                backend: "catalog".into(),
                uri: None,
            },
            settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("catalog".into(), "catalog".into())]),
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![route],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;
        let host_with_port = format!("127.0.0.1:{}", proxy_addr.port());

        // Warm /catalog/item -> version1.
        let g1 = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /catalog/item HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /catalog/item HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        // 1. Relative Location "item" from POST /catalog/edit resolves to /catalog/item -> invalidates.
        *next_location.lock().unwrap() = "item".into();
        let p1 = raw_http1_exchange(
            proxy_addr,
            &format!("POST /catalog/edit HTTP/1.1\r\nHost: {host_with_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(p1.starts_with("HTTP/1.1 201"), "{p1}");
        let g3 = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /catalog/item HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "relative Location must invalidate resolved sibling URI: {g3}"
        );

        // 2. Full same-origin URL with explicit listening port -> invalidates.
        *next_location.lock().unwrap() = format!("http://{host_with_port}/catalog/item");
        let p2 = raw_http1_exchange(
            proxy_addr,
            &format!("POST /catalog/edit HTTP/1.1\r\nHost: {host_with_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(p2.starts_with("HTTP/1.1 201"), "{p2}");
        let g4 = raw_http1_exchange(
            proxy_addr,
            &format!(
                "GET /catalog/item HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            g4.contains("x-cache: MISS") && g4.ends_with("version3"),
            "full same-origin Location with port must invalidate cache: {g4}"
        );

        // 3. Cross-origin and cross-port Location URLs must NOT invalidate cached version3.
        for foreign in [
            format!("http://evil.test:{}/catalog/item", proxy_addr.port()),
            "http://127.0.0.1:9999/catalog/item".to_owned(),
        ] {
            *next_location.lock().unwrap() = foreign;
            let p_foreign = raw_http1_exchange(
                proxy_addr,
                &format!("POST /catalog/edit HTTP/1.1\r\nHost: {host_with_port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(p_foreign.starts_with("HTTP/1.1 201"), "{p_foreign}");
            let g_cached = raw_http1_exchange(
                proxy_addr,
                &format!("GET /catalog/item HTTP/1.1\r\nHost: {host_with_port}\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(
                g_cached.contains("x-cache: HIT") && g_cached.ends_with("version3"),
                "foreign-origin Location must not invalidate cache: {g_cached}"
            );
        }

        srv.abort();
    }

    #[tokio::test]
    async fn http2_gateway_vary_host_isolates_sites_and_preserves_explicit_port_upstream() {
        use http_body_util::BodyExt;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = upstream.accept().await else {
                    break;
                };
                let hits = hits_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let host = req
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("host").then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    hits.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = if path == "/report" {
                        if host == "reports.example:8080" {
                            ("200 OK", format!("report-ok:{host}"))
                        } else {
                            ("404 Not Found", format!("wrong-host:{host}"))
                        }
                    } else {
                        ("200 OK", format!("site:{host}"))
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nVary: Host\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let zone_cfg = crate::cache::ZoneConfig {
            name: "h2-vary-host".into(),
            path: dir.path().to_path_buf(),
            levels: vec![1, 2],
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(60),
        };
        let listen_addr: SocketAddr = "127.0.0.1:18282".parse().unwrap();
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        snapshot.backends.insert(
            "gw:catalog".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "catalog.default.svc".into(),
                "catalog.default.svc:80".into(),
            )),
        );

        let gw_policy = crate::gateway::Policy {
            backends: vec![(Some("gw:catalog".into()), 1)],
            listener_port: 80,
            ..Default::default()
        };
        let mut cached_settings = crate::model::Settings {
            gateway: Some(gw_policy.clone()),
            ..Default::default()
        };
        cached_settings.proxy.cache = Some("h2-vary-host".into());
        cached_settings.proxy.zone = Some(zone_cfg);
        cached_settings
            .response_headers
            .push(crate::model::AddedHeader {
                name: "X-Cache".into(),
                value: "$upstream_cache_status".into(),
                always: true,
            });
        let cached_route = Arc::new(crate::model::Route {
            id: "gw-catalog".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/catalog".into()),
            action: Action::Unavailable,
            settings: cached_settings,
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("gw:catalog".into(), "gw:catalog".into())]),
        });
        let report_route = Arc::new(crate::model::Route {
            id: "gw-report".into(),
            metrics: Default::default(),
            tenant: None,
            rollout: None,
            matcher: PathMatch::IngressPrefix("/report".into()),
            action: Action::Unavailable,
            settings: crate::model::Settings {
                gateway: Some(gw_policy),
                ..Default::default()
            },
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::from([("gw:catalog".into(), "gw:catalog".into())]),
        });
        let make_entry =
            |host: &str, prefix: &str, rule_idx: usize, route: Arc<crate::model::Route>| {
                crate::gateway::routes::Entry {
                    hostname: host.into(),
                    matcher: crate::gateway::spec::Match {
                        path: Some(crate::gateway::spec::Path {
                            type_: "PathPrefix".into(),
                            value: prefix.into(),
                        }),
                        ..Default::default()
                    },
                    grpc: false,
                    order: (
                        "2026-01-01T00:00:00Z".into(),
                        "default".into(),
                        "catalog".into(),
                        rule_idx,
                        0,
                    ),
                    route_id: route.id.clone(),
                    route,
                }
            };
        let mut routing = crate::gateway::routes::Routing::default();
        routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries: vec![
                make_entry("en.catalog.test", "/catalog", 0, cached_route.clone()),
                make_entry("fr.catalog.test", "/catalog", 1, cached_route.clone()),
                make_entry("reports.example", "/report", 2, report_route.clone()),
            ],
        }];
        snapshot.gateway = Some(routing);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes: vec![cached_route, report_route],
            rewrites: vec![],
        });
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .handshake(hyper_util::rt::TokioIo::new(tcp))
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let send_h2 = |sender: &mut hyper::client::conn::http2::SendRequest<
            http_body_util::Empty<bytes::Bytes>,
        >,
                       uri: &str| {
            let req = http::Request::builder()
                .version(http::Version::HTTP_2)
                .method(http::Method::GET)
                .uri(uri)
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap();
            let fut = sender.send_request(req);
            async move {
                let resp = fut.await.unwrap();
                let status = resp.status().as_u16();
                let cache = resp
                    .headers()
                    .get("x-cache")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let body = String::from_utf8(
                    resp.into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .to_vec(),
                )
                .unwrap();
                (status, cache, body)
            }
        };

        // Part A (P1 · 1): HTTP/2 :authority without Host header must isolate Vary: Host entries.
        let r1 = send_h2(&mut sender, "http://en.catalog.test/catalog").await;
        assert_eq!(r1, (200, "MISS".into(), "site:en.catalog.test".into()));
        let r2 = send_h2(&mut sender, "http://fr.catalog.test/catalog").await;
        assert_eq!(
            r2,
            (200, "MISS".into(), "site:fr.catalog.test".into()),
            "HTTP/2 Vary: Host must not serve en.catalog.test response to fr.catalog.test"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let r3 = send_h2(&mut sender, "http://en.catalog.test/catalog").await;
        assert_eq!(r3, (200, "HIT".into(), "site:en.catalog.test".into()));
        let r4 = send_h2(&mut sender, "http://fr.catalog.test/catalog").await;
        assert_eq!(r4, (200, "HIT".into(), "site:fr.catalog.test".into()));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Part B (P1 · 5): HTTP/2 Gateway forwarding without hostname rewrite preserves :authority port.
        let r5 = send_h2(&mut sender, "http://reports.example:8080/report").await;
        assert_eq!(
            r5,
            (200, String::new(), "report-ok:reports.example:8080".into()),
            "HTTP/2 upstream Host must preserve explicit port from :authority"
        );
        let h1 = raw_http1_exchange(
            proxy_addr,
            "GET /report HTTP/1.1\r\nHost: reports.example:8080\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            h1.starts_with("HTTP/1.1 200") && h1.ends_with("report-ok:reports.example:8080"),
            "{h1}"
        );

        conn_task.abort();
        srv.abort();
    }
}
