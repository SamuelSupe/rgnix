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
    if let Some(selected) = super::plain::select(
        listener,
        &request,
        connection.tls,
        connection.sni.as_deref(),
    ) && let Some(permit_shard) = listener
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
    if let Some(selected) = super::plain::select(
        listener,
        &request,
        connection.tls,
        connection.sni.as_deref(),
    ) && let Some(permit_shard) = listener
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
    let mut request = request;
    crate::proxy::validate_connection_header(request.headers())?;
    if matches!(
        request.version(),
        http::Version::HTTP_10 | http::Version::HTTP_11
    ) {
        crate::proxy::validate_request_transfer_encoding(request.headers())?;
    } else if request.headers().contains_key(header::CONTENT_LENGTH) {
        // Validate and deduplicate Content-Length on HTTP/2 and HTTP/3 requests so
        // conflicting/malformed CL headers cannot be forwarded onto pooled HTTP/1.1 upstreams.
        let mut parsed_cl: Option<u64> = None;
        for val in request.headers().get_all(header::CONTENT_LENGTH) {
            let s = val
                .to_str()
                .map_err(|_| error(400, "invalid Content-Length header"))?;
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(error(400, "invalid Content-Length header"));
            }
            let n = s
                .parse::<u64>()
                .map_err(|_| error(400, "invalid Content-Length header"))?;
            if let Some(prev) = parsed_cl {
                if prev != n {
                    return Err(error(400, "conflicting Content-Length headers"));
                }
            } else {
                parsed_cl = Some(n);
            }
        }
        if let Some(len) = parsed_cl {
            request
                .headers_mut()
                .insert(header::CONTENT_LENGTH, len.into());
        }
    }
    ctx.request.host =
        request_host_parts(request.headers(), request.uri(), request.version())?.into_owned();
    ctx.request_authority = crate::proxy::request_authority_str(request.headers(), request.uri())
        .unwrap_or(&ctx.request.host)
        .to_owned();
    let snapshot_ref = ctx.snapshot.as_ref().unwrap();
    if connection.tls
        && let Some(sni) = connection.sni.as_deref()
        && !crate::proxy::tls_sni_matches_host(
            snapshot_ref,
            listener.address,
            sni,
            &ctx.request.host,
            request.version() != http::Version::HTTP_3,
        )
    {
        return Err(error(421, "misdirected request"));
    }
    // Enforce host-level mTLS before route resolution so unauthenticated H3/TLS clients
    // cannot probe redirects or distinguish 404 from 403.
    if connection.tls
        && let Some(tls_host) = snapshot_ref.indexed_tls_host(listener.address, &ctx.request.host)
        && !tls_host.client_auth.authorize(
            connection
                .client_certificate
                .as_ref()
                .and_then(|c| c.downcast_ref()),
        )
    {
        return Err(error(
            403,
            "client certificate required or no longer trusted",
        ));
    }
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
    if snapshot.hyper.as_ref().is_some_and(|p| {
        p.slash_redirects && p.slash_redirect_paths.contains(ctx.request.path.as_str())
    }) && ctx.edits.path.is_none()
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
    let client = settings
        .identity
        .resolve_checked(
            peer.ip(),
            request.headers(),
            connection.proxy_address.map(|a| a.ip()),
        )
        .map_err(|_| error(400, "invalid forwarding header"))?;
    if client != peer.ip() {
        ctx.request.remote_addr = client.to_string();
    }
    ctx.scheme = settings
        .identity
        .scheme_with_proxy(
            peer.ip(),
            request.headers(),
            connection.tls,
            connection.proxy_address.map(|a| a.ip()),
        )
        .into();
    if !settings.identity.allows(client) {
        return Err(error(403, "client address denied"));
    }
    if ctx.scheme != "https"
        && let Some(port) = settings.https_redirect_port
    {
        let location =
            crate::proxy::https_redirect_checked(&ctx.request.host, &ctx.original_uri, port)
                .ok_or_else(|| error(400, "Host header required for HTTPS redirect"))?;
        return Ok(reply(308, String::new(), Some(location)));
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

enum DefenseStep {
    Continue,
    DivertHoneypot,
    Respond(Box<Response<Payload>>),
}

#[allow(clippy::too_many_arguments)]
async fn run_defense(
    listener: &Listener,
    request: &mut Request<RequestBody>,
    guard: &mut RequestGuard,
    snapshot: &crate::model::RuntimeSnapshot,
    route: &crate::model::Route,
    defense: &crate::defense::CompiledDefense,
    allow_body: bool,
    shared_body: &mut Option<Option<crate::body::BodyView>>,
) -> crate::error::Result<DefenseStep> {
    use crate::defense::{DefenseAction as DA, DefenseMode as DM, deception::*, taint::TaintLevel};
    let ctx = &mut guard.ctx;
    let defense_policy = defense.inspection_for(&ctx.request);
    if allow_body && defense_policy != crate::body::Inspection::Off {
        let needs_body = route
            .settings
            .experiment
            .declarative
            .as_ref()
            .map_or(route.script.is_some(), |decl| decl.needs_body);
        let plugin_policy = if needs_body && !guard.proxy.should_bypass_script(route) {
            route.settings.body_policy.inspection
        } else {
            crate::body::Inspection::Off
        };
        let inspection = crate::defense::merge_body_inspection(plugin_policy, defense_policy);
        let t0 = Instant::now();
        let res = request
            .body_mut()
            .inspect_shared(crate::body::BodyPolicy {
                inspection,
                timeout: route.settings.body_policy.timeout,
            })
            .await
            .map(|read| {
                ctx.request.body = read.view(defense_policy);
                read.view(plugin_policy)
            });
        guard.proxy.observe_inspection(ctx, t0, &res);
        request.headers_mut().remove(header::EXPECT);
        *shared_body = Some(res?);
    }

    let t0 = Instant::now();
    let mut v = crate::defense::evaluate(
        defense,
        &route.id,
        &ctx.request,
        Some(&ctx.original_uri),
        &listener.shared.taint,
        t0,
    );

    let (tel, rlbl) = (
        &listener.shared.telemetry,
        listener.shared.telemetry.label("route", &route.id),
    );
    let albl = match (v.mode, v.action) {
        (DM::Observe, DA::Block) => "would_block",
        (DM::Observe, DA::Honeypot) => "would_honeypot",
        (DM::Observe, DA::Decoy) => "would_decoy",
        (DM::Observe, DA::Tarpit) => "would_tarpit",
        _ => v.effective_action.as_str(),
    };
    tel.defense_eval_duration
        .observe(t0.elapsed().as_secs_f64());
    tel.defense_evaluations
        .with_label_values(&[rlbl, v.mode.as_str(), albl])
        .inc();
    for h in &v.hits {
        tel.defense_rule_hits
            .with_label_values(&[rlbl, &h.ruleset, h.severity.as_str()])
            .inc();
    }
    if let Some(sc) = v.taint_evicted {
        tel.defense_taint_evictions
            .with_label_values(&[sc.as_str()])
            .inc();
    }
    if v.request_score > 0 || v.decoy_name.is_some() {
        let ts = listener.shared.taint.stats();
        tel.defense_taint_entries
            .with_label_values(&["gateway"])
            .set(ts.gateway_entries as i64);
        tel.defense_taint_entries
            .with_label_values(&["route"])
            .set(ts.route_entries as i64);
    }
    if v.should_emit_xdp_ban
        && let Some(ip) = crate::defense::taint::parse_ip_fast(&ctx.request.remote_addr)
    {
        let rsn = v.xdp_ban_reason.as_deref().unwrap_or("defense:ban");
        listener
            .shared
            .ban_client
            .ban_ip(ip, defense.xdp_ban_ttl.as_secs(), rsn);
        tel.defense_xdp_bans
            .with_label_values(&[rsn.split(':').nth(1).unwrap_or("defense")])
            .inc();
    }
    if v.forensic_triggered {
        let event = crate::defense::forensic::build_forensic_event(
            &route.id,
            &ctx.request,
            &v,
            &defense.policy.forensic,
        );
        listener.shared.forensic_ring.push(event);
        if defense.policy.forensic.otlp_enabled {
            if defense
                .forensic_limiter
                .allow(defense.policy.forensic.max_events_per_second)
            {
                if let Some(exp) = &tel.otlp {
                    let rec = crate::defense::forensic::build_forensic_log(
                        &route.id,
                        &ctx.request,
                        &v,
                        &defense.policy.forensic,
                        ctx.trace.as_deref(),
                    );
                    exp.raw_log(rec);
                }
            } else {
                tel.defense_forensic_dropped.inc();
            }
        }
    }
    ctx.request.body = None;

    ctx.request.defense = crate::defense::DefenseContext {
        score: v.effective_score,
        trapped: v.was_trapped || v.taint_level >= TaintLevel::Trapped,
        tags: v.tags,
        action: v.effective_action,
    };
    let mut act = v.effective_action;
    if act == DA::Honeypot
        && !defense
            .honeypot_backend_key
            .as_deref()
            .and_then(|k| snapshot.backends.get(k))
            .is_some_and(|b| b.is_healthy_for_routing())
    {
        let fb = match defense.policy.deception.on_honeypot_unavailable {
            HoneypotFallback::Block => (DA::Block, "block"),
            HoneypotFallback::Decoy => (DA::Decoy, "decoy"),
            HoneypotFallback::Tarpit => (DA::Tarpit, "tarpit"),
        };
        act = fb.0;
        tel.defense_honeypot_fallback
            .with_label_values(&[fb.1])
            .inc();
    }
    let reply_decoy = |d: DecoyReply| {
        responses::reply_structured(crate::proxy::policy::PluginReply {
            status: d.status,
            headers: d.headers,
            body: d.body,
        })
    };
    match act {
        DA::Block => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "waf_blocked");
            Ok(DefenseStep::Respond(Box::new(reply(
                403,
                "Forbidden".into(),
                None,
            ))))
        }
        DA::Decoy => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "decoy");
            let d = v.take_decoy_reply().unwrap_or_else(|| DecoyReply {
                status: 200,
                headers: vec![],
                body: b"OK\n".to_vec(),
            });
            Ok(DefenseStep::Respond(Box::new(reply_decoy(d))))
        }
        DA::Tarpit => {
            (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "decoy");
            let tp = &defense.policy.deception.tarpit;
            let ip = crate::defense::taint::parse_ip_fast(&ctx.request.remote_addr)
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
            let Some(permit) = listener.shared.tarpits.try_acquire(ip, tp.max_per_ip) else {
                tel.defense_tarpit_overflow.inc();
                return Ok(DefenseStep::Respond(Box::new(reply(
                    403,
                    "Forbidden".into(),
                    None,
                ))));
            };
            let delay = tp.initial_delay();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let d = v.take_decoy_reply().unwrap_or_else(|| DecoyReply {
                status: 200,
                headers: vec![(
                    "content-type".into(),
                    "application/json; charset=utf-8".into(),
                    false,
                )],
                body: br#"{"status":"processing","retry":true}"#.to_vec(),
            });
            let rem = tp.max_duration_ms.saturating_sub(delay.as_millis() as u64);
            if tp.drip_interval_ms > 0 && rem > 0 && !d.body.is_empty() {
                return Ok(DefenseStep::Respond(Box::new(responses::reply_tarpit(
                    d.status,
                    d.headers,
                    d.body,
                    Duration::from_millis(tp.drip_interval_ms),
                    Duration::from_millis(rem),
                    permit,
                ))));
            }
            drop(permit);
            Ok(DefenseStep::Respond(Box::new(reply_decoy(d))))
        }
        DA::Honeypot => {
            // Never open raw TCP CONNECT or WebSocket tunnels to a honeypot backend (R2-CRIT-1).
            if !allow_body {
                (ctx.defense_exempt, ctx.staining.traffic_type) = (true, "waf_blocked");
                return Ok(DefenseStep::Respond(Box::new(reply(
                    403,
                    "Forbidden".into(),
                    None,
                ))));
            }
            if let Some(hp) = &defense.honeypot_backend_key {
                (ctx.defense_exempt, ctx.staining.traffic_type, ctx.backend) =
                    (true, "honeypot", Some(hp.clone()));
                ctx.defense_headers = vec![
                    ("x-rgnix-defense-action".into(), "honeypot".into()),
                    (
                        "x-rgnix-defense-score".into(),
                        v.effective_score.to_string(),
                    ),
                    ("x-rgnix-defense-tags".into(), v.tags_csv()),
                    (
                        "x-rgnix-defense-trapped".into(),
                        if v.was_trapped { "true" } else { "false" }.into(),
                    ),
                ];
                return Ok(DefenseStep::DivertHoneypot);
            }
            Ok(DefenseStep::Continue)
        }
        DA::ForensicMirror | DA::Observe => {
            ctx.defense_mirror = defense.forensic_mirror_key.clone();
            Ok(DefenseStep::Continue)
        }
        DA::Allow => Ok(DefenseStep::Continue),
    }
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
    if request.method() == http::Method::CONNECT
        && (request.headers().contains_key(header::CONTENT_LENGTH)
            || request.headers().contains_key(header::TRANSFER_ENCODING))
    {
        return Err(error(
            400,
            "CONNECT must not carry Content-Length or Transfer-Encoding",
        ));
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
    // Strip client-spoofed rgnix staining & defense headers before any L1/L2 engine runs.
    for name in crate::defense::DEFENSE_PROTECTED_HEADERS {
        ctx.request.headers.remove(name);
        request.headers_mut().remove(*name);
    }
    if settings.gateway.is_some() {
        for name in [
            "x-rgnix-traffic-type",
            "x-rgnix-variant",
            "x-rgnix-service-version",
            "x-rgnix-exp-id",
            "x-rgnix-pair-id",
            "x-rgnix-warmup",
            "x-rgnix-mirror-readonly",
        ] {
            ctx.request.headers.remove(name);
            request.headers_mut().remove(name);
        }
    }

    // Shared single-pass request body inspection when L1 defense and/or L2 scripts need body access.
    let active_defense = settings.defense.as_ref().filter(|d| d.is_active()).cloned();
    let mut shared_inspected_body: Option<Option<crate::body::BodyView>> = None;
    let mut defense_diverted_to_honeypot = false;

    if let Some(defense) = active_defense {
        match run_defense(
            listener,
            &mut request,
            guard,
            &snapshot,
            &route,
            &defense,
            !raw_connect && !websocket,
            &mut shared_inspected_body,
        )
        .await?
        {
            DefenseStep::Respond(resp) => return Ok(*resp),
            DefenseStep::DivertHoneypot => defense_diverted_to_honeypot = true,
            DefenseStep::Continue => {}
        }
    }
    let ctx = &mut guard.ctx;

    if !defense_diverted_to_honeypot
        && let Some(decl) = route.settings.experiment.declarative.as_ref()
    {
        if guard.proxy.should_bypass_script(&route) {
            ctx.staining.script_decision = Some("bypassed");
            let route_label = listener.shared.telemetry.label("route", &route.id);
            listener
                .shared
                .telemetry
                .plugin_evaluations
                .with_label_values(&[route_label, "bypassed"])
                .inc();
        } else {
            let inspected = if decl.needs_body {
                if let Some(pre) = shared_inspected_body.take() {
                    pre
                } else {
                    let started = Instant::now();
                    let res = request.body_mut().inspect(settings.body_policy).await;
                    guard.proxy.observe_inspection(ctx, started, &res);
                    if settings.body_policy.inspection != crate::body::Inspection::Off {
                        request.headers_mut().remove(header::EXPECT);
                    }
                    res?
                }
            } else {
                None
            };
            if let Some(plugin_reply) = guard.proxy.run_declarative_experiment(ctx, inspected)? {
                return Ok(responses::reply_structured(plugin_reply));
            }
        }
    } else if !defense_diverted_to_honeypot && let Some(plugin) = route.script.as_ref() {
        if guard.proxy.should_bypass_script(&route) {
            ctx.staining.script_decision = Some("bypassed");
            let route_label = listener.shared.telemetry.label("route", &route.id);
            listener
                .shared
                .telemetry
                .plugin_evaluations
                .with_label_values(&[route_label, "bypassed"])
                .inc();
        } else {
            let native_fast_plan = plugin.abi == script::PluginAbi::V1
                && !plugin.has_response_hook
                && plugin.fast_request.is_some();
            let acquired = if native_fast_plan {
                true
            } else {
                match guard.proxy.acquire_plugin(ctx) {
                    Ok(()) => true,
                    Err(err) => {
                        guard.proxy.handle_plugin_budget_error(ctx, &route, err)?;
                        false
                    }
                }
            };
            if acquired {
                // Only build backend_health map when Wasm fallback actually imports backend.healthy;
                // FastRequestPlan queries Backend::is_healthy_for_routing() lock-free directly.
                if plugin.uses_backend_health
                    && (plugin.fast_request.is_none() || plugin.has_response_hook)
                    && !route.allowed_backends.is_empty()
                    && let Some(snap) = ctx.snapshot.as_ref()
                {
                    let mut health = std::collections::BTreeMap::new();
                    for (alias, key) in &route.allowed_backends {
                        let healthy = snap
                            .backends
                            .get(key)
                            .is_some_and(|b| b.is_healthy_for_routing());
                        health.insert(alias.clone(), healthy);
                    }
                    ctx.request.backend_health = health;
                }
                let inspected = if let Some(pre) = shared_inspected_body.take() {
                    Ok(pre)
                } else {
                    let started = Instant::now();
                    let res = request.body_mut().inspect(settings.body_policy).await;
                    guard.proxy.observe_inspection(ctx, started, &res);
                    res
                };
                if let Some(plugin_reply) = guard.proxy.request_plugin(ctx, inspected?)? {
                    return Ok(responses::reply_structured(plugin_reply));
                }
                if settings.body_policy.inspection != crate::body::Inspection::Off {
                    request.headers_mut().remove(header::EXPECT);
                }
            }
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
    let has_trailer_header = request.headers().contains_key(header::TRAILER);
    let body_has_stream = !request.body().is_end_stream();
    let blocked_trailers = if has_trailer_header || body_has_stream {
        if ctx.edits.headers.is_empty() {
            Some(prepared.full_blocked_trailers.clone())
        } else {
            let mut merged =
                Vec::with_capacity(prepared.full_blocked_trailers.len() + ctx.edits.headers.len());
            merged.extend_from_slice(&prepared.full_blocked_trailers);
            for op in &ctx.edits.headers {
                if let Ok(name) = header::HeaderName::from_bytes(op.name().as_bytes()) {
                    merged.push(name);
                }
            }
            Some(Arc::new(merged))
        }
    } else {
        None
    };
    let mut trailer = if has_trailer_header {
        crate::proxy::filter_trailer_header_values(
            request.headers(),
            blocked_trailers.as_deref().map_or(&[], Vec::as_slice),
        )
    } else {
        None
    };
    if let Some(blocked) = &blocked_trailers {
        request.body_mut().set_blocked_trailers(blocked.clone());
    }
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
            let blocked_slice = blocked_trailers.as_deref().map_or(&[][..], Vec::as_slice);
            let names = trailers
                .keys()
                .filter(|n| !crate::proxy::is_forbidden_trailer(n) && !blocked_slice.contains(n))
                .map(|n| n.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if !names.is_empty() {
                request.headers_mut().remove(header::CONTENT_LENGTH);
                trailer = Some(
                    names
                        .parse()
                        .map_err(|_| error(400, "invalid request trailer names"))?,
                );
            } else {
                trailer = None;
                if stored.length > 0
                    || request.headers().contains_key(header::CONTENT_LENGTH)
                    || request.headers().contains_key(header::TRANSFER_ENCODING)
                {
                    request
                        .headers_mut()
                        .insert(header::CONTENT_LENGTH, stored.length.into());
                }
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
    let empty_for_cache = if !defense_diverted_to_honeypot
        && prepared.cache.is_some()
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
    let has_hop_headers = request.headers().contains_key(header::CONNECTION)
        || request.headers().contains_key(header::TE)
        || request.headers().contains_key(header::UPGRADE)
        || request.headers().contains_key(header::PROXY_AUTHORIZATION)
        || request.headers().contains_key("keep-alive")
        || request.headers().contains_key("proxy-connection");
    let has_custom_host = settings.gateway.is_some()
        || prepared
            .request_headers
            .iter()
            .any(|(name, _)| name == header::HOST)
        || ctx
            .edits
            .headers
            .iter()
            .any(|op| op.name().eq_ignore_ascii_case("host"));
    // A write through an uncached route can invalidate a cached read on another
    // route. Both must identify the resource by the Host sent to the origin.
    let needs_invalidation_host =
        has_custom_host && !hyper_prepared.all_zones.is_empty() && !request.method().is_safe();
    let vary_headers = if (prepared.cache.is_some() || needs_invalidation_host)
        && (has_gateway_header_edits
            || !ctx.edits.headers.is_empty()
            || !prepared.request_headers.is_empty()
            || needs_synthetic_host
            || has_hop_headers)
    {
        let mut effective = request.headers().clone();
        // Mirror upstream hop-by-hop stripping before Vary evaluation so a client
        // cannot poison Vary variants using `Connection: <vary-header>`.
        strip_hop_headers(&mut effective);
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
    // When an edit removes Host, keep client hosts separate during cache lookup.
    // The transport supplies the actual authority only after endpoint selection.
    let outbound_host_fallback = if has_custom_host
        && vary_headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_none_or(str::is_empty)
        && !ctx.request.host.is_empty()
    {
        Some(ctx.request.host.clone())
    } else {
        None
    };
    let outbound_host = if has_custom_host {
        vary_headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|h| !h.is_empty())
            .or(outbound_host_fallback.as_deref())
    } else {
        None
    };
    let request_authority = crate::proxy::request_authority_str(request.headers(), request.uri());
    let cache_target = super::cache::Target {
        proxy_host: &selected.backend.backend.host_header,
        request_authority,
        rewritten_uri: rewritten_uri.as_deref(),
        rewritten_host,
        outbound_host,
        rewrite_path: gateway_rewrite_path.as_deref(),
    };
    // Honeypot-diverted requests must NEVER read, populate, or invalidate the shared production HTTP cache (R2-CRIT-1).
    let mut cache = if defense_diverted_to_honeypot {
        None
    } else {
        match super::cache::begin(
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
        }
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
        let target_ip = target
            .parse::<std::net::IpAddr>()
            .ok()
            .map(crate::identity::canonical_ip);
        let configured_host = backend.hostname.trim_matches(['[', ']']);
        let configured_ip = configured_host
            .parse::<std::net::IpAddr>()
            .ok()
            .map(crate::identity::canonical_ip);
        let public = backend
            .host_header
            .parse::<http::uri::Authority>()
            .map_err(|_| error(503, "invalid configured backend authority"))?;
        let configured = (target.eq_ignore_ascii_case(configured_host)
            || (target_ip.is_some() && target_ip == configured_ip))
            && authority.port_u16()
                == Some(
                    public
                        .port_u16()
                        .unwrap_or(if backend.tls { 443 } else { 80 }),
                );
        let endpoint = target_ip == Some(crate::identity::canonical_ip(address.ip()))
            && authority.port_u16() == Some(address.port());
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
        let connect_label = listener
            .shared
            .telemetry
            .label("backend", ctx.backend.as_deref().unwrap_or("-"));
        listener
            .shared
            .telemetry
            .traffic
            .upstream_connect
            .with_label_values(&[connect_label, "false"])
            .observe(started.elapsed().as_secs_f64());
        guard.upgrade = Some(super::tunnel::Tunnel {
            downstream: downstream_upgrade.unwrap(),
            upstream: super::tunnel::Peer::Tcp(upstream),
        });
        // RFC 9110 §9.3.6: 200 response to CONNECT has no payload and should not carry synthetic Content-Type.
        return Ok(Response::new(Payload::Full(Full::new(Bytes::new()))));
    }
    if route.script.is_some()
        || settings.gateway.is_some()
        || settings.security.external.is_some()
        || !ctx.edits.headers.is_empty()
        || !ctx.defense_headers.is_empty()
    {
        let (parts, body) = request.into_parts();
        let mut header = parts;
        guard.proxy.upstream_headers(&mut header, ctx)?;
        request = Request::from_parts(header, body);
    } else {
        if let Some(path) = rewritten_uri.as_deref() {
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
            && trace.should_inject()
            && let Some(span) = &trace.upstream
        {
            request.headers_mut().remove("tracestate");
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
    // RFC 9112 §6.3: When forwarding a GET/HEAD request with an unknown-length body or
    // trailers over HTTP/1.1 without Content-Length, explicitly set Transfer-Encoding: chunked
    // so hyper's H1 client encoder does not silently drop the body/trailers.
    if transport.protocol == crate::upstream::Protocol::Http1
        && matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        && (!request.body().is_end_stream() || request.headers().contains_key(header::TRAILER))
        && !request.headers().contains_key(header::CONTENT_LENGTH)
        && !request.headers().contains_key(header::TRANSFER_ENCODING)
    {
        request.headers_mut().insert(
            header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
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
            .is_some_and(|p| p.policy.has_mirrors())
        || !ctx.script_mirrors.is_empty()
        || ctx.defense_mirror.is_some()
    {
        let empty = request.body().is_end_stream();
        let (parts, mut body) = request.into_parts();
        let mut header = parts;
        guard
            .proxy
            .prepare_mirror_headers(&mut header, ctx, websocket, empty);
        body.set_mirror(ctx.mirror.take());
        request = Request::from_parts(header, body);
    }
    #[cfg(feature = "http3")]
    let deadline = guard.response_deadline().map(super::h3::ResponseDeadline);
    let informational_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if guard.version != http::Version::HTTP_10
        && let Some(sender) = request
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
    let transport_supplies_host = !request.headers().contains_key(header::HOST);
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
    let headers_elapsed = ctx.upstream_started.unwrap().elapsed();
    match selected.backend.metrics(&listener.shared.telemetry, &name) {
        Some(metrics) => metrics
            .headers
            .observe_duration_at(listener.worker, headers_elapsed),
        None => {
            let label = listener.shared.telemetry.label("backend", &name);
            listener
                .shared
                .telemetry
                .traffic
                .upstream_headers
                .observe_with_label_values(&[label], headers_elapsed.as_secs_f64());
        }
    }
    if let Some(session) = cache.as_mut()
        && let Some(stale) = session
            .stale(&settings.proxy, response.status().as_u16(), false, false)
            .await
    {
        ctx.cache_status = Some("STALE");
        ctx.cache_origin_failed = response.status().is_server_error();
        return Ok(super::cache::response(stale, ctx, cache_sendfile).await);
    }
    if response.headers().contains_key(header::TRANSFER_ENCODING)
        && response.headers().contains_key(header::CONTENT_LENGTH)
    {
        return Err(error(
            502,
            "upstream response contained both Transfer-Encoding and Content-Length",
        ));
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
        let filtered_trailer = crate::proxy::filter_response_trailer_header(response.headers());
        strip_hop_headers(response.headers_mut());
        if let Some(trailer) = filtered_trailer {
            response.headers_mut().insert(header::TRAILER, trailer);
        }
    }
    let response = response.map(Payload::Incoming);
    if upstream_websocket {
        return Ok(response);
    }
    let writer = match cache {
        Some(mut session) => {
            let preview = if session.will_store() {
                guard.proxy.preview_cache_policy_headers(
                    response.status().as_u16(),
                    response.headers(),
                    &mut guard.ctx,
                )?
            } else {
                None
            };
            let ctx = &guard.ctx;
            if transport_supplies_host && let Some(address) = ctx.upstream_address {
                session.set_transport_host(
                    ctx,
                    &backend.host_header,
                    address,
                    backend.tls,
                    response.version(),
                );
            }
            session
                .writer(
                    &settings.proxy,
                    ctx,
                    &backend.host_header,
                    response.status().as_u16(),
                    response.headers(),
                    preview.as_ref(),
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
    use http_body_util::BodyExt;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_TRACEPARENT: &str =
        "Traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n";

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn test_listener(address: SocketAddr) -> crate::model::Listener {
        test_listener_h2(address, false)
    }

    fn test_listener_h2(address: SocketAddr, http2: bool) -> crate::model::Listener {
        crate::model::Listener {
            address,
            tls: false,
            http2,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }
    }

    fn test_backend(
        address: SocketAddr,
        host: &str,
        host_header: &str,
    ) -> Arc<crate::backend::Backend> {
        Arc::new(crate::backend::Backend::new(
            vec![crate::model::Endpoint { address, weight: 1 }],
            false,
            host.into(),
            host_header.into(),
        ))
    }

    fn test_backend_with_origins(
        addrs: &[SocketAddr],
        host: &str,
        host_header: &str,
        balance: crate::backend::Balance,
    ) -> Arc<crate::backend::Backend> {
        let mut backend = crate::backend::Backend::new(
            addrs
                .iter()
                .map(|&address| crate::model::Endpoint { address, weight: 1 })
                .collect(),
            false,
            host.into(),
            host_header.into(),
        );
        backend.origins = addrs
            .iter()
            .map(|a| crate::backend::Origin {
                host: a.ip().to_string(),
                port: a.port(),
                weight: 1,
            })
            .collect();
        backend.options = crate::backend::Options {
            balance,
            ..Default::default()
        };
        Arc::new(backend)
    }

    fn test_cache_zone(name: &str, dir: &tempfile::TempDir) -> crate::cache::ZoneConfig {
        crate::cache::ZoneConfig {
            name: name.into(),
            path: dir.path().to_path_buf(),
            keys_size: 1024 * 1024,
            max_size: 4 * 1024 * 1024,
            inactive: Duration::from_secs(600),
            levels: vec![1, 2],
        }
    }

    fn test_cache_settings(
        zone: crate::cache::ZoneConfig,
        configure: impl FnOnce(&mut crate::cache::Policy),
    ) -> crate::model::Settings {
        let mut proxy = crate::cache::Policy {
            configured: true,
            cache: Some(zone.name.clone()),
            zone: Some(zone),
            ..Default::default()
        };
        configure(&mut proxy);
        crate::model::Settings {
            proxy,
            access_log: None,
            response_headers: vec![crate::model::AddedHeader {
                name: "X-Cache".into(),
                value: "$upstream_cache_status".into(),
                always: true,
            }],
            ..Default::default()
        }
    }

    fn test_route_raw(
        id: &str,
        matcher: PathMatch,
        action: Action,
        settings: crate::model::Settings,
    ) -> crate::model::Route {
        let allowed_backends = match &action {
            Action::Proxy { backend, .. } => BTreeMap::from([(backend.clone(), backend.clone())]),
            _ => BTreeMap::new(),
        };
        crate::model::Route {
            id: id.into(),
            metrics: Default::default(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher,
            action,
            settings,
            script: None,
            plugin_config: None,
            allowed_backends,
        }
    }

    fn test_route(
        id: &str,
        matcher: PathMatch,
        action: Action,
        settings: crate::model::Settings,
    ) -> Arc<crate::model::Route> {
        Arc::new(test_route_raw(id, matcher, action, settings))
    }

    fn default_vhost(
        listener: SocketAddr,
        routes: Vec<Arc<crate::model::Route>>,
    ) -> crate::model::VirtualHost {
        crate::model::VirtualHost {
            listener,
            names: vec![String::new()],
            default: true,
            ingress: false,
            routes,
            rewrites: vec![],
        }
    }

    fn test_snapshot(
        listen_addr: SocketAddr,
        backends: Vec<(&str, Arc<crate::backend::Backend>)>,
        routes: Vec<Arc<crate::model::Route>>,
    ) -> crate::model::RuntimeSnapshot {
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![test_listener(listen_addr)]);
        for (name, backend) in backends {
            snapshot.backends.insert(name.into(), backend);
        }
        snapshot.hosts.push(default_vhost(listen_addr, routes));
        snapshot.reindex();
        snapshot
    }

    fn gw_path_match(prefix: &str) -> crate::gateway::spec::Match {
        crate::gateway::spec::Match {
            path: Some(crate::gateway::spec::Path {
                type_: "PathPrefix".into(),
                value: prefix.into(),
            }),
            ..Default::default()
        }
    }

    fn gw_method_match(prefix: &str, method: &str) -> crate::gateway::spec::Match {
        let mut matcher = gw_path_match(prefix);
        matcher.method = Some(serde_json::json!(method));
        matcher
    }

    fn gw_header_match(prefix: &str, name: &str, value: &str) -> crate::gateway::spec::Match {
        let mut matcher = gw_path_match(prefix);
        matcher.headers.push(crate::gateway::spec::NamedMatch {
            type_: "Exact".into(),
            name: name.into(),
            value: value.into(),
        });
        matcher
    }

    fn gw_replace_full_path(path: &str) -> crate::gateway::spec::PathModifier {
        crate::gateway::spec::PathModifier {
            type_: "ReplaceFullPath".into(),
            replace_full_path: Some(path.into()),
            replace_prefix_match: None,
        }
    }

    fn gw_replace_prefix(prefix: &str) -> crate::gateway::spec::PathModifier {
        crate::gateway::spec::PathModifier {
            type_: "ReplacePrefixMatch".into(),
            replace_full_path: None,
            replace_prefix_match: Some(prefix.into()),
        }
    }

    fn no_log_settings() -> crate::model::Settings {
        crate::model::Settings {
            access_log: None,
            ..Default::default()
        }
    }

    fn proxy_action(backend: &str) -> Action {
        Action::Proxy {
            backend: backend.into(),
            uri: None,
        }
    }

    fn gw_backend_policy(backend: &str) -> crate::gateway::Policy {
        crate::gateway::Policy {
            backends: vec![(Some(backend.into()), 1)],
            ..Default::default()
        }
    }

    fn gw_rewrite(
        hostname: Option<&str>,
        path: Option<crate::gateway::spec::PathModifier>,
    ) -> crate::gateway::spec::Rewrite {
        crate::gateway::spec::Rewrite {
            hostname: hostname.map(Into::into),
            path,
        }
    }

    fn gw_svc_backend(addr: SocketAddr, svc: &str) -> Arc<crate::backend::Backend> {
        let host = format!("{svc}.default.svc");
        test_backend(addr, &host, &format!("{host}:80"))
    }

    fn gw_redirect_302(
        hostname: Option<&str>,
        path: Option<crate::gateway::spec::PathModifier>,
    ) -> crate::gateway::spec::Redirect {
        crate::gateway::spec::Redirect {
            scheme: None,
            hostname: hostname.map(Into::into),
            port: None,
            path,
            status_code: Some(302),
        }
    }

    fn gw_route(
        id: &str,
        prefix: &str,
        backend: Option<&str>,
        settings: crate::model::Settings,
    ) -> Arc<crate::model::Route> {
        let allowed_backends = backend
            .map(|b| BTreeMap::from([(b.into(), b.into())]))
            .unwrap_or_default();
        Arc::new(crate::model::Route {
            allowed_backends,
            ..test_route_raw(
                id,
                PathMatch::IngressPrefix(prefix.into()),
                Action::Unavailable,
                settings,
            )
        })
    }

    fn gw_entry(
        hostname: &str,
        matcher: crate::gateway::spec::Match,
        rule_idx: usize,
        route: Arc<crate::model::Route>,
    ) -> crate::gateway::routes::Entry {
        crate::gateway::routes::Entry {
            hostname: hostname.into(),
            matcher,
            grpc: false,
            order: (
                "2026-01-01T00:00:00Z".into(),
                "default".into(),
                "r".into(),
                rule_idx,
                0,
            ),
            route_id: route.id.clone(),
            route,
        }
    }

    fn gw_rule(
        id: &str,
        prefix: &str,
        backend: Option<&str>,
        rule_idx: usize,
        policy: crate::gateway::Policy,
    ) -> (Arc<crate::model::Route>, crate::gateway::routes::Entry) {
        let route = gw_route(
            id,
            prefix,
            backend,
            crate::model::Settings {
                gateway: Some(policy),
                ..Default::default()
            },
        );
        let entry = gw_entry("", gw_path_match(prefix), rule_idx, route.clone());
        (route, entry)
    }

    fn gw_snapshot(
        listen_addr: SocketAddr,
        http2: bool,
        backends: Vec<(&str, Arc<crate::backend::Backend>)>,
        routes: Vec<Arc<crate::model::Route>>,
        entries: Vec<crate::gateway::routes::Entry>,
    ) -> crate::model::RuntimeSnapshot {
        let mut snapshot =
            crate::model::RuntimeSnapshot::empty(vec![test_listener_h2(listen_addr, http2)]);
        for (name, backend) in backends {
            snapshot.backends.insert(name.into(), backend);
        }
        let mut gw = crate::gateway::routes::Routing::default();
        gw.listeners = vec![crate::gateway::routes::ListenerRoutes {
            address: listen_addr,
            hostname: String::new(),
            entries,
        }];
        snapshot.gateway = Some(gw);
        snapshot.hosts.push(default_vhost(listen_addr, routes));
        snapshot.reindex();
        snapshot
    }

    async fn start_gw_proxy(
        listen_addr: SocketAddr,
        http2: bool,
        backends: Vec<(&str, Arc<crate::backend::Backend>)>,
        routes: Vec<Arc<crate::model::Route>>,
        entries: Vec<crate::gateway::routes::Entry>,
    ) -> (SocketAddr, Arc<Listener>) {
        let snapshot = gw_snapshot(listen_addr, http2, backends, routes, entries);
        start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await
    }

    fn load_inline_config(
        filename: &str,
        conf: &str,
    ) -> (tempfile::TempDir, crate::model::RuntimeSnapshot) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(filename);
        std::fs::write(&path, conf).unwrap();
        let snapshot =
            crate::config::load(&path, &crate::script::Compiler::new().unwrap(), 1).unwrap();
        (dir, snapshot)
    }

    fn http_resp(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn raw_header(raw: &str, name: &str) -> Option<String> {
        raw.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }

    fn raw_request_path(raw: &str) -> &str {
        raw.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/")
    }

    fn is_plain_fast_path(listener: &Listener, uri: &str, host: &str) -> bool {
        let probe = Request::builder()
            .uri(uri)
            .header(header::HOST, host)
            .body(Payload::Full(Full::new(Bytes::new())))
            .unwrap();
        super::super::plain::selected_for_test(listener, &probe, false)
    }

    async fn spawn_http_mock(
        handler: impl Fn(usize, String) -> String + Send + Sync + 'static,
    ) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let count = Arc::new(AtomicUsize::new(0));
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
                        let idx = count.fetch_add(1, Ordering::SeqCst);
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
            config: test_listener(listen_addr),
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

    async fn start_routes_proxy(
        listen_addr: SocketAddr,
        backends: Vec<(&str, Arc<crate::backend::Backend>)>,
        routes: Vec<Arc<crate::model::Route>>,
    ) -> (SocketAddr, Arc<Listener>) {
        let snapshot = test_snapshot(listen_addr, backends, routes);
        start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await
    }

    async fn start_single_backend_cache_proxy(
        listen_addr: SocketAddr,
        upstream: SocketAddr,
        zone_name: &str,
        prefix: &str,
        configure_cache: impl FnOnce(&mut crate::cache::Policy),
    ) -> (tempfile::TempDir, SocketAddr, Arc<Listener>) {
        let cache_dir = tempfile::tempdir().unwrap();
        let settings = test_cache_settings(test_cache_zone(zone_name, &cache_dir), configure_cache);
        let backend =
            test_backend_with_origins(&[upstream], "up", "up", crate::backend::Balance::RoundRobin);
        let route = test_route(
            zone_name,
            PathMatch::NginxPrefix(prefix.into()),
            proxy_action("up"),
            settings,
        );
        let (proxy_addr, listener) =
            start_routes_proxy(listen_addr, vec![("up", backend)], vec![route]).await;
        (cache_dir, proxy_addr, listener)
    }

    async fn raw_http1_exchange(addr: SocketAddr, request: &str) -> String {
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut out = String::new();
        conn.read_to_string(&mut out).await.unwrap();
        out
    }

    async fn test_get(addr: SocketAddr, path: &str, host: &str) -> String {
        test_get_headers(addr, path, host, "").await
    }

    async fn test_get_headers(
        addr: SocketAddr,
        path: &str,
        host: &str,
        extra_headers: &str,
    ) -> String {
        raw_http1_exchange(
            addr,
            &format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Connection: close\r\n\r\n"
            ),
        )
        .await
    }

    async fn test_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        host: &str,
        extra_headers: &str,
        body: &str,
    ) -> String {
        raw_http1_exchange(
            addr,
            &format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await
    }

    fn spawn_h2c_duplex(
        listener: Arc<super::super::Listener>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let conn = Arc::new(super::super::io::Connection::default());
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let service = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                let listener = listener.clone();
                let conn = conn.clone();
                let rx = rx.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        super::super::h2c::upgrade(
                            listener,
                            req,
                            addr("127.0.0.1:50000"),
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
        (client_io, server)
    }

    async fn spawn_versioned_catalog_mock() -> SocketAddr {
        let version = Arc::new(AtomicUsize::new(1));
        spawn_http_mock(move |_, text| {
            if text.starts_with("PUT /catalog ") {
                version.store(2, Ordering::Release);
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
            } else {
                let body = format!("version{}", version.load(Ordering::Acquire));
                http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
            }
        })
        .await
    }

    async fn assert_split_catalog_put_invalidates_get(
        listen_addr: SocketAddr,
        zone_name: &str,
        read_backend: &str,
        write_backend: &str,
        backends: Vec<(&str, Arc<crate::backend::Backend>)>,
        failure_msg: &str,
    ) {
        let cache_dir = tempfile::tempdir().unwrap();
        let mut get_settings = test_cache_settings(test_cache_zone(zone_name, &cache_dir), |_| {});
        get_settings.gateway = Some(gw_backend_policy(read_backend));
        let get_route = gw_route("gw-get", "/catalog", Some(read_backend), get_settings);
        let put_route = gw_route(
            "gw-put",
            "/catalog",
            Some(write_backend),
            crate::model::Settings {
                gateway: Some(gw_backend_policy(write_backend)),
                ..Default::default()
            },
        );
        let (proxy_addr, _listener) = start_gw_proxy(
            listen_addr,
            false,
            backends,
            vec![get_route.clone(), put_route.clone()],
            vec![
                gw_entry("", gw_method_match("/catalog", "GET"), 0, get_route),
                gw_entry("", gw_method_match("/catalog", "PUT"), 1, put_route),
            ],
        )
        .await;

        let g1 = test_get(proxy_addr, "/catalog", "shop.test").await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = test_get(proxy_addr, "/catalog", "shop.test").await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        let put = test_req(proxy_addr, "PUT", "/catalog", "shop.test", "", "v2").await;
        assert!(put.starts_with("HTTP/1.1 204"), "{put}");

        let g3 = test_get(proxy_addr, "/catalog", "shop.test").await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "{failure_msg}: {g3}"
        );
    }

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
        use wasm_encoder::{
            CodeSection, CustomSection, DataSection, EntityType, ExportKind, ExportSection,
            Function, FunctionSection, ImportSection, Instruction as I, MemorySection, MemoryType,
            Module as WasmModule, TypeSection, ValType,
        };

        // Build a slow upstream that delays response headers by 150ms across 8 concurrent requests.
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held_streams = Vec::new();
            for _ in 0..8 {
                let (mut s, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf).await;
                held_streams.push(s);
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

        let build_v2_wasm = |imports: &[(&str, &str, Vec<ValType>, Vec<ValType>)],
                             exports: &[&str],
                             bodies: Vec<Function>,
                             mem: &[u8]|
         -> Vec<u8> {
            let mut wm = WasmModule::new();
            let mut ts = TypeSection::new();
            for (_, _, p, r) in imports {
                ts.ty().function(p.clone(), r.clone());
            }
            let fn_ty = imports.len() as u32;
            ts.ty().function([], [ValType::I32]);
            wm.section(&ts);
            let mut isec = ImportSection::new();
            for (idx, (m, n, _, _)) in imports.iter().enumerate() {
                isec.import(m, n, EntityType::Function(idx as u32));
            }
            wm.section(&isec);
            let mut fsec = FunctionSection::new();
            for _ in &bodies {
                fsec.function(fn_ty);
            }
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
            for (i, name) in exports.iter().enumerate() {
                esec.export(name, ExportKind::Func, fn_ty + i as u32);
            }
            wm.section(&esec);
            let mut csec = CodeSection::new();
            for f in &bodies {
                csec.function(f);
            }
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
            wm.finish()
        };

        // V2 plugin with BOTH on_request (phase_ctx_set("x-phase"), decide_pass) AND on_response (phase_ctx_get -> resp_edit_header("x-phase", ...)).
        let mut mem = [0u8; 128];
        mem[0..7].copy_from_slice(b"x-phase");
        let mut fr = Function::new([]);
        for instr in [
            I::I32Const(0),
            I::I32Const(7),
            I::Call(0),
            I::Drop,
            I::Call(1),
            I::End,
        ] {
            fr.instruction(&instr);
        }
        let mut fp = Function::new([]);
        for instr in [
            I::I32Const(64),
            I::I32Const(16),
            I::Call(2),
            I::Drop,
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(64),
            I::I32Const(7),
            I::I32Const(0),
            I::Call(3),
            I::Drop,
            I::I32Const(0),
            I::End,
        ] {
            fp.instruction(&instr);
        }
        let two_phase_bytes = build_v2_wasm(
            &[
                (
                    "rgnix_v2",
                    "phase_ctx_set",
                    vec![ValType::I32; 2],
                    vec![ValType::I32],
                ),
                ("rgnix_v2", "decide_pass", vec![], vec![ValType::I32]),
                (
                    "rgnix_v2",
                    "phase_ctx_get",
                    vec![ValType::I32; 2],
                    vec![ValType::I64],
                ),
                (
                    "rgnix_v2",
                    "resp_edit_header",
                    vec![ValType::I32; 5],
                    vec![ValType::I32],
                ),
            ],
            &["on_request", "on_response"],
            vec![fr, fp],
            &mem,
        );

        // Lightweight request-only V2 script to verify plain fast path!
        let mut fp2 = Function::new([]);
        for instr in [
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(0),
            I::I32Const(7),
            I::I32Const(0),
            I::Call(0),
            I::Drop,
            I::Call(1),
            I::End,
        ] {
            fp2.instruction(&instr);
        }
        let plain_bytes = build_v2_wasm(
            &[
                (
                    "rgnix_v2",
                    "req_edit_header",
                    vec![ValType::I32; 5],
                    vec![ValType::I32],
                ),
                ("rgnix_v2", "decide_pass", vec![], vec![ValType::I32]),
            ],
            &["on_request"],
            vec![fp2],
            &mem,
        );

        let listen_addr = addr("127.0.0.1:0");
        let mut snapshot = test_snapshot(
            listen_addr,
            vec![(
                "slow",
                test_backend(upstream_addr, "127.0.0.1", "127.0.0.1"),
            )],
            vec![],
        );
        let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 2);
        let two_phase_script = shared.compiler.from_bytes(&two_phase_bytes, true).unwrap();
        let plain_script = shared.compiler.from_bytes(&plain_bytes, true).unwrap();

        let r_slow = Arc::new(crate::model::Route {
            script: Some(two_phase_script),
            ..test_route_raw(
                "slow-two-phase",
                PathMatch::NginxPrefix("/slow".into()),
                proxy_action("slow"),
                no_log_settings(),
            )
        });
        let r_plain = Arc::new(crate::model::Route {
            script: Some(plain_script),
            ..test_route_raw(
                "plain-script",
                PathMatch::NginxPrefix("/fast".into()),
                Action::Return {
                    status: 200,
                    text: "plain-ok".into(),
                },
                no_log_settings(),
            )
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
        snapshot.hosts = vec![default_vhost(listen_addr, vec![r_slow, r_plain])];
        snapshot.reindex();
        shared.publish(snapshot).unwrap();

        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        // 1. Plain fast path request with lightweight rgnix_v2 script returns 200 "plain-ok".
        let plain_resp = test_get(proxy_addr, "/fast", "localhost").await;
        assert!(plain_resp.starts_with("HTTP/1.1 200 OK"), "{plain_resp}");
        assert!(plain_resp.ends_with("plain-ok"), "{plain_resp}");

        // 2. 8 concurrent slow-upstream requests with plugins=2 ALL pass without 503 exhaustion and receive phase_ctx header!
        let joins: Vec<_> = (0..8)
            .map(|_| tokio::spawn(test_get(proxy_addr, "/slow", "localhost")))
            .collect();
        for j in joins {
            let resp = j.await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
            assert!(
                resp.to_ascii_lowercase().contains("x-phase: x-phase"),
                "{resp}"
            );
        }
    }

    #[tokio::test]
    async fn script_upstream_override_preserves_retries_and_sticky_cookies_on_http1() {
        let single_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "single")).await;
        let bad_hits = Arc::new(AtomicUsize::new(0));
        let bad_hits_srv = bad_hits.clone();
        let bad_addr = spawn_http_mock(move |_, _| {
            bad_hits_srv.fetch_add(1, Ordering::SeqCst);
            http_resp("503 Service Unavailable", "", "bad")
        })
        .await;
        let good_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "good")).await;
        let sticky_a = spawn_http_mock(|_, _| http_resp("200 OK", "", "A")).await;
        let sticky_b = spawn_http_mock(|_, _| http_resp("200 OK", "", "B")).await;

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

        let all_allowed = BTreeMap::from([
            ("single".into(), "single".into()),
            ("dual".into(), "dual".into()),
            ("sticky".into(), "sticky".into()),
        ]);
        let mut retry_settings = no_log_settings();
        retry_settings.proxy_request.next = BTreeSet::from(["http_503".into(), "error".into()]);
        retry_settings.proxy_request.tries = 2;
        let plain_settings = no_log_settings();

        let mk_script_route =
            |id: &str, prefix: &str, settings, script| -> Arc<crate::model::Route> {
                Arc::new(crate::model::Route {
                    script: Some(script),
                    allowed_backends: all_allowed.clone(),
                    ..test_route_raw(
                        id,
                        PathMatch::NginxPrefix(prefix.into()),
                        proxy_action("single"),
                        settings,
                    )
                })
            };

        let listen_addr = addr("127.0.0.1:18251");
        let snapshot = test_snapshot(
            listen_addr,
            vec![
                (
                    "single",
                    test_backend_with_origins(
                        &[single_addr],
                        "127.0.0.1",
                        "127.0.0.1",
                        crate::backend::Balance::RoundRobin,
                    ),
                ),
                (
                    "dual",
                    test_backend_with_origins(
                        &[bad_addr, good_addr],
                        "127.0.0.1",
                        "127.0.0.1",
                        crate::backend::Balance::RoundRobin,
                    ),
                ),
                (
                    "sticky",
                    test_backend_with_origins(
                        &[sticky_a, sticky_b],
                        "127.0.0.1",
                        "127.0.0.1",
                        crate::backend::Balance::Sticky("srv".into()),
                    ),
                ),
            ],
            vec![
                mk_script_route("retry-override", "/retry", retry_settings, retry_script),
                mk_script_route(
                    "sticky-override",
                    "/sticky",
                    plain_settings.clone(),
                    sticky_script,
                ),
                mk_script_route("pass-only", "/pass", plain_settings, pass_script),
            ],
        );
        let mut shared = (*crate::runtime::Shared::for_test(snapshot)).preview();
        shared.upstream_max_fails = 100;
        let (proxy_addr, listener) = start_test_proxy(Arc::new(shared), listen_addr).await;

        // Route whose script never calls route.proxy(...) stays on plain fast path.
        assert!(is_plain_fast_path(&listener, "/pass", "localhost"));

        // 6/6 requests to script-selected 2-node pool succeed via retry despite 1 node returning 503.
        for i in 0..6 {
            let resp = test_get(proxy_addr, "/retry", "localhost").await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with("good"),
                "attempt {i} failed: {resp}"
            );
        }
        assert!(
            bad_hits.load(Ordering::SeqCst) >= 3,
            "expected round-robin to hit the 503 node and retry to the healthy peer"
        );

        // 6/6 requests to script-selected sticky pool issue the affinity Set-Cookie header.
        for i in 0..6 {
            let resp = test_get(proxy_addr, "/sticky", "localhost").await;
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

        let route = test_route(
            "static-release",
            PathMatch::NginxPrefix("/".into()),
            Action::Static,
            crate::model::Settings {
                root: current.clone(),
                access_log: None,
                ..Default::default()
            },
        );
        let (proxy_addr, listener) =
            start_routes_proxy(addr("127.0.0.1:18252"), vec![], vec![route]).await;
        assert!(is_plain_fast_path(&listener, "/index.txt", "localhost"));

        // Warm up cache on v1 via plain fast path.
        let r1 = test_get(proxy_addr, "/index.txt", "localhost").await;
        assert!(
            r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("old"),
            "{r1}"
        );

        // Atomically switch `current` symlink to v2 while keeping v1 intact for rollback.
        let next_link = dir.path().join("current.next");
        std::os::unix::fs::symlink(&v2, &next_link).unwrap();
        std::fs::rename(&next_link, &current).unwrap();

        // Subsequent plain fast-path request must immediately serve "new", not stale "old".
        let r2 = test_get(proxy_addr, "/index.txt", "localhost").await;
        assert!(
            r2.starts_with("HTTP/1.1 200 OK") && r2.ends_with("new"),
            "{r2}"
        );

        // A file not previously cached in static_files must also resolve against v2, not stale static_dirs.
        let r3 = test_get(proxy_addr, "/other.txt", "localhost").await;
        assert!(
            r3.starts_with("HTTP/1.1 200 OK") && r3.ends_with("other-new"),
            "{r3}"
        );
    }

    #[tokio::test]
    async fn cache_fast_path_preserves_origin_initial_age_on_hits() {
        let origin = spawn_http_mock(|_, _| {
            http_resp(
                "200 OK",
                "Cache-Control: max-age=3600\r\nAge: 3590\r\n",
                "hello",
            )
        })
        .await;
        let (_cache_dir, proxy_addr, listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18253"),
            origin,
            "testzone",
            "/",
            |_| {},
        )
        .await;

        // First request populates cache (MISS).
        let miss = test_get(proxy_addr, "/item", "localhost").await;
        assert!(miss.starts_with("HTTP/1.1 200 OK"), "{miss}");
        assert!(
            miss.to_ascii_lowercase().contains("x-cache: miss"),
            "{miss}"
        );

        tokio::time::sleep(Duration::from_millis(2100)).await;

        assert!(
            is_plain_fast_path(&listener, "/item", "localhost"),
            "cached GET should hit HTTP/1.1 fast path"
        );

        let parse_age = |resp: &str| -> u64 {
            raw_header(resp, "age")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("missing Age header in: {resp}"))
        };

        // First fast-path hit (populates HotCacheHit) and second fast-path hit (reads HotCacheHit).
        let hit1 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(hit1.to_ascii_lowercase().contains("x-cache: hit"), "{hit1}");
        let age1 = parse_age(&hit1);
        assert!(
            (3592..=3595).contains(&age1),
            "fast path hit1 must preserve initial_age + elapsed, got Age: {age1}"
        );

        let hit2 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(hit2.to_ascii_lowercase().contains("x-cache: hit"), "{hit2}");
        let age2 = parse_age(&hit2);
        assert!(
            (3592..=3596).contains(&age2),
            "fast path hit2 must not reset or double-count Age, got Age: {age2}"
        );

        // Full-path request (bypassing plain via traceparent) agrees with fast path.
        let full = test_get_headers(proxy_addr, "/item", "localhost", TEST_TRACEPARENT).await;
        assert!(full.to_ascii_lowercase().contains("x-cache: hit"), "{full}");
        let age_full = parse_age(&full);
        assert!(
            (3592..=3596).contains(&age_full) && age_full.abs_diff(age2) <= 1,
            "fast path ({age2}) and full path ({age_full}) must agree on Age"
        );
    }

    #[tokio::test]
    async fn retry_skips_second_upstream_when_backoff_exceeds_retry_window() {
        let first_hits = Arc::new(AtomicUsize::new(0));
        let second_hits = Arc::new(AtomicUsize::new(0));
        let h1 = first_hits.clone();
        let h2 = second_hits.clone();
        let ep1 = spawn_http_mock(move |_, _| {
            h1.fetch_add(1, Ordering::SeqCst);
            http_resp("503 Service Unavailable", "", "first-503")
        })
        .await;
        let ep2 = spawn_http_mock(move |_, _| {
            h2.fetch_add(1, Ordering::SeqCst);
            http_resp("200 OK", "", "second-ok")
        })
        .await;

        let mk_pair = || {
            test_backend_with_origins(
                &[ep1, ep2],
                "127.0.0.1",
                "127.0.0.1",
                crate::backend::Balance::RoundRobin,
            )
        };
        let mk_retry_route = |id: &str, prefix: &str, backend: &str, timeout, backoff| {
            let mut settings = crate::model::Settings::default();
            settings.proxy_request.next = BTreeSet::from(["http_503".into()]);
            settings.proxy_request.tries = 2;
            settings.proxy_request.timeout = timeout;
            settings.proxy_request.backoff = backoff;
            test_route(
                id,
                PathMatch::NginxPrefix(prefix.into()),
                proxy_action(backend),
                settings,
            )
        };

        let (proxy_addr, _listener) = start_routes_proxy(
            addr("127.0.0.1:18254"),
            vec![("pair_blocked", mk_pair()), ("pair_allowed", mk_pair())],
            vec![
                mk_retry_route(
                    "retry-blocked",
                    "/blocked",
                    "pair_blocked",
                    Duration::from_millis(100),
                    Duration::from_secs(2),
                ),
                mk_retry_route(
                    "retry-allowed",
                    "/allowed",
                    "pair_allowed",
                    Duration::from_millis(500),
                    Duration::from_millis(40),
                ),
            ],
        )
        .await;

        // 1. Backoff (2s) exceeds retry window (100ms): must return ep1's 503 without calling ep2.
        let started = Instant::now();
        let resp = test_get(proxy_addr, "/blocked", "localhost").await;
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
        let mut retried_ok = false;
        for _ in 0..2 {
            let before_ep1 = first_hits.load(Ordering::SeqCst);
            let before_ep2 = second_hits.load(Ordering::SeqCst);
            let t0 = Instant::now();
            let resp = test_get(proxy_addr, "/allowed", "localhost").await;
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
        use hyper_util::rt::{TokioExecutor, TokioIo};

        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_dir, mut snapshot) = load_inline_config(
            "stream.conf",
            &format!(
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
        );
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
        let address = snapshot.listeners[0].address;
        let route = Arc::make_mut(&mut snapshot.hosts[0].routes[0]);
        route.settings.proxy_request.backoff = Duration::from_millis(200);
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (proxy, _) = start_test_proxy(shared.clone(), address).await;
        let mut client = tokio::net::TcpStream::connect(proxy).await.unwrap();
        client
            .write_all(
                b"PUT / HTTP/1.1\r\nHost: app.test\r\nContent-Length: 6\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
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
        let dispatched = Arc::new(tokio::sync::Notify::new());
        let notify = dispatched.clone();
        let origin = spawn_http_mock(move |_, _| {
            notify.notify_one();
            http_resp("200 OK", "", "late")
        })
        .await;
        let (_dir, mut snapshot) = load_inline_config(
            "deadline.conf",
            &format!(
                "http {{ server {{ listen 127.0.0.1:18268; location / {{ proxy_pass http://{origin}; }} }} }}"
            ),
        );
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
        for native in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            let origin = spawn_http_mock(move |_, _| {
                let status = if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    "503 Service Unavailable"
                } else {
                    "200 OK"
                };
                http_resp(status, "", "")
            })
            .await;
            let (_dir, mut snapshot) = load_inline_config(
                "retry.conf",
                &format!(
                    "http {{ server {{ listen 127.0.0.1:18265; location / {{ proxy_pass http://{origin}; proxy_next_upstream http_503; proxy_next_upstream_tries 2; }} }} }}"
                ),
            );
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
            let response = test_get(proxy, "/", "app.test").await;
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
        let ep80 =
            spawn_http_mock(|_, _| http_resp("200 OK", "Cache-Control: max-age=60\r\n", "from-80"))
                .await;
        let ep81 =
            spawn_http_mock(|_, _| http_resp("200 OK", "Cache-Control: max-age=60\r\n", "from-81"))
                .await;

        let service: Arc<k8s_openapi::api::core::v1::Service> = Arc::new(
            serde_json::from_value(serde_json::json!({
                "metadata": {"name": "catalog", "namespace": "default", "uid": "cat-uid"},
                "spec": {"ports": [{"name": "p80", "port": 80}, {"name": "p81", "port": 81}]}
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
                "ports": [{"name": "p80", "port": ep80.port()}, {"name": "p81", "port": ep81.port()}],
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
        let zone_cfg = test_cache_zone("gwzone", &cache_dir);
        let listen_addr = addr("127.0.0.1:18255");
        let build_snap = |backend_key: &str| {
            let mut settings = test_cache_settings(zone_cfg.clone(), |_| {});
            settings.gateway = Some(crate::gateway::routes::Policy {
                backends: vec![(Some(backend_key.into()), 1)],
                ..Default::default()
            });
            test_snapshot(
                listen_addr,
                vec![
                    (
                        "cat80",
                        Arc::new(b80.transport(
                            false,
                            b80.hostname.clone(),
                            b80.host_header.clone(),
                        )),
                    ),
                    (
                        "cat81",
                        Arc::new(b81.transport(
                            false,
                            b81.hostname.clone(),
                            b81.host_header.clone(),
                        )),
                    ),
                ],
                vec![test_route(
                    &format!("gw-{backend_key}"),
                    PathMatch::NginxPrefix("/catalog".into()),
                    Action::Unavailable,
                    settings,
                )],
            )
        };

        let shared = crate::runtime::Shared::for_test(build_snap("cat80"));
        let (proxy_addr, _listener) = start_test_proxy(shared.clone(), listen_addr).await;

        let r1 = test_get(proxy_addr, "/catalog", "localhost").await;
        assert!(
            r1.ends_with("from-80") && r1.to_ascii_lowercase().contains("x-cache: miss"),
            "{r1}"
        );
        let r2 = test_get(proxy_addr, "/catalog", "localhost").await;
        assert!(
            r2.ends_with("from-80") && r2.to_ascii_lowercase().contains("x-cache: hit"),
            "{r2}"
        );

        // Switch the route to port 81 of the same Service; must NOT serve port 80's cached body.
        shared.publish(build_snap("cat81")).unwrap();
        let r3 = test_get(proxy_addr, "/catalog", "localhost").await;
        assert!(
            r3.ends_with("from-81") && r3.to_ascii_lowercase().contains("x-cache: miss"),
            "{r3}"
        );
        let r4 = test_get(proxy_addr, "/catalog", "localhost").await;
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
            *seen_srv.lock().unwrap() = req.lines().next().unwrap_or("").to_owned();
            http_resp("200 OK", "", "ok")
        })
        .await;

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
        let route = Arc::new(crate::model::Route {
            script: Some(pass_script),
            ..test_route_raw(
                "rewrite-pass-script",
                PathMatch::NginxPrefix("/with/".into()),
                proxy_action("api"),
                settings,
            )
        });
        let (proxy_addr, _listener) = start_routes_proxy(
            addr("127.0.0.1:18256"),
            vec![(
                "api",
                test_backend_with_origins(
                    &[upstream],
                    "127.0.0.1",
                    "127.0.0.1",
                    crate::backend::Balance::RoundRobin,
                ),
            )],
            vec![route],
        )
        .await;

        let resp = test_req(
            proxy_addr,
            "POST",
            "/with/42?src=web",
            "localhost",
            "",
            "body",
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
            http_resp("200 OK", "", "ok")
        })
        .await;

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
        let mut settings = no_log_settings();
        settings.request_headers = vec![
            ("Host".into(), "app".into()),
            ("X-Format".into(), "csv".into()),
            ("X-Legacy".into(), "yes".into()),
        ];
        let route = Arc::new(crate::model::Route {
            script: Some(script),
            ..test_route_raw(
                "script-headers",
                PathMatch::NginxPrefix("/".into()),
                proxy_action("app"),
                settings,
            )
        });
        let (proxy_addr, listener) = start_routes_proxy(
            addr("127.0.0.1:18257"),
            vec![(
                "app",
                test_backend_with_origins(
                    &[upstream],
                    "app",
                    "app",
                    crate::backend::Balance::RoundRobin,
                ),
            )],
            vec![route],
        )
        .await;

        assert!(
            is_plain_fast_path(&listener, "/items", "public.local"),
            "route must stay on HTTP/1.1 fast path"
        );

        // Plain HTTP/1.1 fast path
        let r_fast =
            test_get_headers(proxy_addr, "/items", "public.local", "X-Legacy: client\r\n").await;
        assert!(r_fast.starts_with("HTTP/1.1 200 OK"), "{r_fast}");

        // Full path via traceparent
        let r_full = test_get_headers(
            proxy_addr,
            "/items",
            "public.local",
            &format!("X-Legacy: client\r\n{TEST_TRACEPARENT}"),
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

        let settings = crate::model::Settings {
            root: dir.path().to_path_buf(),
            access_log: None,
            ..Default::default()
        };
        let (proxy_addr, listener) = start_routes_proxy(
            addr("127.0.0.1:18258"),
            vec![],
            vec![
                Arc::new(crate::model::Route {
                    script: Some(pass_script),
                    ..test_route_raw(
                        "static-pass",
                        PathMatch::NginxPrefix("/files/".into()),
                        Action::Static,
                        settings.clone(),
                    )
                }),
                Arc::new(crate::model::Route {
                    script: Some(rewrite_script),
                    ..test_route_raw(
                        "static-rewrite",
                        PathMatch::NginxPrefix("/rewrite/".into()),
                        Action::Static,
                        settings,
                    )
                }),
            ],
        )
        .await;

        assert!(is_plain_fast_path(
            &listener,
            "/files/daily%20report.txt",
            "localhost"
        ));

        // Plain HTTP/1.1 fast path must serve "daily report.txt", not "daily%20report.txt".
        let r_fast = test_get(proxy_addr, "/files/daily%20report.txt", "localhost").await;
        assert!(
            r_fast.starts_with("HTTP/1.1 200 OK") && r_fast.ends_with("space-file"),
            "fast path returned wrong file: {r_fast}"
        );

        // Full path via traceparent agrees.
        let r_full = test_get_headers(
            proxy_addr,
            "/files/daily%20report.txt",
            "localhost",
            TEST_TRACEPARENT,
        )
        .await;
        assert!(
            r_full.starts_with("HTTP/1.1 200 OK") && r_full.ends_with("space-file"),
            "full path returned wrong file: {r_full}"
        );

        // Script explicitly rewriting to a path containing spaces serves the decoded target file.
        let r_rewritten = test_get(proxy_addr, "/rewrite/anything", "localhost").await;
        assert!(
            r_rewritten.starts_with("HTTP/1.1 200 OK")
                && r_rewritten.ends_with("rewritten-space-file"),
            "rewritten static path failed: {r_rewritten}"
        );
    }

    #[tokio::test]
    async fn rollout_trips_automatic_rollback_on_canary_503_no_endpoints_and_504_backend_deadline()
    {
        // Healthy fallback upstream returning 200 "fallback".
        let fallback_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "fallback")).await;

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
                        .write_all(http_resp("200 OK", "", "canary").as_bytes())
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

        let mut gw_504_policy = crate::gateway::Policy::default();
        gw_504_policy.timeouts.backend_request = Some(Duration::from_millis(80));
        gw_504_policy.backends = vec![(Some("canary_slow".into()), 1)];

        let (proxy_addr, _listener) = start_routes_proxy(
            addr("127.0.0.1:18259"),
            vec![
                ("stable", test_backend(fallback_addr, "stable", "stable")),
                (
                    "canary_empty",
                    Arc::new(crate::backend::Backend::new(
                        vec![],
                        false,
                        "canary-empty".into(),
                        "canary-empty".into(),
                    )),
                ),
                (
                    "canary_slow",
                    test_backend(slow_addr, "canary-slow", "canary-slow"),
                ),
            ],
            vec![
                Arc::new(crate::model::Route {
                    rollout: Some(rollout_503.clone()),
                    allowed_backends: BTreeMap::from([
                        ("stable".into(), "stable".into()),
                        ("canary_empty".into(), "canary_empty".into()),
                    ]),
                    ..test_route_raw(
                        "rollout-503",
                        PathMatch::NginxPrefix("/no-ep".into()),
                        proxy_action("canary_empty"),
                        no_log_settings(),
                    )
                }),
                Arc::new(crate::model::Route {
                    rollout: Some(rollout_504.clone()),
                    allowed_backends: BTreeMap::from([
                        ("stable".into(), "stable".into()),
                        ("canary_slow".into(), "canary_slow".into()),
                    ]),
                    ..test_route_raw(
                        "rollout-504",
                        PathMatch::NginxPrefix("/timeout".into()),
                        Action::Unavailable,
                        crate::model::Settings {
                            gateway: Some(gw_504_policy),
                            access_log: None,
                            ..Default::default()
                        },
                    )
                }),
            ],
        )
        .await;

        // 503 (no ready endpoints): 2 failures must trip automatic rollback, 3rd hits fallback.
        for _ in 0..2 {
            let r = test_get(proxy_addr, "/no-ep", "localhost").await;
            assert!(r.starts_with("HTTP/1.1 503"), "expected 503, got: {r}");
        }
        assert!(
            rollout_503.diagnostic()["rolled_back"].as_bool().unwrap(),
            "expected rollback after 503s: {}",
            rollout_503.diagnostic()
        );
        assert_eq!(rollout_503.diagnostic()["samples"], 2);
        let r_after_503 = test_get(proxy_addr, "/no-ep", "localhost").await;
        assert!(
            r_after_503.starts_with("HTTP/1.1 200 OK") && r_after_503.ends_with("fallback"),
            "expected fallback 200 after rollback, got: {r_after_503}"
        );

        // 504 (backendRequest deadline exceeded): 2 failures must trip rollback, 3rd hits fallback.
        for _ in 0..2 {
            let r = test_get(proxy_addr, "/timeout", "localhost").await;
            assert!(r.starts_with("HTTP/1.1 504"), "expected 504, got: {r}");
        }
        assert!(
            rollout_504.diagnostic()["rolled_back"].as_bool().unwrap(),
            "expected rollback after 504s: {}",
            rollout_504.diagnostic()
        );
        assert_eq!(rollout_504.diagnostic()["samples"], 2);
        let r_after_504 = test_get(proxy_addr, "/timeout", "localhost").await;
        assert!(
            r_after_504.starts_with("HTTP/1.1 200 OK") && r_after_504.ends_with("fallback"),
            "expected fallback 200 after 504 rollback, got: {r_after_504}"
        );

        slow_srv.abort();
    }

    #[tokio::test]
    async fn health_checked_upstream_shares_inflight_budget_between_proxy_and_script() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let arrived = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_seen = Arc::new(AtomicUsize::new(0));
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
                        let _ = s.write_all(http_resp("200 OK", "", "ok").as_bytes()).await;
                        return;
                    }
                    let cur = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                    max_seen.fetch_max(cur, Ordering::AcqRel);
                    if req.starts_with("GET /normal/slow ") {
                        arrived.notify_one();
                        release.notified().await;
                    }
                    in_flight.fetch_sub(1, Ordering::AcqRel);
                    let _ = s.write_all(http_resp("200 OK", "", "ok").as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("select.rgl"),
            "function on_request() return route.proxy(\"app\") end\n",
        )
        .unwrap();
        let conf_path = dir.path().join("rgnix.conf");
        let listen_addr = addr("127.0.0.1:18260");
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
        location /normal {{ proxy_pass http://app; }}
        location /script {{ rgnix_script select.rgl; }}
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
        let slow_task = tokio::spawn(test_get(proxy_addr, "/normal/slow", "localhost"));
        arrived.notified().await;

        let normal_blocked = test_get(proxy_addr, "/normal/second", "localhost").await;
        assert!(
            normal_blocked.starts_with("HTTP/1.1 503"),
            "expected normal proxy 503 while slot held, got: {normal_blocked}"
        );

        let script_blocked = test_get(proxy_addr, "/script/second", "localhost").await;
        assert!(
            script_blocked.starts_with("HTTP/1.1 503"),
            "expected script proxy 503 while slot held, got: {script_blocked}"
        );

        release.notify_one();
        let slow_resp = slow_task.await.unwrap();
        assert!(slow_resp.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(max_seen.load(Ordering::Acquire), 1);

        let script_after = test_get(proxy_addr, "/script/after", "localhost").await;
        assert!(
            script_after.starts_with("HTTP/1.1 200 OK"),
            "expected script proxy 200 after slot freed, got: {script_after}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn gateway_request_header_modifier_isolates_vary_cache_variants() {
        let up_addr = spawn_http_mock(|_, text| {
            let lang = raw_header(&text, "accept-language").unwrap_or_else(|| "none".into());
            http_resp(
                "200 OK",
                "Vary: Accept-Language\r\nCache-Control: max-age=60\r\n",
                &lang,
            )
        })
        .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = test_cache_zone("gw_vary", &cache_dir);
        let make_rule = |id: &str, lang: &str, rule_idx: usize| {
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
            let mut settings = test_cache_settings(zone_cfg.clone(), |p| {
                p.valid.insert(200, Duration::from_secs(60));
            });
            settings.gateway = Some(gw_policy);
            let route = gw_route(id, "/doc", Some("svc"), settings);
            let entry = gw_entry(
                "",
                gw_header_match("/doc", "X-Site", lang),
                rule_idx,
                route.clone(),
            );
            (route, entry)
        };

        let (route_en, entry_en) = make_rule("gw-en", "en", 0);
        let (route_fr, entry_fr) = make_rule("gw-fr", "fr", 1);
        let (proxy_addr, _listener) = start_gw_proxy(
            addr("127.0.0.1:18261"),
            false,
            vec![("svc", gw_svc_backend(up_addr, "svc"))],
            vec![route_en, route_fr],
            vec![entry_en, entry_fr],
        )
        .await;

        let en1 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: en\r\n").await;
        assert!(
            en1.contains("x-cache: MISS") && en1.ends_with("\r\n\r\nen"),
            "{en1}"
        );

        let fr1 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: fr\r\n").await;
        assert!(
            fr1.contains("x-cache: MISS") && fr1.ends_with("\r\n\r\nfr"),
            "fr request wrongly hit en variant: {fr1}"
        );

        let en2 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: en\r\n").await;
        assert!(
            en2.contains("x-cache: HIT") && en2.ends_with("\r\n\r\nen"),
            "{en2}"
        );

        let fr2 = test_get_headers(proxy_addr, "/doc", "localhost", "X-Site: fr\r\n").await;
        assert!(
            fr2.contains("x-cache: HIT") && fr2.ends_with("\r\n\r\nfr"),
            "{fr2}"
        );
    }

    #[tokio::test]
    async fn slow_cache_fill_does_not_regress_newer_cached_version() {
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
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
                                http_resp("200 OK", "Cache-Control: max-age=60\r\n", "version2")
                                    .as_bytes(),
                            )
                            .await;
                    }
                });
            }
        });

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18262"),
            up_addr,
            "race_zone",
            "/",
            |p| {
                p.valid.insert(200, Duration::from_secs(60));
            },
        )
        .await;

        let slow_get = tokio::spawn(test_get(proxy_addr, "/item", "localhost"));
        headers_sent.notified().await;

        let fast_get = test_get(proxy_addr, "/item", "localhost").await;
        assert!(fast_get.ends_with("version2"), "{fast_get}");

        let hit_before = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            hit_before.contains("x-cache: HIT") && hit_before.ends_with("version2"),
            "{hit_before}"
        );

        release_slow.notify_one();
        let slow_resp = slow_get.await.unwrap();
        assert!(slow_resp.ends_with("version1"), "{slow_resp}");
        tokio::time::sleep(Duration::from_millis(50)).await;

        let hit_after = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            hit_after.contains("x-cache: HIT") && hit_after.ends_with("version2"),
            "slow GET regressed cached entry to version1: {hit_after}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn successful_put_invalidates_cached_get_on_fast_and_full_paths() {
        let version = Arc::new(AtomicUsize::new(1));
        let up_addr = spawn_http_mock(move |_, text| {
            if text.starts_with("PUT /item ") {
                if text.contains("x-fail: 1") {
                    http_resp("500 Internal Server Error", "", "")
                } else {
                    version.store(2, Ordering::Release);
                    "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
                }
            } else {
                let body = format!("version{}", version.load(Ordering::Acquire));
                http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18263"),
            up_addr,
            "put_inval",
            "/",
            |p| {
                p.valid.insert(200, Duration::from_secs(60));
            },
        )
        .await;

        // Warm both zone and HTTP/1.1 fast-path worker cache with version1.
        let g1 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        // Error response (500) to PUT must NOT invalidate cache.
        let put_err = test_req(
            proxy_addr,
            "PUT",
            "/item",
            "localhost",
            "x-fail: 1\r\n",
            "body",
        )
        .await;
        assert!(put_err.starts_with("HTTP/1.1 500"), "{put_err}");
        let g_still = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            g_still.contains("x-cache: HIT") && g_still.ends_with("version1"),
            "{g_still}"
        );

        // Successful PUT (204) must invalidate both zone and worker hot cache.
        let put_ok = test_req(proxy_addr, "PUT", "/item", "localhost", "", "version2").await;
        assert!(put_ok.starts_with("HTTP/1.1 204"), "{put_ok}");

        let g3 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "GET after PUT 204 returned stale cache: {g3}"
        );
        let g4 = test_get(proxy_addr, "/item", "localhost").await;
        assert!(
            g4.contains("x-cache: HIT") && g4.ends_with("version2"),
            "{g4}"
        );
    }

    #[tokio::test]
    async fn origin_response_expired_by_date_header_is_not_cached_as_fresh() {
        let up_addr = spawn_http_mock(|n, req| {
            if req.starts_with("GET /aged ") {
                let date =
                    httpdate::fmt_http_date(std::time::SystemTime::now() - Duration::from_secs(20));
                http_resp(
                    "200 OK",
                    &format!("Date: {date}\r\nCache-Control: max-age=60\r\n"),
                    "aged",
                )
            } else {
                let date = httpdate::fmt_http_date(
                    std::time::SystemTime::now() - Duration::from_secs(150),
                );
                let body = if n == 0 { "version1" } else { "version2" };
                http_resp(
                    "200 OK",
                    &format!("Date: {date}\r\nCache-Control: max-age=60\r\n"),
                    body,
                )
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18264"),
            up_addr,
            "date_age",
            "/",
            |p| {
                p.valid.insert(200, Duration::from_secs(60));
            },
        )
        .await;

        let r1 = test_get(proxy_addr, "/expired", "localhost").await;
        assert!(r1.ends_with("version1"), "{r1}");

        // Must NOT have been cached as fresh; second request hits origin for version2.
        let r2 = test_get(proxy_addr, "/expired", "localhost").await;
        assert!(
            r2.contains("x-cache: MISS") && r2.ends_with("version2"),
            "already-expired origin response was cached as fresh: {r2}"
        );

        // Partially aged response (Date 20s ago, max-age=60) reports apparent Age >= 20 on fast-path HIT.
        let a1 = test_get(proxy_addr, "/aged", "localhost").await;
        assert!(a1.contains("x-cache: MISS"), "{a1}");
        let a2 = test_get(proxy_addr, "/aged", "localhost").await;
        let age: u64 = raw_header(&a2, "age")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert!(
            a2.contains("x-cache: HIT") && age >= 19,
            "expected HIT with apparent Age >= 19, got age={age}: {a2}"
        );
    }

    #[tokio::test]
    async fn must_revalidate_forbids_serving_stale_on_upstream_503() {
        let fail = Arc::new(AtomicBool::new(false));
        let fail_srv = fail.clone();
        let up_addr = spawn_http_mock(move |_, req| {
            if fail_srv.load(Ordering::Acquire) {
                http_resp("503 Service Unavailable", "", "down")
            } else if req.starts_with("GET /strict ") {
                http_resp(
                    "200 OK",
                    "Cache-Control: max-age=1, must-revalidate\r\n",
                    "strict",
                )
            } else {
                http_resp("200 OK", "Cache-Control: max-age=1\r\n", "loose")
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18265"),
            up_addr,
            "stale_mr",
            "/",
            |p| {
                p.stale = vec!["http_503".into()];
            },
        )
        .await;

        let s1 = test_get(proxy_addr, "/strict", "localhost").await;
        assert!(
            s1.starts_with("HTTP/1.1 200 OK") && s1.ends_with("strict"),
            "{s1}"
        );
        let l1 = test_get(proxy_addr, "/loose", "localhost").await;
        assert!(
            l1.starts_with("HTTP/1.1 200 OK") && l1.ends_with("loose"),
            "{l1}"
        );

        tokio::time::sleep(Duration::from_millis(1200)).await;
        fail.store(true, Ordering::Release);

        // must-revalidate entry must NOT be served stale as 200 STALE when origin returns 503.
        let s2 = test_get(proxy_addr, "/strict", "localhost").await;
        assert!(
            s2.starts_with("HTTP/1.1 503"),
            "must-revalidate response wrongly served stale: {s2}"
        );

        // Control: entry without must-revalidate still serves 200 STALE under proxy_cache_use_stale http_503.
        let l2 = test_get(proxy_addr, "/loose", "localhost").await;
        assert!(
            l2.starts_with("HTTP/1.1 200 OK")
                && l2.contains("x-cache: STALE")
                && l2.ends_with("loose"),
            "control without must-revalidate should serve STALE: {l2}"
        );
    }

    #[tokio::test]
    async fn rewrite_path_capture_into_query_percent_encodes_spaces_ampersand_and_plus() {
        let up_addr =
            spawn_http_mock(|_, req| http_resp("200 OK", "", raw_request_path(&req))).await;

        let route = test_route(
            "rewrite-query",
            PathMatch::NginxPrefix("/items/".into()),
            proxy_action("up"),
            crate::model::Settings {
                access_log: None,
                rewrites: vec![crate::model::RewriteRule {
                    regex: crate::regex_util::BoundedRegex::compile(r"^/items/([^/]+)$", false)
                        .unwrap(),
                    replacement: "/lookup?name=$1".into(),
                    flag: crate::model::RewriteFlag::Break,
                }],
                ..Default::default()
            },
        );
        let (proxy_addr, _listener) = start_routes_proxy(
            addr("127.0.0.1:18266"),
            vec![("up", test_backend(up_addr, "up", "up"))],
            vec![route],
        )
        .await;

        for (input, expected) in [
            ("/items/North%20Lake", "/lookup?name=North%20Lake"),
            ("/items/R%26D", "/lookup?name=R%26D"),
            ("/items/A%2BB", "/lookup?name=A%2BB"),
            ("/items/plain", "/lookup?name=plain"),
        ] {
            let resp = test_get(proxy_addr, input, "localhost").await;
            assert!(
                resp.starts_with("HTTP/1.1 200 OK") && resp.ends_with(expected),
                "input {input} expected {expected}, got: {resp}"
            );
        }
    }

    #[tokio::test]
    async fn custom_cache_key_with_request_header_invalidates_all_variants_on_put() {
        let version = Arc::new(AtomicUsize::new(1));
        let up_addr = spawn_http_mock(move |_, text| {
            if text.starts_with("PUT /catalog ") {
                version.store(2, Ordering::Release);
                "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".into()
            } else {
                let lang = raw_header(&text, "accept-language").unwrap_or_else(|| "none".into());
                let body = format!("{lang}-v{}", version.load(Ordering::Acquire));
                http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18267"),
            up_addr,
            "custom_key",
            "/",
            |p| {
                p.key = "$scheme$proxy_host$request_uri$http_accept_language".into();
                p.valid.insert(200, Duration::from_secs(60));
            },
        )
        .await;

        let en1 = test_get_headers(
            proxy_addr,
            "/catalog",
            "localhost",
            "Accept-Language: en\r\n",
        )
        .await;
        assert!(
            en1.contains("x-cache: MISS") && en1.ends_with("en-v1"),
            "{en1}"
        );
        let fr1 = test_get_headers(
            proxy_addr,
            "/catalog",
            "localhost",
            "Accept-Language: fr\r\n",
        )
        .await;
        assert!(
            fr1.contains("x-cache: MISS") && fr1.ends_with("fr-v1"),
            "{fr1}"
        );

        // Confirm both variants are cached.
        let en_hit = test_get_headers(
            proxy_addr,
            "/catalog",
            "localhost",
            "Accept-Language: en\r\n",
        )
        .await;
        assert!(
            en_hit.contains("x-cache: HIT") && en_hit.ends_with("en-v1"),
            "{en_hit}"
        );

        // PUT with Accept-Language: fr must invalidate BOTH fr and en cached variants.
        let put = test_req(
            proxy_addr,
            "PUT",
            "/catalog",
            "localhost",
            "Accept-Language: fr\r\n",
            "v2",
        )
        .await;
        assert!(put.starts_with("HTTP/1.1 204"), "{put}");

        let fr2 = test_get_headers(
            proxy_addr,
            "/catalog",
            "localhost",
            "Accept-Language: fr\r\n",
        )
        .await;
        assert!(
            fr2.contains("x-cache: MISS") && fr2.ends_with("fr-v2"),
            "{fr2}"
        );

        let en2 = test_get_headers(
            proxy_addr,
            "/catalog",
            "localhost",
            "Accept-Language: en\r\n",
        )
        .await;
        assert!(
            en2.contains("x-cache: MISS") && en2.ends_with("en-v2"),
            "en variant remained stale after fr PUT: {en2}"
        );
    }

    #[tokio::test]
    async fn s_maxage_forbids_serving_stale_on_upstream_503() {
        let fail = Arc::new(AtomicBool::new(false));
        let fail_srv = fail.clone();
        let up_addr = spawn_http_mock(move |_, _| {
            if fail_srv.load(Ordering::Acquire) {
                http_resp("503 Service Unavailable", "", "down")
            } else {
                http_resp(
                    "200 OK",
                    "Cache-Control: max-age=600, s-maxage=1\r\n",
                    "shared",
                )
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18268"),
            up_addr,
            "smaxage_stale",
            "/",
            |p| {
                p.stale = vec!["http_503".into()];
            },
        )
        .await;

        let r1 = test_get(proxy_addr, "/shared", "localhost").await;
        assert!(
            r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("shared"),
            "{r1}"
        );

        tokio::time::sleep(Duration::from_millis(1200)).await;
        fail.store(true, Ordering::Release);

        let r2 = test_get(proxy_addr, "/shared", "localhost").await;
        assert!(
            r2.starts_with("HTTP/1.1 503"),
            "expired s-maxage entry wrongly served stale 200: {r2}"
        );
    }

    #[tokio::test]
    async fn h2c_upgrade_initial_request_uses_rewritten_decoded_limits_and_gateway_deadline() {
        // --- Part A: rewrite + percent-encoded path route body limit ---
        let listen_addr = addr("127.0.0.1:18269");
        let lcfg = test_listener_h2(listen_addr, true);
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![lcfg.clone()]);
        let mut vhost = default_vhost(
            listen_addr,
            vec![
                test_route(
                    "default-small",
                    PathMatch::NginxPrefix("/".into()),
                    Action::Return {
                        status: 200,
                        text: "default".into(),
                    },
                    crate::model::Settings {
                        max_body: 4,
                        access_log: None,
                        ..Default::default()
                    },
                ),
                test_route(
                    "upload-large",
                    PathMatch::NginxPrefix("/upload".into()),
                    Action::Return {
                        status: 200,
                        text: "uploaded".into(),
                    },
                    crate::model::Settings {
                        max_body: 512 * 1024,
                        access_log: None,
                        ..Default::default()
                    },
                ),
            ],
        );
        vhost.rewrites.push(crate::model::RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile(r"^/submit$", false).unwrap(),
            replacement: "/upload".into(),
            flag: crate::model::RewriteFlag::Last,
        });
        snapshot.hosts.push(vhost);
        snapshot.reindex();
        let listener =
            super::super::Listener::for_test(crate::runtime::Shared::for_test(snapshot), lcfg);

        let send_h2c = |listener: Arc<super::super::Listener>, raw_req: Vec<u8>| async move {
            let (mut client_io, server) = spawn_h2c_duplex(listener);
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
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = upstream_hits.clone();
        let up_addr = spawn_http_mock(move |_, _| {
            hits_srv.fetch_add(1, Ordering::AcqRel);
            http_resp("200 OK", "", "ok")
        })
        .await;

        let gw_addr = addr("127.0.0.1:18270");
        let mut gw_policy = crate::gateway::Policy {
            backends: vec![(Some("svc".into()), 1)],
            ..Default::default()
        };
        gw_policy.timeouts.request = Some(Duration::from_millis(100));
        let gw_route = gw_route(
            "gw-deadline",
            "/gw",
            Some("svc"),
            crate::model::Settings {
                gateway: Some(gw_policy),
                access_log: None,
                ..Default::default()
            },
        );
        let gw_snap = gw_snapshot(
            gw_addr,
            true,
            vec![("svc", test_backend(up_addr, "svc", "svc"))],
            vec![gw_route.clone()],
            vec![gw_entry("", gw_method_match("/gw", "POST"), 0, gw_route)],
        );
        let gw_listener = super::super::Listener::for_test(
            crate::runtime::Shared::for_test(gw_snap),
            test_listener_h2(gw_addr, true),
        );

        let (mut client_io, server) = spawn_h2c_duplex(gw_listener);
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
    }

    #[tokio::test]
    async fn gateway_url_rewrite_isolates_default_cache_keys_and_hostname_rewrites() {
        let up_addr = spawn_http_mock(|_, text| {
            let body = format!(
                "{}{}",
                raw_header(&text, "host").unwrap_or_default(),
                raw_request_path(&text)
            );
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
        })
        .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let zone_cfg = test_cache_zone("gw-rewrite-cache", &cache_dir);
        let make_rule =
            |id: &str, tier: &str, rule_idx: usize, rewrite: crate::gateway::spec::Rewrite| {
                let mut settings = test_cache_settings(zone_cfg.clone(), |_| {});
                settings.gateway = Some(crate::gateway::Policy {
                    backends: vec![(Some("catalog".into()), 1)],
                    rewrite: Some(rewrite),
                    ..Default::default()
                });
                let route = gw_route(id, "/catalog", Some("catalog"), settings);
                let entry = gw_entry(
                    "",
                    gw_header_match("/catalog", "x-tier", tier),
                    rule_idx,
                    route.clone(),
                );
                (route, entry)
            };

        let rules = [
            make_rule(
                "gw-retail",
                "retail",
                0,
                gw_rewrite(None, Some(gw_replace_full_path("/retail"))),
            ),
            make_rule(
                "gw-wholesale",
                "wholesale",
                1,
                gw_rewrite(None, Some(gw_replace_full_path("/wholesale"))),
            ),
            make_rule(
                "gw-host-a",
                "host-a",
                2,
                gw_rewrite(Some("a.internal"), None),
            ),
            make_rule(
                "gw-host-b",
                "host-b",
                3,
                gw_rewrite(Some("b.internal"), None),
            ),
        ];
        let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
        let (proxy_addr, _listener) = start_gw_proxy(
            addr("127.0.0.1:18275"),
            false,
            vec![("catalog", gw_svc_backend(up_addr, "catalog"))],
            routes,
            entries,
        )
        .await;

        let req = |tier: &str| {
            let hdr = format!("X-Tier: {tier}\r\n");
            async move { test_get_headers(proxy_addr, "/catalog", "shop.test", &hdr).await }
        };

        let r1 = req("retail").await;
        assert!(
            r1.contains("x-cache: MISS") && r1.ends_with("shop.test/retail"),
            "{r1}"
        );
        let r2 = req("retail").await;
        assert!(
            r2.contains("x-cache: HIT") && r2.ends_with("shop.test/retail"),
            "{r2}"
        );

        // Wholesale rule rewrites the same /catalog to /wholesale and must not hit /retail cache.
        let w1 = req("wholesale").await;
        assert!(
            w1.contains("x-cache: MISS") && w1.ends_with("shop.test/wholesale"),
            "wholesale must not receive cached retail response: {w1}"
        );
        let w2 = req("wholesale").await;
        assert!(
            w2.contains("x-cache: HIT") && w2.ends_with("shop.test/wholesale"),
            "{w2}"
        );

        // Hostname-only rewrites on the same /catalog and Service must also be isolated.
        let ha = req("host-a").await;
        assert!(
            ha.contains("x-cache: MISS") && ha.ends_with("a.internal/catalog"),
            "{ha}"
        );
        let hb = req("host-b").await;
        assert!(
            hb.contains("x-cache: MISS") && hb.ends_with("b.internal/catalog"),
            "host-b must not receive cached host-a response: {hb}"
        );
    }

    #[tokio::test]
    async fn gateway_split_read_write_routes_invalidate_get_cache_on_put() {
        let up_addr = spawn_versioned_catalog_mock().await;
        assert_split_catalog_put_invalidates_get(
            addr("127.0.0.1:18276"),
            "gw-split-rw",
            "catalog",
            "catalog",
            vec![("catalog", gw_svc_backend(up_addr, "catalog"))],
            "PUT on uncached route must invalidate GET route cache",
        )
        .await;
    }

    #[tokio::test]
    async fn gateway_split_services_for_same_resource_invalidate_get_cache_on_put() {
        let up_addr = spawn_versioned_catalog_mock().await;
        // Two distinct Service backends pointing at the same upstream address/port.
        assert_split_catalog_put_invalidates_get(
            addr("127.0.0.1:18277"),
            "gw-split-svc",
            "catalog-read",
            "catalog-write",
            vec![
                ("catalog-read", gw_svc_backend(up_addr, "catalog-read")),
                ("catalog-write", gw_svc_backend(up_addr, "catalog-write")),
            ],
            "PUT via different Service must invalidate cached GET for same client resource",
        )
        .await;
    }

    #[tokio::test]
    async fn gateway_url_rewrite_and_redirect_do_not_double_encode_percent_escapes() {
        let up_addr = spawn_http_mock(|_, text| {
            let req_path = raw_request_path(&text);
            let status = match req_path {
                "/reports/Q1%20summary"
                | "/reports/Q1%20dir/sub%20file"
                | "/reports/Q1%20dir/lit%2520file" => "200 OK",
                _ => "404 Not Found",
            };
            http_resp(status, "", req_path)
        })
        .await;

        let rules = [
            gw_rule(
                "gw-rw-full",
                "/full",
                Some("reports"),
                0,
                crate::gateway::Policy {
                    backends: vec![(Some("reports".into()), 1)],
                    rewrite: Some(gw_rewrite(
                        None,
                        Some(gw_replace_full_path("/reports/Q1%20summary")),
                    )),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
            gw_rule(
                "gw-rw-prefix",
                "/old",
                Some("reports"),
                1,
                crate::gateway::Policy {
                    backends: vec![(Some("reports".into()), 1)],
                    rewrite: Some(gw_rewrite(
                        None,
                        Some(gw_replace_prefix("/reports/Q1%20dir")),
                    )),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
            gw_rule(
                "gw-redir-full",
                "/redir-full",
                Some("reports"),
                2,
                crate::gateway::Policy {
                    redirect: Some(gw_redirect_302(
                        None,
                        Some(gw_replace_full_path("/reports/Q1%20summary")),
                    )),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
            gw_rule(
                "gw-redir-prefix",
                "/redir-prefix",
                Some("reports"),
                3,
                crate::gateway::Policy {
                    redirect: Some(gw_redirect_302(
                        None,
                        Some(gw_replace_prefix("/reports/Q1%20dir")),
                    )),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
        ];
        let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
        let (proxy_addr, _listener) = start_gw_proxy(
            addr("127.0.0.1:18278"),
            false,
            vec![("reports", gw_svc_backend(up_addr, "reports"))],
            routes,
            entries,
        )
        .await;

        let resp_full = test_get(proxy_addr, "/full", "shop.test").await;
        assert!(
            resp_full.starts_with("HTTP/1.1 200 OK")
                && resp_full.ends_with("/reports/Q1%20summary"),
            "ReplaceFullPath double-encoded percent escape: {resp_full}"
        );

        let resp_prefix = test_get(proxy_addr, "/old/sub%20file", "shop.test").await;
        assert!(
            resp_prefix.starts_with("HTTP/1.1 200 OK")
                && resp_prefix.ends_with("/reports/Q1%20dir/sub%20file"),
            "ReplacePrefixMatch double-encoded prefix or mis-encoded suffix: {resp_prefix}"
        );

        // Literal %20 in client path (/old/lit%2520file -> decoded /old/lit%20file) must still encode once to %2520.
        let resp_lit = test_get(proxy_addr, "/old/lit%2520file", "shop.test").await;
        assert!(
            resp_lit.starts_with("HTTP/1.1 200 OK")
                && resp_lit.ends_with("/reports/Q1%20dir/lit%2520file"),
            "ReplacePrefixMatch failed to preserve single encoding of literal percent in suffix: {resp_lit}"
        );

        let redir_full = test_get(proxy_addr, "/redir-full", "shop.test").await;
        assert!(
            redir_full.starts_with("HTTP/1.1 302")
                && redir_full.contains("location: http://shop.test/reports/Q1%20summary\r\n"),
            "RequestRedirect ReplaceFullPath double-encoded Location: {redir_full}"
        );

        let redir_prefix = test_get(proxy_addr, "/redir-prefix/sub%20file", "shop.test").await;
        assert!(
            redir_prefix.starts_with("HTTP/1.1 302")
                && redir_prefix
                    .contains("location: http://shop.test/reports/Q1%20dir/sub%20file\r\n"),
            "RequestRedirect ReplacePrefixMatch double-encoded Location: {redir_prefix}"
        );
    }

    #[tokio::test]
    async fn static_file_if_match_rejects_stale_etag_on_range_and_plain_get_with_412() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("asset.bin");
        std::fs::write(&file_path, b"AAAABBBB").unwrap();

        let route = test_route(
            "static-if-match",
            PathMatch::NginxPrefix("/".into()),
            Action::Static,
            crate::model::Settings {
                root: dir.path().to_path_buf(),
                access_log: None,
                ..Default::default()
            },
        );
        let (proxy_addr, _listener) =
            start_routes_proxy(addr("127.0.0.1:18279"), vec![], vec![route]).await;

        let first = test_get_headers(
            proxy_addr,
            "/asset.bin",
            "static.test",
            "Range: bytes=0-3\r\n",
        )
        .await;
        assert!(
            first.starts_with("HTTP/1.1 206") && first.ends_with("AAAA"),
            "{first}"
        );
        let etag_v1 = raw_header(&first, "etag").expect("missing ETag");

        // Atomically replace with CCCCDDDD.
        let tmp = dir.path().join("asset.tmp");
        std::fs::write(&tmp, b"CCCCDDDD").unwrap();
        std::fs::rename(&tmp, &file_path).unwrap();

        // Range request with stale If-Match must return 412 (never 206 DDDD).
        let stale_range = test_get_headers(
            proxy_addr,
            "/asset.bin",
            "static.test",
            &format!("If-Match: {etag_v1}\r\nRange: bytes=4-7\r\n"),
        )
        .await;
        assert!(
            stale_range.starts_with("HTTP/1.1 412"),
            "stale If-Match with Range must return 412, got: {stale_range}"
        );

        // Plain GET (without Range) with stale If-Match must also bypass fast path and return 412.
        let stale_plain = test_get_headers(
            proxy_addr,
            "/asset.bin",
            "static.test",
            &format!("If-Match: {etag_v1}\r\n"),
        )
        .await;
        assert!(
            stale_plain.starts_with("HTTP/1.1 412"),
            "stale If-Match on plain GET must return 412, got: {stale_plain}"
        );
    }

    #[tokio::test]
    async fn gateway_prefix_rewrite_and_host_redirect_preserve_encoded_slashes() {
        let up_addr = spawn_http_mock(|_, text| {
            let req_path = raw_request_path(&text);
            let status = if req_path == "/archive/acct%2F42" {
                "200 OK"
            } else {
                "404 Not Found"
            };
            http_resp(status, "", req_path)
        })
        .await;

        let rules = [
            gw_rule(
                "gw-prefix-slash",
                "/prefix",
                Some("archive"),
                0,
                crate::gateway::Policy {
                    backends: vec![(Some("archive".into()), 1)],
                    rewrite: Some(gw_rewrite(None, Some(gw_replace_prefix("/archive")))),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
            gw_rule(
                "gw-host-redir",
                "/keep",
                Some("archive"),
                1,
                crate::gateway::Policy {
                    redirect: Some(gw_redirect_302(Some("moved.test"), None)),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
            gw_rule(
                "gw-prefix-redir",
                "/redir-prefix",
                Some("archive"),
                2,
                crate::gateway::Policy {
                    redirect: Some(gw_redirect_302(
                        Some("moved.test"),
                        Some(gw_replace_prefix("/archive")),
                    )),
                    listener_port: 80,
                    ..Default::default()
                },
            ),
        ];
        let (routes, entries): (Vec<_>, Vec<_>) = rules.into_iter().unzip();
        let (proxy_addr, _listener) = start_gw_proxy(
            addr("127.0.0.1:18280"),
            false,
            vec![("archive", gw_svc_backend(up_addr, "archive"))],
            routes,
            entries,
        )
        .await;

        let resp_rw = test_get(proxy_addr, "/prefix/acct%2F42", "shop.test").await;
        assert!(
            resp_rw.starts_with("HTTP/1.1 200 OK") && resp_rw.ends_with("/archive/acct%2F42"),
            "ReplacePrefixMatch decoded %2F in suffix: {resp_rw}"
        );

        let resp_enc_prefix = test_get(proxy_addr, "/pre%66ix/acct%2F42", "shop.test").await;
        assert!(
            resp_enc_prefix.starts_with("HTTP/1.1 200 OK")
                && resp_enc_prefix.ends_with("/archive/acct%2F42"),
            "encoded prefix rewrite lost %2F in suffix: {resp_enc_prefix}"
        );

        let resp_host = test_get(proxy_addr, "/keep/acct%2F42?x=1", "shop.test").await;
        assert!(
            resp_host.starts_with("HTTP/1.1 302")
                && resp_host.contains("location: http://moved.test/keep/acct%2F42?x=1\r\n"),
            "host-only redirect decoded %2F: {resp_host}"
        );

        let resp_predir = test_get(proxy_addr, "/redir-prefix/acct%2F42", "shop.test").await;
        assert!(
            resp_predir.starts_with("HTTP/1.1 302")
                && resp_predir.contains("location: http://moved.test/archive/acct%2F42\r\n"),
            "prefix redirect decoded %2F: {resp_predir}"
        );
    }

    #[tokio::test]
    async fn write_location_relative_and_full_url_with_port_invalidate_cached_entry() {
        let version = Arc::new(AtomicUsize::new(1));
        let next_location = Arc::new(std::sync::Mutex::new(String::from("item")));
        let version_srv = version.clone();
        let location_srv = next_location.clone();
        let up_addr = spawn_http_mock(move |_, text| {
            if text.starts_with("POST /catalog/edit ") {
                version_srv.fetch_add(1, Ordering::AcqRel);
                let loc = location_srv.lock().unwrap().clone();
                http_resp("201 Created", &format!("Location: {loc}\r\n"), "")
            } else {
                let body = format!("version{}", version_srv.load(Ordering::Acquire));
                http_resp("200 OK", "Cache-Control: max-age=60\r\n", &body)
            }
        })
        .await;

        let (_cache_dir, proxy_addr, _listener) = start_single_backend_cache_proxy(
            addr("127.0.0.1:18281"),
            up_addr,
            "loc-inval",
            "/catalog",
            |_| {},
        )
        .await;
        let host_with_port = format!("127.0.0.1:{}", proxy_addr.port());

        // Warm /catalog/item -> version1.
        let g1 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
        assert!(
            g1.contains("x-cache: MISS") && g1.ends_with("version1"),
            "{g1}"
        );
        let g2 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
        assert!(
            g2.contains("x-cache: HIT") && g2.ends_with("version1"),
            "{g2}"
        );

        // 1. Relative Location "item" from POST /catalog/edit resolves to /catalog/item -> invalidates.
        *next_location.lock().unwrap() = "item".into();
        let p1 = test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
        assert!(p1.starts_with("HTTP/1.1 201"), "{p1}");
        let g3 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
        assert!(
            g3.contains("x-cache: MISS") && g3.ends_with("version2"),
            "relative Location must invalidate resolved sibling URI: {g3}"
        );

        // 2. Full same-origin URL with explicit listening port -> invalidates.
        *next_location.lock().unwrap() = format!("http://{host_with_port}/catalog/item");
        let p2 = test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
        assert!(p2.starts_with("HTTP/1.1 201"), "{p2}");
        let g4 = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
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
            let p_foreign =
                test_req(proxy_addr, "POST", "/catalog/edit", &host_with_port, "", "").await;
            assert!(p_foreign.starts_with("HTTP/1.1 201"), "{p_foreign}");
            let g_cached = test_get(proxy_addr, "/catalog/item", &host_with_port).await;
            assert!(
                g_cached.contains("x-cache: HIT") && g_cached.ends_with("version3"),
                "foreign-origin Location must not invalidate cache: {g_cached}"
            );
        }
    }

    #[tokio::test]
    async fn http2_gateway_vary_host_isolates_sites_and_preserves_explicit_port_upstream() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let up_addr = spawn_http_mock(move |_, req| {
            let host = raw_header(&req, "host").unwrap_or_default();
            let path = raw_request_path(&req);
            hits_srv.fetch_add(1, Ordering::SeqCst);
            let (status, body) = if path == "/report" {
                if host == "reports.example:8080" {
                    ("200 OK", format!("report-ok:{host}"))
                } else {
                    ("404 Not Found", format!("wrong-host:{host}"))
                }
            } else {
                ("200 OK", format!("site:{host}"))
            };
            http_resp(status, "Vary: Host\r\nCache-Control: max-age=60\r\n", &body)
        })
        .await;

        let dir = tempfile::tempdir().unwrap();
        let gw_policy = crate::gateway::Policy {
            backends: vec![(Some("gw:catalog".into()), 1)],
            listener_port: 80,
            ..Default::default()
        };
        let mut cached_settings =
            test_cache_settings(test_cache_zone("h2-vary-host", &dir), |_| {});
        cached_settings.gateway = Some(gw_policy.clone());
        let cached_route = gw_route(
            "gw-catalog",
            "/catalog",
            Some("gw:catalog"),
            cached_settings,
        );
        let report_route = gw_route(
            "gw-report",
            "/report",
            Some("gw:catalog"),
            crate::model::Settings {
                gateway: Some(gw_policy),
                ..Default::default()
            },
        );

        let (proxy_addr, _listener) = start_gw_proxy(
            addr("127.0.0.1:18282"),
            true,
            vec![("gw:catalog", gw_svc_backend(up_addr, "catalog"))],
            vec![cached_route.clone(), report_route.clone()],
            vec![
                gw_entry(
                    "en.catalog.test",
                    gw_path_match("/catalog"),
                    0,
                    cached_route.clone(),
                ),
                gw_entry(
                    "fr.catalog.test",
                    gw_path_match("/catalog"),
                    1,
                    cached_route,
                ),
                gw_entry("reports.example", gw_path_match("/report"), 2, report_route),
            ],
        )
        .await;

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
        let h1 = test_get(proxy_addr, "/report", "reports.example:8080").await;
        assert!(
            h1.starts_with("HTTP/1.1 200") && h1.ends_with("report-ok:reports.example:8080"),
            "{h1}"
        );

        conn_task.abort();
    }

    #[tokio::test]
    async fn plain_cache_fast_path_isolates_namespaced_routes() {
        let up_addr = spawn_http_mock(|idx, _| {
            http_resp(
                "200 OK",
                "Cache-Control: max-age=60\r\n",
                &format!("resp-{}", idx + 1),
            )
        })
        .await;

        let cache_dir = tempfile::tempdir().unwrap();
        let zone = test_cache_zone("ns-plain-iso", &cache_dir);
        let listen_addr = addr("127.0.0.1:18283");
        let backend = test_backend_with_origins(
            &[up_addr],
            "shared-up",
            "shared-up",
            crate::backend::Balance::RoundRobin,
        );

        let make_ns_route = |id: &str, ns: Option<&str>| {
            let mut settings = test_cache_settings(zone.clone(), |_| {});
            settings.access_log = None;
            Arc::new(crate::model::Route {
                id: id.into(),
                metrics: Default::default(),
                namespace: ns.map(str::to_owned),
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/item".into()),
                action: proxy_action("shared-up"),
                settings,
                script: None,
                plugin_config: None,
                allowed_backends: Default::default(),
            })
        };

        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![test_listener(listen_addr)]);
        snapshot.backends.insert("shared-up".into(), backend);
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["a.test".into()],
            ingress: false,
            default: false,
            rewrites: vec![],
            routes: vec![make_ns_route("r-a", Some("ns-a"))],
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["b.test".into()],
            ingress: false,
            default: false,
            rewrites: vec![],
            routes: vec![make_ns_route("r-b", Some("ns-b"))],
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["plain.test".into()],
            ingress: false,
            default: true,
            rewrites: vec![],
            routes: vec![make_ns_route("r-plain", None)],
        });
        snapshot.reindex();

        let (proxy_addr, listener) =
            start_test_proxy(crate::runtime::Shared::for_test(snapshot), listen_addr).await;

        // Warm ns-a and confirm plain fast path hits for ns-a.
        let a1 = test_get(proxy_addr, "/item", "a.test").await;
        assert!(
            a1.contains("x-cache: MISS") && a1.ends_with("resp-1"),
            "{a1}"
        );
        assert!(
            is_plain_fast_path(&listener, "/item", "a.test"),
            "warm namespaced cache route must hit plain fast path"
        );
        let a2 = test_get(proxy_addr, "/item", "a.test").await;
        assert!(
            a2.contains("x-cache: HIT") && a2.ends_with("resp-1"),
            "{a2}"
        );

        // ns-b shares the cache zone, backend, and URI, so it must NOT see ns-a's cached body.
        assert!(
            !is_plain_fast_path(&listener, "/item", "b.test"),
            "unwarmed ns-b must miss plain fast path instead of leaking ns-a"
        );
        let b1 = test_get(proxy_addr, "/item", "b.test").await;
        assert!(
            b1.contains("x-cache: MISS") && b1.ends_with("resp-2"),
            "{b1}"
        );
        assert!(is_plain_fast_path(&listener, "/item", "b.test"));
        let b2 = test_get(proxy_addr, "/item", "b.test").await;
        assert!(
            b2.contains("x-cache: HIT") && b2.ends_with("resp-2"),
            "{b2}"
        );

        // Unscoped route (namespace: None) must also remain isolated from ns-a and ns-b.
        let p1 = test_get(proxy_addr, "/item", "plain.test").await;
        assert!(
            p1.contains("x-cache: MISS") && p1.ends_with("resp-3"),
            "{p1}"
        );
        assert!(is_plain_fast_path(&listener, "/item", "plain.test"));
        let p2 = test_get(proxy_addr, "/item", "plain.test").await;
        assert!(
            p2.contains("x-cache: HIT") && p2.ends_with("resp-3"),
            "{p2}"
        );

        // Re-verify ns-a still serves its own cached entry.
        let a3 = test_get(proxy_addr, "/item", "a.test").await;
        assert!(
            a3.contains("x-cache: HIT") && a3.ends_with("resp-1"),
            "{a3}"
        );
    }

    #[tokio::test]
    async fn failing_v2_response_plugin_runs_once_per_request_with_and_without_cache() {
        use wasm_encoder::{
            CodeSection, CustomSection, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction as I, MemorySection, MemoryType, Module, TypeSection,
            ValType,
        };

        let up_addr = spawn_http_mock(|_, _| {
            http_resp("200 OK", "Cache-Control: max-age=60\r\n", "origin-ok")
        })
        .await;

        let mut wm = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], [ValType::I32]);
        wm.section(&types);

        let mut imports = ImportSection::new();
        imports.import(
            "rgnix_v2",
            "decide_pass",
            wasm_encoder::EntityType::Function(0),
        );
        wm.section(&imports);

        let mut funcs = FunctionSection::new();
        funcs.function(0); // on_request
        funcs.function(0); // on_response
        wm.section(&funcs);

        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        wm.section(&mems);

        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("on_request", ExportKind::Func, 1);
        exports.export("on_response", ExportKind::Func, 2);
        wm.section(&exports);

        let mut code = CodeSection::new();
        let mut on_req = Function::new([]);
        on_req.instruction(&I::Call(0));
        on_req.instruction(&I::End);
        code.function(&on_req);

        let mut on_resp = Function::new([]);
        on_resp.instruction(&I::Unreachable);
        on_resp.instruction(&I::End);
        code.function(&on_resp);
        wm.section(&code);

        wm.section(&CustomSection {
            name: "rgnix.abi".into(),
            data: b"2".as_slice().into(),
        });
        let wasm_bytes = wm.finish();

        let listen_addr = addr("127.0.0.1:18284");
        let cache_dir = tempfile::tempdir().unwrap();
        let zone = test_cache_zone("v2-fail-once", &cache_dir);

        let mut snapshot = test_snapshot(
            listen_addr,
            vec![(
                "up",
                test_backend_with_origins(
                    &[up_addr],
                    "up",
                    "up",
                    crate::backend::Balance::RoundRobin,
                ),
            )],
            vec![],
        );
        let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 4);
        let trap_script = shared.compiler.from_bytes(&wasm_bytes, true).unwrap();

        let mut plain_settings = crate::model::Settings::default();
        plain_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailClosed;
        let mut cached_settings = test_cache_settings(zone, |_| {});
        cached_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailClosed;

        snapshot.hosts[0].routes = vec![
            Arc::new(crate::model::Route {
                id: "v2-trap-plain".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/plain".into()),
                action: proxy_action("up"),
                settings: plain_settings,
                script: Some(trap_script.clone()),
                plugin_config: None,
                allowed_backends: Default::default(),
            }),
            Arc::new(crate::model::Route {
                id: "v2-trap-cached".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::NginxPrefix("/cached".into()),
                action: proxy_action("up"),
                settings: cached_settings,
                script: Some(trap_script),
                plugin_config: None,
                allowed_backends: Default::default(),
            }),
        ];
        snapshot.reindex();
        shared.publish(snapshot).unwrap();

        let (proxy_addr, _listener) = start_test_proxy(shared.clone(), listen_addr).await;

        let r_plain = test_get(proxy_addr, "/plain", "test").await;
        assert!(r_plain.starts_with("HTTP/1.1 500"), "{r_plain}");
        let plain_errors = shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&["v2-trap-plain", "error"])
            .get();
        assert_eq!(
            plain_errors, 1,
            "FailClosed on_response trap without cache must run once, not again on the 500 error"
        );

        let r_cached = test_get(proxy_addr, "/cached", "test").await;
        assert!(r_cached.starts_with("HTTP/1.1 500"), "{r_cached}");
        let cached_errors = shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&["v2-trap-cached", "error"])
            .get();
        assert_eq!(
            cached_errors, 1,
            "FailClosed on_response trap during cache preview must run once, not again on the 500 error"
        );
    }

    #[tokio::test]
    async fn plain_fast_path_emits_combined_and_json_access_logs() {
        let log_dir = tempfile::tempdir().unwrap();
        let combined_path = log_dir.path().join("combined.log");
        let json_path = log_dir.path().join("json.log");
        let listen_addr = addr("127.0.0.1:18285");

        let mut combined_settings = crate::model::Settings {
            access_log: Some(combined_path.clone()),
            ..Default::default()
        };
        combined_settings.log_policy.json = false;
        let mut json_settings = crate::model::Settings {
            access_log: Some(json_path.clone()),
            ..Default::default()
        };
        json_settings.log_policy.json = true;

        let routes = vec![
            test_route(
                "r-combined",
                PathMatch::Exact("/combined".into()),
                Action::Return {
                    status: 200,
                    text: "ok-combined".into(),
                },
                combined_settings,
            ),
            test_route(
                "r-json",
                PathMatch::Exact("/json".into()),
                Action::Return {
                    status: 201,
                    text: "ok-json".into(),
                },
                json_settings,
            ),
        ];
        let (proxy_addr, listener) = start_routes_proxy(listen_addr, vec![], routes).await;

        assert!(
            is_plain_fast_path(&listener, "/combined", "log.test"),
            "access_log combined route without script must stay on plain fast path"
        );
        assert!(
            is_plain_fast_path(&listener, "/json", "log.test"),
            "access_log json route without script must stay on plain fast path"
        );

        let r1 = test_get_headers(
            proxy_addr,
            "/combined?token=secret123&x=1",
            "log.test",
            "User-Agent: plain-ua\r\nReferer: https://ref.test/?api_key=k\r\n",
        )
        .await;
        assert!(
            r1.starts_with("HTTP/1.1 200 OK") && r1.ends_with("ok-combined"),
            "{r1}"
        );

        let r2 = test_get_headers(
            proxy_addr,
            "/json?token=secret456",
            "log.test",
            "User-Agent: plain-json-ua\r\n",
        )
        .await;
        assert!(
            r2.starts_with("HTTP/1.1 201") && r2.ends_with("ok-json"),
            "{r2}"
        );

        let wait_log = |p: std::path::PathBuf| async move {
            for _ in 0..40 {
                if let Ok(s) = std::fs::read_to_string(&p)
                    && !s.trim().is_empty()
                {
                    return s;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            std::fs::read_to_string(&p).unwrap_or_default()
        };
        let combined_line = wait_log(combined_path).await;
        assert!(
            combined_line.contains("\"GET /combined?token=[REDACTED]&x=1 HTTP/1.1\" 200 11")
                && combined_line.contains("\"https://ref.test/?api_key=[REDACTED]\"")
                && combined_line.contains("\"plain-ua\"")
                && combined_line.contains("route=\"r-combined\""),
            "unexpected combined log line: {combined_line}"
        );
        let json_line = wait_log(json_path).await;
        let parsed: serde_json::Value =
            serde_json::from_str(json_line.trim()).expect("valid JSON access log");
        assert_eq!(parsed["method"], "GET");
        assert_eq!(parsed["uri"], "/json?token=[REDACTED]");
        assert_eq!(parsed["protocol"], "HTTP/1.1");
        assert_eq!(parsed["status"], 201);
        assert_eq!(parsed["bytes"], 7);
        assert_eq!(parsed["route"], "r-json");
        assert_eq!(parsed["user_agent"], "plain-json-ua");
        assert_eq!(parsed["trace_sampled"], false);
        assert!(parsed["grpc_status"].is_null());
    }

    async fn start_real_listener(
        shared: Arc<crate::runtime::Shared>,
        config: crate::model::Listener,
    ) -> (
        SocketAddr,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        use crate::runtime::BackgroundService as _;
        let std_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_sock.set_nonblocking(true).unwrap();
        let bound = std_sock.local_addr().unwrap();
        let listener = super::super::Listener::for_test_bound(shared, config, std_sock);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            listener.start(stop_rx).await;
        });
        (bound, stop_tx, task)
    }

    #[tokio::test]
    async fn h2_zero_request_and_idle_ping_connections_expire_and_release_handshakes() {
        let listen_addr = addr("127.0.0.1:18301");
        let listener_cfg = test_listener_h2(listen_addr, true);
        let mut settings = no_log_settings();
        settings.client_header_timeout = Duration::from_millis(200);
        settings.keepalive = Duration::from_millis(200);
        let route = test_route(
            "h2-idle",
            PathMatch::NginxPrefix("/".into()),
            Action::Return {
                status: 200,
                text: "pong".into(),
            },
            settings,
        );
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
        snapshot.hosts.push(default_vhost(listen_addr, vec![route]));
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (bound, stop_tx, task) = start_real_listener(shared.clone(), listener_cfg).await;

        // 1. Zero-request H2 client sending PING frames every 40ms MUST still expire at
        // client_header_timeout (200ms) and release its handshake slot.
        {
            let mut tcp = tokio::net::TcpStream::connect(bound).await.unwrap();
            // H2 client preface + empty SETTINGS frame (9 bytes).
            tcp.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                .await
                .unwrap();
            tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
            let ping_frame = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut closed = false;
            let mut scratch = [0u8; 256];
            while Instant::now() < deadline {
                if tcp.write_all(&ping_frame).await.is_err() {
                    closed = true;
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(40), tcp.read(&mut scratch)).await
                {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        closed = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(
                closed,
                "zero-request H2 client answering/sending PINGs must expire at client_header_timeout"
            );
        }
        // Wait briefly for server task cleanup and verify handshake slot was released.
        for _ in 0..40 {
            if shared.telemetry.traffic.hyper_pending.get() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            shared.telemetry.traffic.hyper_pending.get(),
            0,
            "expired zero-request H2 connection must release hyper_pending handshake lease"
        );

        // 2. Post-request idle H2 connection receiving PINGs every 40ms MUST expire at keepalive (200ms).
        {
            let stream =
                hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(bound).await.unwrap());
            let (mut sender, mut conn) =
                hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .timer(hyper_util::rt::TokioTimer::new())
                    .keep_alive_interval(Duration::from_millis(40))
                    .keep_alive_while_idle(true)
                    .handshake::<_, http_body_util::Empty<Bytes>>(stream)
                    .await
                    .unwrap();
            let conn_task = tokio::spawn(async move {
                let _ = (&mut conn).await;
            });
            let req = Request::builder()
                .uri("http://example.test/")
                .body(http_body_util::Empty::<Bytes>::new())
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), 200);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"pong");

            // Keep `sender` alive (idle connection, 0 active streams, client sending PINGs every 40ms).
            assert!(
                tokio::time::timeout(Duration::from_secs(2), conn_task)
                    .await
                    .is_ok(),
                "idle H2 connection must expire after keepalive even when PINGs flow"
            );
            drop(sender);
        }

        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn h2_server_and_h2_upstream_accept_headers_above_16k_up_to_64k() {
        // Start an h2c upstream server that accepts 64 KiB headers and echoes a ~28 KiB response header.
        let up_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_sock.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let Ok((stream, _)) = up_sock.accept().await else {
                return;
            };
            let svc =
                hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let count = req
                        .headers()
                        .iter()
                        .filter(|(k, _)| k.as_str().starts_with("x-req-big-"))
                        .count();
                    let mut builder = Response::builder().status(200);
                    for i in 0..28 {
                        builder = builder.header(format!("x-resp-big-{i:02}"), "r".repeat(900));
                    }
                    Ok::<_, std::convert::Infallible>(
                        builder
                            .body(Full::new(Bytes::from(format!("hdrs={count}"))))
                            .unwrap(),
                    )
                });
            let mut h2 =
                hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
            h2.max_header_list_size(65536);
            let _ = h2
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });

        let listen_addr = addr("127.0.0.1:18302");
        let listener_cfg = test_listener_h2(listen_addr, true);
        let mut settings = no_log_settings();
        settings.upstream.protocol = crate::upstream::Protocol::Http2;
        let mut backend = crate::backend::Backend::new(
            vec![crate::model::Endpoint {
                address: up_addr,
                weight: 1,
            }],
            false,
            "up.test".into(),
            "up.test".into(),
        );
        backend.profile.protocol = crate::upstream::Protocol::Http2;
        let route = test_route(
            "h2-big-hdrs",
            PathMatch::NginxPrefix("/".into()),
            proxy_action("up"),
            settings,
        );
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
        snapshot.backends.insert("up".into(), Arc::new(backend));
        snapshot.hosts.push(default_vhost(listen_addr, vec![route]));
        snapshot.reindex();
        let shared = crate::runtime::Shared::for_test(snapshot);
        let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

        let stream =
            hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(bound).await.unwrap());
        let (mut sender, conn) =
            hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .max_header_list_size(65536)
                .handshake::<_, http_body_util::Empty<Bytes>>(stream)
                .await
                .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut req_builder = Request::builder().uri("http://up.test/big");
        // ~26 KiB request headers (> 16 KiB hyper default, < 64 KiB configured limit).
        for i in 0..28 {
            req_builder = req_builder.header(format!("x-req-big-{i:02}"), "q".repeat(900));
        }
        let resp = sender
            .send_request(
                req_builder
                    .body(http_body_util::Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            resp.headers()
                .get("x-resp-big-27")
                .and_then(|v| v.to_str().ok()),
            Some("r".repeat(900).as_str())
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"hdrs=28");

        drop(sender);
        let _ = stop_tx.send(true);
        conn_task.abort();
        up_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn proxy_trusted_pp_listener_exempts_lb_and_rekeys_admission_on_real_client_ip() {
        let listen_addr = addr("127.0.0.1:18303");
        let listener_cfg = crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: true,
            proxy_trusted: vec!["127.0.0.1/32".parse().unwrap()],
            tls_policy: Default::default(),
        };
        let route = test_route(
            "pp-adm",
            PathMatch::NginxPrefix("/".into()),
            Action::Return {
                status: 200,
                text: "ok".into(),
            },
            no_log_settings(),
        );
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
        snapshot.hosts.push(default_vhost(listen_addr, vec![route]));
        snapshot.reindex();
        let mut limits = super::super::admission::test_limits();
        limits.hyper_max_connections = 10;
        limits.hyper_max_connections_per_ip = 1;
        limits.hyper_max_handshakes = 10;
        limits.hyper_max_handshakes_per_ip = 1;
        let telemetry = super::super::admission::test_telemetry();
        let mut shared_val = Arc::try_unwrap(crate::runtime::Shared::for_test(snapshot))
            .ok()
            .unwrap();
        shared_val.hyper_admission = super::super::admission::Admission::new(&limits, 1, telemetry);
        let shared = Arc::new(shared_val);
        let (bound, stop_tx, task) = start_real_listener(shared, listener_cfg).await;

        // Open 2 simultaneous connections from the same trusted LB IP (127.0.0.1) with
        // distinct PROXY protocol client IPs; both must succeed despite per_ip=1 & handshake_ip=1.
        let mut c1 = tokio::net::TcpStream::connect(bound).await.unwrap();
        let mut c2 = tokio::net::TcpStream::connect(bound).await.unwrap();
        c1.write_all(b"PROXY TCP4 198.51.100.1 10.0.0.1 50001 80\r\n")
            .await
            .unwrap();
        c2.write_all(b"PROXY TCP4 198.51.100.2 10.0.0.1 50002 80\r\n")
            .await
            .unwrap();
        c1.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        c2.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut b1 = [0u8; 256];
        let mut b2 = [0u8; 256];
        let n1 = tokio::time::timeout(Duration::from_secs(2), c1.read(&mut b1))
            .await
            .unwrap()
            .unwrap();
        let n2 = tokio::time::timeout(Duration::from_secs(2), c2.read(&mut b2))
            .await
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&b1[..n1]).starts_with("HTTP/1.1 200"));
        assert!(String::from_utf8_lossy(&b2[..n2]).starts_with("HTTP/1.1 200"));

        // A 2nd simultaneous connection carrying the SAME real client IP (198.51.100.1)
        // must be rejected on rekey because hyper_max_connections_per_ip = 1.
        let mut c3 = tokio::net::TcpStream::connect(bound).await.unwrap();
        c3.write_all(b"PROXY TCP4 198.51.100.1 10.0.0.1 50003 80\r\nGET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut b3 = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c3.read_to_end(&mut b3)).await;
        assert!(
            b3.is_empty(),
            "second concurrent connection for same PP client IP must be rejected on rekey, got {:?}",
            String::from_utf8_lossy(&b3)
        );

        drop((c1, c2, c3));
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    #[tokio::test]
    async fn plain_static_does_not_cache_unsettled_file_on_same_length_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("app.txt");
        let fixed_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        std::fs::write(&file_path, b"VERSION1").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();

        let listen_addr = addr("127.0.0.1:18304");
        let mut settings = no_log_settings();
        settings.root = dir.path().to_path_buf();
        let route = test_route(
            "plain-static",
            PathMatch::NginxPrefix("/".into()),
            Action::Static,
            settings,
        );
        let (proxy_addr, listener) = start_routes_proxy(listen_addr, vec![], vec![route]).await;
        assert!(is_plain_fast_path(&listener, "/app.txt", "static.test"));

        let r1 = test_get(proxy_addr, "/app.txt", "static.test").await;
        assert!(
            r1.starts_with("HTTP/1.1 200") && r1.ends_with("VERSION1"),
            "{r1}"
        );

        // Immediate same-length overwrite preserving mtime while unsettled (< 1s):
        // plain static cache MUST NOT serve stale VERSION1 bytes.
        std::fs::write(&file_path, b"VERSION2").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file_path)
            .unwrap()
            .set_modified(fixed_mtime)
            .unwrap();
        let r2 = test_get(proxy_addr, "/app.txt", "static.test").await;
        assert!(
            r2.starts_with("HTTP/1.1 200") && r2.ends_with("VERSION2"),
            "{r2}"
        );
    }

    #[tokio::test]
    async fn plain_path_logs_proxy_address_and_honors_script_bypass_error_policy_and_capabilities()
    {
        // (a) Plain access log records proxy_address behind PROXY protocol (not 127.0.0.1).
        let log_dir = tempfile::tempdir().unwrap();
        let json_log = log_dir.path().join("pp-plain.log");
        let pp_listen_addr = addr("127.0.0.1:18305");
        let pp_listener_cfg = crate::model::Listener {
            address: pp_listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: true,
            proxy_trusted: vec!["127.0.0.1/32".parse().unwrap()],
            tls_policy: Default::default(),
        };
        let mut log_settings = crate::model::Settings {
            access_log: Some(json_log.clone()),
            ..Default::default()
        };
        log_settings.log_policy.json = true;
        let pp_route = test_route(
            "pp-log",
            PathMatch::Exact("/pp".into()),
            Action::Return {
                status: 200,
                text: "pp-ok".into(),
            },
            log_settings,
        );
        let mut pp_snap = crate::model::RuntimeSnapshot::empty(vec![pp_listener_cfg.clone()]);
        pp_snap
            .hosts
            .push(default_vhost(pp_listen_addr, vec![pp_route]));
        pp_snap.reindex();
        let pp_shared = crate::runtime::Shared::for_test(pp_snap);
        let (pp_bound, pp_stop, pp_task) = start_real_listener(pp_shared, pp_listener_cfg).await;
        {
            let mut s = tokio::net::TcpStream::connect(pp_bound).await.unwrap();
            s.write_all(b"PROXY TCP4 203.0.113.77 10.0.0.1 45678 80\r\nGET /pp HTTP/1.1\r\nHost: pp.test\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        }
        let mut line = String::new();
        for _ in 0..40 {
            if let Ok(s) = std::fs::read_to_string(&json_log)
                && !s.trim().is_empty()
            {
                line = s;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let parsed: serde_json::Value =
            serde_json::from_str(line.trim()).expect("valid JSON access log");
        assert_eq!(
            parsed["client"], "203.0.113.77",
            "plain access log must record real PROXY protocol client IP"
        );
        let _ = pp_stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), pp_task).await;

        // (b), (c), (d): script bypass ("enabled": "false"), on_error FailOpen/Fallback,
        // and protected x-rgnix-* header enforcement on H1 routes.
        let primary_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "primary")).await;
        let fallback_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "fallback")).await;
        let listen_addr = addr("127.0.0.1:18306");
        let mut snapshot = test_snapshot(
            listen_addr,
            vec![
                (
                    "primary",
                    test_backend_with_origins(
                        &[primary_addr],
                        "primary",
                        "primary",
                        crate::backend::Balance::RoundRobin,
                    ),
                ),
                (
                    "fallback",
                    test_backend_with_origins(
                        &[fallback_addr],
                        "fallback",
                        "fallback",
                        crate::backend::Balance::RoundRobin,
                    ),
                ),
            ],
            vec![],
        );
        let shared = crate::runtime::Shared::for_test_plugins(snapshot.clone(), 4);
        let deny_script = shared
            .compiler
            .from_bytes(
                br#"function on_request() return resp.reply(403, "blocked") end"#,
                false,
            )
            .unwrap();
        let bad_backend_script = shared
            .compiler
            .from_bytes(
                br#"function on_request() return route.proxy("undeclared") end"#,
                false,
            )
            .unwrap();
        let protected_hdr_script = shared
            .compiler
            .from_bytes(
                br#"function on_request()
                    req.set_header("x-rgnix-traffic-type", "spoofed")
                    return route.pass()
                end"#,
                false,
            )
            .unwrap();

        let disabled_cfg = Arc::new(
            crate::script::PluginConfig::from_json_bytes(br#"{"enabled":false}"#).unwrap(),
        );
        let mut fail_open_settings = no_log_settings();
        fail_open_settings.script_policy.on_error = crate::model::ScriptErrorMode::FailOpen;
        let mut fallback_settings = no_log_settings();
        fallback_settings.script_policy.on_error = crate::model::ScriptErrorMode::Fallback;
        fallback_settings.script_policy.fallback_backend = Some("fallback".into());

        snapshot.hosts[0].routes = vec![
            Arc::new(crate::model::Route {
                id: "bypass-disabled".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::Exact("/disabled".into()),
                action: proxy_action("primary"),
                settings: no_log_settings(),
                script: Some(deny_script),
                plugin_config: Some(disabled_cfg),
                allowed_backends: BTreeMap::from([("primary".into(), "primary".into())]),
            }),
            Arc::new(crate::model::Route {
                id: "fail-open".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::Exact("/failopen".into()),
                action: proxy_action("primary"),
                settings: fail_open_settings,
                script: Some(bad_backend_script.clone()),
                plugin_config: None,
                allowed_backends: BTreeMap::from([("primary".into(), "primary".into())]),
            }),
            Arc::new(crate::model::Route {
                id: "fallback-route".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::Exact("/fallback".into()),
                action: proxy_action("primary"),
                settings: fallback_settings,
                script: Some(bad_backend_script),
                plugin_config: None,
                allowed_backends: BTreeMap::from([
                    ("primary".into(), "primary".into()),
                    ("fallback".into(), "fallback".into()),
                ]),
            }),
            Arc::new(crate::model::Route {
                id: "protected-hdr".into(),
                metrics: Default::default(),
                namespace: None,
                tenant: None,
                rollout: None,
                matcher: PathMatch::Exact("/protected".into()),
                action: proxy_action("primary"),
                settings: no_log_settings(),
                script: Some(protected_hdr_script),
                plugin_config: None,
                allowed_backends: BTreeMap::from([("primary".into(), "primary".into())]),
            }),
        ];
        snapshot.reindex();
        shared.publish(snapshot).unwrap();
        let (proxy_addr, _listener) = start_test_proxy(shared, listen_addr).await;

        let r_disabled = test_get(proxy_addr, "/disabled", "p.test").await;
        assert!(
            r_disabled.starts_with("HTTP/1.1 200") && r_disabled.ends_with("primary"),
            "plugin_config enabled=false must bypass script on H1: {r_disabled}"
        );
        let r_open = test_get(proxy_addr, "/failopen", "p.test").await;
        assert!(
            r_open.starts_with("HTTP/1.1 200") && r_open.ends_with("primary"),
            "script_policy.on_error=FailOpen must apply on H1: {r_open}"
        );
        let r_fb = test_get(proxy_addr, "/fallback", "p.test").await;
        assert!(
            r_fb.starts_with("HTTP/1.1 200") && r_fb.ends_with("fallback"),
            "script_policy.on_error=Fallback must route to fallback_backend on H1: {r_fb}"
        );
        let r_prot = test_get(proxy_addr, "/protected", "p.test").await;
        assert!(
            r_prot.starts_with("HTTP/1.1 500"),
            "plain script setting protected x-rgnix-* header must be rejected: {r_prot}"
        );
    }

    #[tokio::test]
    async fn h2c_traffic_mirror_preserves_logical_authority() {
        let h2c_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2c_addr = h2c_sock.local_addr().unwrap();
        let (auth_tx, mut auth_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = h2c_sock.accept().await else {
                    break;
                };
                let auth_tx = auth_tx.clone();
                tokio::spawn(async move {
                    let svc =
                        hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                            let auth_tx = auth_tx.clone();
                            async move {
                                let auth = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_default();
                                let _ = auth_tx.send(auth);
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                            }
                        });
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
                });
            }
        });

        let up_addr = spawn_http_mock(|_, _| http_resp("200 OK", "", "ok")).await;
        let listen_addr = addr("127.0.0.1:18307");
        let mut mirror_backend = crate::backend::Backend::new(
            vec![crate::model::Endpoint {
                address: h2c_addr,
                weight: 1,
            }],
            false,
            "shadow.internal.svc".into(),
            "shadow.internal.svc:8080".into(),
        );
        mirror_backend.profile.protocol = crate::upstream::Protocol::Http2;
        let primary_backend = test_backend_with_origins(
            &[up_addr],
            "primary",
            "primary",
            crate::backend::Balance::RoundRobin,
        );

        // Route 1 (rollout mirror -> preserve_host=false): sends backend host_header ("shadow.internal.svc:8080").
        // Route 2 (gateway mirror -> preserve_host=true): sends client Host ("api.example.com").
        let rollout_policy = crate::rollout::Policy {
            revision: "rev1".into(),
            backends: vec![crate::rollout::Target {
                service: "primary".into(),
                weight: 100,
            }],
            mirror: Some(crate::rollout::Mirror {
                service: "shadow".into(),
                percent: 100,
                max_body_bytes: 65536,
                timeout_ms: 2000,
            }),
            mirrors: vec![],
            rollback: None,
            steps: vec![],
            cohort: None,
            cohort_hash: None,
            metric_gates: vec![],
            metric_rollback: None,
            expires_at: None,
            force_trace_sample: false,
            experiment_id: None,
            agent_task_id: None,
        };
        let rollout_state = crate::rollout::Rollouts::default().get(
            "m1",
            "uid1",
            rollout_policy,
            BTreeMap::from([
                ("primary".into(), "primary".into()),
                ("shadow".into(), "shadow".into()),
            ]),
        );
        let gw1 = gw_backend_policy("primary");
        let mut r1_raw = (*gw_route(
            "m1",
            "/m1",
            Some("primary"),
            crate::model::Settings {
                gateway: Some(gw1),
                ..Default::default()
            },
        ))
        .clone();
        r1_raw.rollout = Some(rollout_state);
        let r1 = Arc::new(r1_raw);
        let e1 = gw_entry("", gw_path_match("/m1"), 0, r1.clone());

        let mut gw2 = gw_backend_policy("primary");
        gw2.mirror = Some(crate::gateway::routes::MirrorPolicy {
            backend: Some("shadow".into()),
            numerator: 1,
            denominator: 1,
        });
        let (r2, e2) = gw_rule("m2", "/m2", Some("primary"), 1, gw2);
        let (proxy_addr, _listener) = start_gw_proxy(
            listen_addr,
            false,
            vec![
                ("primary", primary_backend),
                ("shadow", Arc::new(mirror_backend)),
            ],
            vec![r1, r2],
            vec![e1, e2],
        )
        .await;

        let resp1 = test_get(proxy_addr, "/m1", "api.example.com").await;
        assert!(resp1.starts_with("HTTP/1.1 200"), "{resp1}");
        let got1 = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got1, "shadow.internal.svc:8080",
            "h2c mirror must send backend host_header as :authority, not raw IP {h2c_addr}"
        );

        let resp2 = test_get(proxy_addr, "/m2", "api.example.com").await;
        assert!(resp2.starts_with("HTTP/1.1 200"), "{resp2}");
        let got2 = tokio::time::timeout(Duration::from_secs(3), auth_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            got2, "api.example.com",
            "h2c mirror with preserve_host must send client Host as :authority, not raw IP {h2c_addr}"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn connect_target_validation_accepts_non_canonical_ipv6_literals() {
        let Ok(v6_up) = tokio::net::TcpListener::bind("[::1]:0").await else {
            // Skip gracefully only if host kernel disables IPv6 loopback.
            return;
        };
        let v6_addr = v6_up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let Ok((mut s, _)) = v6_up.accept().await else {
                return;
            };
            let mut buf = [0u8; 4];
            if s.read_exact(&mut buf).await.is_ok() {
                let _ = s.write_all(&buf).await;
            }
        });

        let listen_addr = addr("127.0.0.1:18308");
        let mut settings = no_log_settings();
        settings.connect_tunnel = true;
        let backend = test_backend(v6_addr, "::1", &format!("[::1]:{}", v6_addr.port()));
        let route = test_route(
            "v6-connect",
            PathMatch::NginxPrefix("/".into()),
            proxy_action("v6"),
            settings,
        );
        let (proxy_addr, _listener) =
            start_routes_proxy(listen_addr, vec![("v6", backend)], vec![route]).await;

        // Non-canonical IPv6 literal matching `[::1]:<port>` must succeed with 200 and tunnel.
        let mut conn = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let port = v6_addr.port();
        conn.write_all(
            format!(
                "CONNECT [0:0:0:0:0:0:0:1]:{port} HTTP/1.1\r\nHost: [0:0:0:0:0:0:0:1]:{port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = [0u8; 128];
        let n = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"),
            "non-canonical IPv6 CONNECT must be allowed: {}",
            String::from_utf8_lossy(&resp[..n])
        );
        conn.write_all(b"PING").await.unwrap();
        let mut echo = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echo, b"PING");

        // Non-matching IPv6 literal must still be rejected with 403.
        let bad = raw_http1_exchange(
            proxy_addr,
            &format!(
                "CONNECT [::2]:{port} HTTP/1.1\r\nHost: [::2]:{port}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(bad.starts_with("HTTP/1.1 403"), "{bad}");

        up_task.abort();
    }
}
