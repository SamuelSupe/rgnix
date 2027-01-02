use super::dispatch::dispatch_request;
use crate::{
    model::{Action, PathMatch},
    proxy::{
        error,
        hyper::{
            Listener,
            body::{Payload, RequestBody, RequestGuard},
            io::Connection,
            responses::reply,
        },
        normalized_path, request_host_parts,
    },
    script,
};
use http::header;
use hyper::{Request, Response};
use std::{net::SocketAddr, time::Instant};

pub(super) async fn forward(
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
    } else if let Some(len) = crate::proxy::parse_validated_content_length(request.headers())
        .map_err(|m| error(400, m))?
    {
        // Validate and deduplicate Content-Length on HTTP/2 and HTTP/3 requests so
        // conflicting/malformed CL headers cannot be forwarded onto pooled HTTP/1.1 upstreams.
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, len.into());
    }
    ctx.request.host =
        request_host_parts(request.headers(), request.uri(), request.version())?.into_owned();
    ctx.request_authority = crate::proxy::request_authority_str(request.headers(), request.uri())
        .unwrap_or(&ctx.request.host)
        .to_owned();
    let snapshot_ref = ctx.snapshot.as_ref().unwrap();
    if connection.tls
        && let Some(sni) = connection.sni.as_deref()
        && !crate::proxy::tls_sni_matches_host_with_acme(
            snapshot_ref,
            listener.address,
            sni,
            &ctx.request.host,
            request.version() != http::Version::HTTP_3,
            listener.shared.acme.as_deref(),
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
    if route.settings.cors.is_some() {
        ctx.cors_origin = crate::cors::single_header(request.headers(), &header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
    }
    ctx.route = Some(route);
    if !matches!(
        request.version(),
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) {
        let settings = &ctx.route.as_ref().unwrap().settings;
        connection.set_timeouts(settings.client_body_timeout, settings.send_timeout);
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
    guard.proxy.authorize_pre_auth(certificate, ctx).await?;
    if let Some(cors) = &settings.cors
        && *request.method() == http::Method::OPTIONS
    {
        let compiled = ctx
            .snapshot
            .as_ref()
            .and_then(|s| s.hyper.as_ref())
            .and_then(|p| p.route_cors(listener.address, &route));
        let mut pre_resp = None;
        if let Some(compiled) = compiled {
            let mut resp = reply(204, String::new(), None);
            if compiled.write_preflight(request.method(), request.headers(), resp.headers_mut()) {
                pre_resp = Some(resp);
            }
        } else if let Some(preflight) = cors.evaluate_preflight(request.method(), request.headers())
        {
            let mut resp = reply(preflight.status, String::new(), None);
            for (name, val) in preflight.headers {
                if name == header::VARY {
                    resp.headers_mut().append(name, val);
                } else {
                    resp.headers_mut().insert(name, val);
                }
            }
            pre_resp = Some(resp);
        }
        if let Some(resp) = pre_resp {
            if let Some(defense) = settings.defense.as_deref().filter(|d| d.is_active()) {
                let snapshot = guard.ctx.snapshot.clone().unwrap();
                match super::inspect::run_defense_no_body(
                    listener, guard, &snapshot, &route, defense,
                )
                .await?
                {
                    super::inspect::DefenseStep::Continue => {}
                    super::inspect::DefenseStep::Respond(def_resp) => {
                        return Ok(*def_resp);
                    }
                    super::inspect::DefenseStep::DivertHoneypot => {
                        return Err(error(403, "Forbidden"));
                    }
                }
            }
            guard.ctx.cors_origin = None;
            return Ok(resp);
        }
    }
    guard
        .proxy
        .authorize_post_auth(request.headers(), ctx)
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
            .get::<super::super::h2c::InitialBodyReceived>()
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
