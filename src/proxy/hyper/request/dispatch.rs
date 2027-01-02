use super::{
    ensure_h1_get_head_chunked,
    inspect::{DefenseStep, inspect_request_body, run_defense},
    strip_hop_headers,
};
use crate::{
    proxy::{
        error,
        hyper::{
            Listener,
            body::{Counters, Payload, RequestBody, RequestGuard},
            buffering, cache,
            io::Connection,
            prepared::{PreparedRoute, PreparedTarget},
            responses::{self, reply},
            retry, tunnel, upload, websocket,
        },
        planning,
        policy::Dispatch,
    },
    script,
    telemetry::experiments::{Observation, Outcome},
};
use bytes::Bytes;
use http::header;
use http_body_util::Full;
use hyper::{Request, Response, body::Body};
use std::{
    borrow::Cow,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

#[inline]
fn strip_spoofed_internal_headers(
    headers: &mut http::HeaderMap,
    request_data: &mut script::RequestData,
) {
    // All defense-protected, staining, and mirror-control headers share the `x-rgnix-` prefix.
    // Skipping hash removals when no `x-rgnix-*` header is present avoids 10..24
    // map probes on every H2/H3/non-plain request.
    if headers.len() <= 32 && !headers.keys().any(|k| k.as_str().starts_with("x-rgnix-")) {
        return;
    }
    for name in crate::defense::DEFENSE_PROTECTED_HEADERS {
        request_data.headers.remove(name);
        headers.remove(*name);
    }
    for name in crate::proxy::policy::STAINING_HEADERS {
        request_data.headers.remove(name);
        headers.remove(*name);
    }
}

#[cold]
#[inline(never)]
fn prepare_vary_headers<'a>(
    request: &'a Request<RequestBody>,
    ctx: &crate::proxy::Context,
    settings: &crate::model::Settings,
    prepared: &PreparedRoute,
    selected: &PreparedTarget,
    needs_vary_eval: bool,
) -> Cow<'a, http::HeaderMap> {
    if !needs_vary_eval {
        return Cow::Borrowed(request.headers());
    }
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
    if !(has_gateway_header_edits
        || !ctx.edits.headers.is_empty()
        || !prepared.request_headers.is_empty()
        || needs_synthetic_host
        || has_hop_headers)
    {
        return Cow::Borrowed(request.headers());
    }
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
    Cow::Owned(effective)
}

#[cold]
#[inline(never)]
async fn handle_raw_connect(
    listener: &Listener,
    uri: &http::Uri,
    guard: &mut RequestGuard,
    backend: &crate::backend::Backend,
    address: SocketAddr,
    settings: &crate::model::Settings,
    downstream_upgrade: tunnel::Downstream,
) -> crate::error::Result<Response<Payload>> {
    let authority = uri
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
        .label("backend", guard.ctx.backend.as_deref().unwrap_or("-"));
    listener
        .shared
        .telemetry
        .traffic
        .upstream_connect
        .with_label_values(&[connect_label, "false"])
        .observe(started.elapsed().as_secs_f64());
    guard.upgrade = Some(tunnel::Tunnel {
        downstream: downstream_upgrade,
        upstream: tunnel::Peer::Tcp(upstream),
    });
    // RFC 9110 §9.3.6: 200 response to CONNECT has no payload and should not carry synthetic Content-Type.
    Ok(Response::new(Payload::Full(Full::new(Bytes::new()))))
}

struct PreparedUpstream {
    request: Request<RequestBody>,
    handshake: Option<websocket::Handshake>,
    informational_sent: Arc<std::sync::atomic::AtomicBool>,
    transport_supplies_host: bool,
}

#[allow(clippy::too_many_arguments)]
fn prepare_upstream_request(
    mut request: Request<RequestBody>,
    guard: &mut RequestGuard,
    connection: &Connection,
    route: &crate::model::Route,
    settings: &crate::model::Settings,
    prepared: &PreparedRoute,
    selected: &PreparedTarget,
    backend: &crate::backend::Backend,
    address: SocketAddr,
    rewritten_uri: Option<&str>,
    te_trailers: bool,
    trailer: Option<http::HeaderValue>,
    websocket: bool,
    extended_connect: bool,
) -> crate::error::Result<PreparedUpstream> {
    let ctx = &mut guard.ctx;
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
        if let Some(path) = rewritten_uri {
            *request.uri_mut() = path
                .parse()
                .map_err(|_| error(500, "invalid upstream path"))?;
        } else if let Cow::Owned(canon) = crate::proxy::canonicalize_raw_uri(
            request.uri().path_and_query().map_or("/", |p| p.as_str()),
        ) {
            *request.uri_mut() = canon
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
    if transport.protocol == crate::upstream::Protocol::Http1 {
        ensure_h1_get_head_chunked(&mut request);
    }
    let handshake = if websocket {
        Some(websocket::Handshake::prepare(
            &mut request,
            extended_connect,
            &transport.protocol,
        )?)
    } else {
        None
    };
    if settings
        .gateway
        .as_ref()
        .is_some_and(|p| p.mirror.is_some() || !p.mirrors.is_empty())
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
    let deadline = guard
        .response_deadline()
        .map(super::super::h3::ResponseDeadline);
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
    Ok(PreparedUpstream {
        request,
        handshake,
        informational_sent,
        transport_supplies_host,
    })
}

// The outer upload deadline can cancel retry::send without returning a result.
// Keep the body counters alive until that dispatch has been accounted for.
struct ExperimentDispatch {
    observation: Option<Observation>,
    counts: Arc<Counters>,
    outcome: Outcome,
}

impl Drop for ExperimentDispatch {
    fn drop(&mut self) {
        if let Some(obs) = self.observation.take() {
            obs.finish(self.outcome, self.counts.request.load(Ordering::Relaxed));
        }
    }
}

fn is_upstream_timeout(error: &crate::error::Error) -> bool {
    use crate::error::ErrorType;
    matches!(
        error.etype(),
        ErrorType::HTTPStatus(504)
            | ErrorType::Custom("UpstreamTimedout")
            | ErrorType::ConnectTimedout
            | ErrorType::ReadTimedout
            | ErrorType::WriteTimedout
    )
}

#[allow(clippy::too_many_arguments)]
async fn finalize_upstream_response(
    result: crate::error::Result<Response<hyper::body::Incoming>>,
    listener: &Listener,
    guard: &mut RequestGuard,
    settings: &crate::model::Settings,
    selected: &PreparedTarget,
    backend: &crate::backend::Backend,
    name: &str,
    mut cache_session: Option<cache::Session>,
    cache_sendfile: bool,
    handshake: Option<websocket::Handshake>,
    downstream_upgrade: Option<tunnel::Downstream>,
    transport_supplies_host: bool,
) -> crate::error::Result<Response<Payload>> {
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
            let timeout = is_upstream_timeout(&error);
            if let Some(session) = cache_session.as_mut()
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
                return Ok(cache::response(response, ctx, cache_sendfile).await);
            }
            return Err(error);
        }
    };
    if let Some(span) = ctx.trace.as_mut().and_then(|t| t.upstream.as_mut()) {
        span.status = Some(response.status().as_u16());
    }
    let headers_elapsed = ctx.upstream_started.unwrap().elapsed();
    match selected.backend.metrics(&listener.shared.telemetry, name) {
        Some(metrics) => metrics
            .headers
            .observe_duration_at(listener.worker, headers_elapsed),
        None => {
            let label = listener.shared.telemetry.label("backend", name);
            listener
                .shared
                .telemetry
                .traffic
                .upstream_headers
                .observe_with_label_values(&[label], headers_elapsed.as_secs_f64());
        }
    }
    if let Some(session) = cache_session.as_mut()
        && let Some(stale) = session
            .stale(&settings.proxy, response.status().as_u16(), false, false)
            .await
    {
        ctx.cache_status = Some("STALE");
        ctx.cache_origin_failed = response.status().is_server_error();
        return Ok(cache::response(stale, ctx, cache_sendfile).await);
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
        guard.upgrade = Some(tunnel::Tunnel {
            downstream: downstream_upgrade
                .ok_or_else(|| error(502, "unsolicited upstream upgrade"))?,
            upstream: tunnel::Peer::Upgrade(hyper::upgrade::on(&mut response)),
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
    let writer = match cache_session {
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
    let writer = if response.body().is_end_stream() {
        if let Some(writer) = writer {
            let _ = writer.finish().await;
        }
        None
    } else {
        writer
    };
    Ok(buffering::wrap(
        response,
        &settings.proxy,
        settings.read_timeout,
        guard.response_deadline(),
        writer,
    ))
}

struct UpgradeState {
    extended: Option<String>,
    raw_connect: bool,
    websocket: bool,
    downstream_upgrade: Option<tunnel::Downstream>,
}

#[cold]
#[inline(never)]
async fn validate_connect_or_upgrade(
    request: &mut Request<RequestBody>,
    settings: &crate::model::Settings,
) -> crate::error::Result<UpgradeState> {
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
        Some(tunnel::downstream(request)?)
    } else {
        None
    };
    if websocket && !request.body().is_end_stream() {
        request.body_mut().reject_upgrade_body().await?;
    }
    if !valid_websocket {
        return Err(error(400, "invalid WebSocket upgrade"));
    }
    Ok(UpgradeState {
        extended,
        raw_connect,
        websocket,
        downstream_upgrade,
    })
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn run_experiment_or_plugin(
    listener: &Listener,
    request: &mut Request<RequestBody>,
    guard: &mut RequestGuard,
    route: &Arc<crate::model::Route>,
    settings: &crate::model::Settings,
    shared_inspected_body: &mut Option<Option<crate::body::BodyView>>,
) -> crate::error::Result<Option<Response<Payload>>> {
    let record_bypassed = |ctx: &mut crate::proxy::Context| {
        ctx.staining.script_decision = Some("bypassed");
        let route_label = listener.shared.telemetry.label("route", &route.id);
        listener
            .shared
            .telemetry
            .plugin_evaluations
            .with_label_values(&[route_label, "bypassed"])
            .inc();
    };
    if let Some(decl) = route.settings.experiment.declarative.as_ref() {
        if guard.proxy.should_bypass_script(route) {
            record_bypassed(&mut guard.ctx);
        } else {
            let inspected = if decl.needs_body {
                inspect_request_body(request, guard, settings, shared_inspected_body).await?
            } else {
                None
            };
            if let Some(plugin_reply) = guard
                .proxy
                .run_declarative_experiment(&mut guard.ctx, inspected)?
            {
                return Ok(Some(responses::reply_structured(plugin_reply)));
            }
        }
    } else if let Some(plugin) = route.script.as_ref() {
        if guard.proxy.should_bypass_script(route) {
            record_bypassed(&mut guard.ctx);
        } else {
            let native_fast_plan = plugin.abi == script::PluginAbi::V1
                && !plugin.has_response_hook
                && plugin.fast_request.is_some();
            let acquired = if native_fast_plan {
                true
            } else {
                match guard.proxy.acquire_plugin(&mut guard.ctx) {
                    Ok(()) => true,
                    Err(err) => {
                        guard
                            .proxy
                            .handle_plugin_budget_error(&mut guard.ctx, route, err)?;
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
                    && let Some(snap) = guard.ctx.snapshot.as_ref()
                {
                    guard.ctx.request.backend_health = route
                        .allowed_backends
                        .iter()
                        .map(|(alias, key)| {
                            let healthy = snap
                                .backends
                                .get(key)
                                .is_some_and(|b| b.is_healthy_for_routing());
                            (alias.clone(), healthy)
                        })
                        .collect();
                }
                let inspected =
                    inspect_request_body(request, guard, settings, shared_inspected_body).await?;
                if let Some(plugin_reply) = guard.proxy.request_plugin(&mut guard.ctx, inspected)? {
                    return Ok(Some(responses::reply_structured(plugin_reply)));
                }
            }
        }
    }
    Ok(None)
}

#[cold]
#[inline(never)]
fn resolve_request_trailers(
    request: &mut Request<RequestBody>,
    ctx: &crate::proxy::Context,
    prepared: &PreparedRoute,
    has_trailer_header: bool,
) -> (
    Option<Arc<Vec<header::HeaderName>>>,
    Option<http::HeaderValue>,
) {
    let blocked_trailers = if ctx.edits.headers.is_empty() {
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
    };
    let trailer = if has_trailer_header {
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
    (blocked_trailers, trailer)
}

#[cold]
#[inline(never)]
fn apply_buffered_upload_headers(
    request: &mut Request<RequestBody>,
    stored: &upload::Stored,
    blocked_trailers: Option<&Vec<header::HeaderName>>,
    trailer: &mut Option<http::HeaderValue>,
) -> crate::error::Result<()> {
    let mut set_content_length = true;
    if let Some(trailers) = &stored.trailers {
        let blocked_slice = blocked_trailers.map_or(&[][..], Vec::as_slice);
        let names = trailers
            .keys()
            .filter(|n| !crate::proxy::is_forbidden_trailer(n) && !blocked_slice.contains(n))
            .map(|n| n.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if !names.is_empty() {
            request.headers_mut().remove(header::CONTENT_LENGTH);
            *trailer = Some(
                names
                    .parse()
                    .map_err(|_| error(400, "invalid request trailer names"))?,
            );
            set_content_length = false;
        } else {
            *trailer = None;
        }
    }
    if set_content_length
        && (stored.length > 0
            || request.headers().contains_key(header::CONTENT_LENGTH)
            || request.headers().contains_key(header::TRANSFER_ENCODING))
    {
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, stored.length.into());
    }
    Ok(())
}

enum CacheStep {
    Respond(Response<Payload>),
    Continue(Option<cache::Session>),
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn run_cache_lookup(
    listener: &Listener,
    request: &mut Request<RequestBody>,
    ctx: &mut crate::proxy::Context,
    connection: &Connection,
    snapshot: &crate::model::RuntimeSnapshot,
    settings: &crate::model::Settings,
    hyper_prepared: &super::super::Prepared,
    prepared: &PreparedRoute,
    selected: &PreparedTarget,
    rewritten_uri: Option<&str>,
    gateway_rewrite_path: Option<&str>,
    websocket: bool,
    raw_connect: bool,
    cache_sendfile: bool,
) -> crate::error::Result<CacheStep> {
    let empty_for_cache = if prepared.cache.is_some()
        && !websocket
        && !raw_connect
        && ["GET", "HEAD"].contains(&ctx.request.method.as_str())
    {
        request.body_mut().probe_empty().await?
    } else {
        request.body().is_end_stream()
    };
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
    let vary_headers = prepare_vary_headers(
        request,
        ctx,
        settings,
        prepared,
        selected,
        prepared.cache.is_some() || needs_invalidation_host,
    );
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
    let cache_target = cache::Target {
        proxy_host: &selected.backend.backend.host_header,
        request_authority,
        rewritten_uri,
        rewritten_host,
        outbound_host,
        rewrite_path: gateway_rewrite_path,
    };
    let host_mtls = connection.client_certificate.is_some()
        || (connection.tls
            && snapshot
                .indexed_tls_host(listener.address, &ctx.request.host)
                .is_some_and(|h| h.client_auth.mode != crate::security::mtls::Mode::Off));
    match cache::begin(
        prepared.cache.as_ref(),
        &hyper_prepared.all_zones,
        &settings.proxy,
        ctx,
        &cache_target,
        request.headers(),
        &vary_headers,
        empty_for_cache,
        websocket || raw_connect,
        host_mtls,
    )
    .await
    {
        cache::Decision::Hit(hit) => Ok(CacheStep::Respond(
            cache::response(hit, ctx, cache_sendfile).await,
        )),
        cache::Decision::MemoryHit(hit) => Ok(CacheStep::Respond(cache::memory_response(
            hit,
            &ctx.request.method,
        ))),
        cache::Decision::Forward(session) => Ok(CacheStep::Continue(session)),
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn start_experiment_dispatch(
    listener: &Listener,
    counts: &Arc<crate::proxy::hyper::body::Counters>,
    route: &Arc<crate::model::Route>,
    settings: &crate::model::Settings,
    selected: &PreparedTarget,
    backend_name: &str,
    experiment_id: &str,
) -> Option<ExperimentDispatch> {
    let be = &selected.backend.backend;
    let variant = be.tags.variant.as_deref().unwrap_or(&be.hostname);
    let traffic = if route.is_canary_backend(backend_name) {
        "canary"
    } else {
        "primary"
    };
    listener
        .shared
        .telemetry
        .experiments
        .start(
            &route.id,
            variant,
            traffic,
            Some(experiment_id),
            settings.experiment.is_warming_up_now(),
        )
        .map(|obs| ExperimentDispatch {
            observation: Some(obs),
            counts: counts.clone(),
            // Selection and preparation errors return before retry::send.
            outcome: Outcome::Error,
        })
}

pub(super) async fn dispatch_request(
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
    let UpgradeState {
        extended,
        raw_connect,
        websocket,
        downstream_upgrade,
    } = if request.method() == http::Method::CONNECT
        || request.headers().contains_key(header::UPGRADE)
        || request.extensions().get::<hyper::ext::Protocol>().is_some()
    {
        Box::pin(validate_connect_or_upgrade(&mut request, settings)).await?
    } else {
        UpgradeState {
            extended: None,
            raw_connect: false,
            websocket: false,
            downstream_upgrade: None,
        }
    };
    let te_trailers = request
        .headers()
        .get(header::TE)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
    let (rollout_stage, rollout_epoch) = route
        .rollout
        .as_ref()
        .map_or((0, 0), |r| r.observation_window());
    ctx.rollout_stage = rollout_stage;
    ctx.rollout_epoch = rollout_epoch;
    // Detect genuine mirror loops BEFORE stripping client-spoofed `x-rgnix-*` headers:
    // accept either our process-unique loop token or `x-rgnix-mirror` from a trusted direct proxy.
    let direct_peer_trusted = ctx
        .original_peer
        .parse::<std::net::IpAddr>()
        .ok()
        .is_some_and(|ip| settings.identity.trusts(ip))
        && connection
            .proxy_address
            .is_none_or(|a| settings.identity.trusts(a.ip()));
    ctx.mirror_loop_detected = crate::proxy::mirror::is_process_mirror_loop(request.headers())
        || (direct_peer_trusted && request.headers().contains_key("x-rgnix-mirror"));
    // Strip client-spoofed rgnix staining, mirror, and defense headers unconditionally before L1/L2.
    strip_spoofed_internal_headers(request.headers_mut(), &mut ctx.request);

    // Shared single-pass request body inspection when L1 defense and/or L2 scripts need body access.
    let active_defense = settings.defense.as_ref().filter(|d| d.is_active()).cloned();
    let mut shared_inspected_body: Option<Option<crate::body::BodyView>> = None;
    let mut defense_diverted_to_honeypot = false;

    if let Some(defense) = active_defense {
        match Box::pin(run_defense(
            listener,
            &mut request,
            guard,
            &snapshot,
            &route,
            &defense,
            !raw_connect && !websocket,
            &mut shared_inspected_body,
        ))
        .await?
        {
            DefenseStep::Respond(resp) => return Ok(*resp),
            DefenseStep::DivertHoneypot => defense_diverted_to_honeypot = true,
            DefenseStep::Continue => {}
        }
    }

    if !defense_diverted_to_honeypot
        && (route.settings.experiment.declarative.is_some() || route.script.is_some())
        && let Some(resp) = Box::pin(run_experiment_or_plugin(
            listener,
            &mut request,
            guard,
            &route,
            settings,
            &mut shared_inspected_body,
        ))
        .await?
    {
        return Ok(resp);
    }
    let ctx = &mut guard.ctx;
    let sendfile = cfg!(target_os = "linux")
        && guard.version == http::Version::HTTP_11
        && !connection.tls
        && settings.compression.gzip == 0
        && settings.compression.brotli == 0;
    match guard.proxy.dispatch(ctx)? {
        Dispatch::Reply(status, body, location) => return Ok(reply(status, body, location)),
        Dispatch::Static(route) => {
            request.body_mut().finish_upload_time();
            return Box::pin(responses::file(ctx, route, sendfile)).await;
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
    let (blocked_trailers, mut trailer) = if has_trailer_header || body_has_stream {
        resolve_request_trailers(&mut request, ctx, prepared, has_trailer_header)
    } else {
        (None, None)
    };
    let buffered = settings.proxy_request.buffering
        && !websocket
        && !raw_connect
        && !request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()));
    let body = std::mem::replace(request.body_mut(), RequestBody::empty());
    let upload = upload::Replay::prepare(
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
    if let upload::Replay::Buffered(stored) = &upload {
        apply_buffered_upload_headers(
            &mut request,
            stored,
            blocked_trailers.as_deref(),
            &mut trailer,
        )?;
    }
    *request.body_mut() = upload.body();
    let cache_sendfile = sendfile;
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
        || crate::proxy::path_needs_canonicalization(request.uri().path())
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
    // Honeypot-diverted requests must NEVER read, populate, or invalidate the shared production HTTP cache (R2-CRIT-1).
    let mut cache_session = if !defense_diverted_to_honeypot
        && (prepared.cache.is_some() || !hyper_prepared.all_zones.is_empty())
    {
        match Box::pin(run_cache_lookup(
            listener,
            &mut request,
            ctx,
            connection,
            &snapshot,
            settings,
            hyper_prepared,
            prepared,
            selected,
            rewritten_uri.as_deref(),
            gateway_rewrite_path.as_deref(),
            websocket,
            raw_connect,
            cache_sendfile,
        ))
        .await?
        {
            CacheStep::Respond(resp) => return Ok(resp),
            CacheStep::Continue(session) => session,
        }
    } else {
        None
    };
    let mut experiment = if listener.shared.telemetry.experiments.enabled()
        && !raw_connect
        && !ctx.defense_exempt
        && settings.gateway.is_some()
        && let Some(id) = route.experiment_id()
        && !route.experiment_bypassed()
    {
        start_experiment_dispatch(
            listener,
            &guard.counts,
            &route,
            settings,
            selected,
            &name,
            id,
        )
    } else {
        None
    };
    let backend = match guard.proxy.select_endpoint(ctx) {
        Ok(backend) => backend,
        Err(error) => {
            if let Some(session) = cache_session.as_mut()
                && let Some(response) = session.stale(&settings.proxy, 503, false, true).await
            {
                ctx.cache_status = Some("STALE");
                ctx.cache_origin_failed = true;
                return Ok(cache::response(response, ctx, cache_sendfile).await);
            }
            return Err(error);
        }
    };
    let address = ctx.upstream_address.unwrap();
    if raw_connect {
        return Box::pin(handle_raw_connect(
            listener,
            request.uri(),
            guard,
            &backend,
            address,
            settings,
            downstream_upgrade.unwrap(),
        ))
        .await;
    }
    let PreparedUpstream {
        request,
        handshake,
        informational_sent,
        transport_supplies_host,
    } = prepare_upstream_request(
        request,
        guard,
        connection,
        &route,
        settings,
        prepared,
        selected,
        &backend,
        address,
        rewritten_uri.as_deref(),
        te_trailers,
        trailer,
        websocket,
        extended.is_some(),
    )?;
    if let Some(dispatch) = &mut experiment {
        dispatch.outcome = Outcome::Cancelled;
    }
    let result = retry::send(
        request,
        &upload,
        selected,
        listener,
        guard,
        informational_sent,
    )
    .await;
    if let Some(mut dispatch) = experiment {
        dispatch.outcome = match &result {
            Ok(response) => Outcome::Http(response.status().as_u16()),
            Err(e)
                if is_upstream_timeout(e)
                    || matches!(e.etype(), crate::error::ErrorType::TLSHandshakeTimedout) =>
            {
                Outcome::Timeout
            }
            Err(_) => Outcome::Error,
        };
    }
    finalize_upstream_response(
        result,
        listener,
        guard,
        settings,
        selected,
        &backend,
        &name,
        cache_session,
        cache_sendfile,
        handshake,
        downstream_upgrade,
        transport_supplies_host,
    )
    .await
}
