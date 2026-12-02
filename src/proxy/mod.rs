mod body;
mod completion;
#[cfg(feature = "hyper-experimental")]
pub(crate) mod hyper;
mod mirror;
pub(crate) mod planning;
mod policy;
mod responses;
mod static_files;
use crate::{
    model::*,
    runtime::Shared,
    script::{self, RequestData},
};
use async_trait::async_trait;
use bytes::Bytes;
use pingora::{
    http::{RequestHeader, ResponseHeader},
    prelude::*,
};
use std::{
    collections::BTreeMap,
    hash::{Hash, Hasher},
    net::SocketAddr,
    sync::Arc,
    time::{Instant, SystemTime},
};

pub struct Proxy {
    pub shared: Arc<Shared>,
    pub listener: SocketAddr,
    pub tls: bool,
}
pub struct Context {
    snapshot: Option<Arc<RuntimeSnapshot>>,
    prepared: bool,
    prepared_route: Option<Arc<Route>>,
    route: Option<Arc<Route>>,
    request: RequestData,
    server_name: String,
    original_uri: String,
    backend: Option<String>,
    uri: Option<String>,
    edits: script::Edits,
    execution: Option<script::Execution>,
    body_bytes: u64,
    started: Instant,
    status: u16,
    request_permit: Option<crate::runtime::RequestPermit>,
    plugin_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    upstream_address: Option<SocketAddr>,
    upstream_lease: Option<crate::backend::Lease>,
    upstream_started: Option<Instant>,
    upstream_label: Option<String>,
    original_peer: String,
    scheme: String,
    claims: BTreeMap<String, String>,
    traffic_permit: Option<crate::traffic::Permit>,
    pre_auth_permit: Option<crate::traffic::Permit>,
    grpc_status: Option<u16>,
    tenant_request: Option<crate::tenancy::Permit>,
    tenant_plugin: Option<crate::tenancy::Permit>,
    trace: Option<Box<crate::otlp::trace::Trace>>,
    affinity_cookie: Option<String>,
    rollout_stage: usize,
    mirror: Option<Box<mirror::MirrorRequest>>,
}
fn error(status: u16, message: impl Into<String>) -> Box<pingora::Error> {
    pingora::Error::explain(pingora::ErrorType::HTTPStatus(status), message.into())
}

pub fn normalized_path(path: &str) -> anyhow::Result<String> {
    normalized_path_view(path).map(std::borrow::Cow::into_owned)
}

fn normalized_path_view(path: &str) -> anyhow::Result<std::borrow::Cow<'_, str>> {
    anyhow::ensure!(path.len() <= 8192, "URI exceeds 8 KiB");
    let decoded = if path.contains('%') {
        let bytes = path.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                anyhow::ensure!(
                    i + 2 < bytes.len()
                        && bytes[i + 1].is_ascii_hexdigit()
                        && bytes[i + 2].is_ascii_hexdigit(),
                    "invalid percent escape"
                );
                i += 2;
            }
            i += 1;
        }
        percent_encoding::percent_decode_str(path).decode_utf8()?
    } else {
        std::borrow::Cow::Borrowed(path)
    };
    anyhow::ensure!(
        decoded.starts_with('/') && !decoded.contains(['\0', '\\', '\r', '\n']),
        "invalid path"
    );
    if !decoded.contains("//") && !decoded.split('/').any(|c| matches!(c, "." | "..")) {
        Ok(decoded)
    } else {
        normalize_decoded_path(&decoded).map(std::borrow::Cow::Owned)
    }
}

fn normalize_decoded_path(decoded: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        decoded.starts_with('/') && !decoded.contains(['\0', '\\', '\r', '\n']),
        "invalid path"
    );
    if !decoded.contains("//") && !decoded.split('/').any(|c| matches!(c, "." | "..")) {
        return Ok(decoded.to_owned());
    }
    let mut components = vec![];
    for c in decoded.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                anyhow::ensure!(components.pop().is_some(), "path escapes root");
            }
            _ => components.push(c),
        }
    }
    let mut normalized = format!("/{}", components.join("/"));
    if (decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/.."))
        && normalized != "/"
    {
        normalized.push('/');
    }
    Ok(normalized)
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = Context;
    fn downstream_header_timeout(&self) -> Option<std::time::Duration> {
        Some(self.shared.snapshot.load().header_timeout(self.listener))
    }
    fn request_deadline(&self, session: &Session, ctx: &mut Context) -> Option<Instant> {
        let snapshot = self.shared.snapshot.load_full();
        ctx.snapshot = Some(snapshot.clone());
        snapshot.gateway.as_ref()?;
        let header = session.req_header();
        let request = RequestData {
            method: header.method.to_string(),
            path: normalized_path(header.uri.path()).ok()?,
            query: header.uri.query().unwrap_or_default().into(),
            host: request_host(header).ok()?,
            headers: header
                .headers
                .keys()
                .filter_map(|name| {
                    header.headers.get(name).map(|value| {
                        (
                            name.as_str().into(),
                            String::from_utf8_lossy(value.as_bytes()).into_owned(),
                        )
                    })
                })
                .collect(),
            ..Default::default()
        };
        let route = snapshot.route_request(self.listener, &request);
        let timeout = route
            .as_ref()
            .and_then(|route| route.settings.gateway.as_ref()?.timeouts.request);
        ctx.request = request;
        ctx.prepared = true;
        ctx.prepared_route = route;
        ctx.started.checked_add(timeout?)
    }
    fn backend_request_timeout(
        &self,
        _session: &Session,
        ctx: &Context,
    ) -> Option<std::time::Duration> {
        ctx.route
            .as_ref()?
            .settings
            .gateway
            .as_ref()?
            .timeouts
            .backend_request
    }
    fn new_ctx(&self) -> Context {
        Context {
            snapshot: None,
            prepared: false,
            prepared_route: None,
            route: None,
            request: RequestData::default(),
            server_name: String::new(),
            original_uri: String::new(),
            backend: None,
            uri: None,
            edits: script::Edits::default(),
            execution: None,
            body_bytes: 0,
            started: Instant::now(),
            status: 0,
            request_permit: None,
            plugin_permit: None,
            upstream_address: None,
            upstream_lease: None,
            upstream_started: None,
            upstream_label: None,
            original_peer: String::new(),
            scheme: if self.tls { "https" } else { "http" }.into(),
            claims: BTreeMap::new(),
            traffic_permit: None,
            pre_auth_permit: None,
            grpc_status: None,
            tenant_request: None,
            tenant_plugin: None,
            trace: None,
            affinity_cookie: None,
            rollout_stage: 0,
            mirror: None,
        }
    }
    async fn request_filter(&self, session: &mut Session, ctx: &mut Context) -> Result<bool> {
        if self.shared.publication_failed() {
            return Err(error(503, "configuration publication pending"));
        }
        ctx.trace = crate::otlp::trace::Trace::new(
            &session.req_header().headers,
            self.shared.telemetry.trace_ratio,
        )
        .map(Box::new);
        if ctx.snapshot.is_none() {
            ctx.snapshot = Some(self.shared.snapshot.load_full());
        }
        ctx.original_uri = session
            .req_header()
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_string();
        if !ctx.prepared {
            ctx.request.method = session.req_header().method.to_string();
        }
        ctx.request.remote_addr = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        ctx.request_permit = Some(self.shared.requests.clone().try_acquire_owned().map_err(
            |_| {
                self.shared
                    .telemetry
                    .rejected
                    .with_label_values(&["inflight"])
                    .inc();
                error(503, "in-flight request budget exhausted")
            },
        )?);
        let snapshot = ctx.snapshot.as_ref().unwrap().clone();
        let request = session.req_header();
        validate_connection_header(&request.headers)?;
        if !ctx.prepared {
            ctx.request.path =
                normalized_path(request.uri.path()).map_err(|e| error(400, e.to_string()))?;
            ctx.request.host = request_host(request)?;
            ctx.request.query = request.uri.query().unwrap_or("").to_string();
            ctx.request.headers = script::RequestHeaders::from_http(&request.headers);
        }
        if ctx.request.host.is_empty() {
            ctx.server_name = snapshot
                .hostless_server_name(self.listener)
                .unwrap_or_default()
                .to_owned();
        }
        let route = if ctx.prepared {
            ctx.prepared_route.take()
        } else {
            snapshot.route_request(self.listener, &ctx.request)
        };
        let Some(mut route) = route else {
            return self
                .reply(session, ctx, 404, "not found\n".into(), None)
                .await;
        };
        let mut redirect = false;
        if !ctx.request.path.ends_with('/') && !matches!(route.matcher, PathMatch::Exact(_)) {
            let slash_path = format!("{}/", ctx.request.path);
            if let Some(with_slash) = snapshot.route(self.listener, &ctx.request.host, &slash_path)
                && matches!(&with_slash.matcher, PathMatch::NginxPrefix(p) if p == &slash_path)
                && matches!(with_slash.action, Action::Proxy { .. })
            {
                route = with_slash;
                redirect = true;
            }
        }
        ctx.route = Some(route.clone());
        ctx.original_peer = ctx.request.remote_addr.clone();
        if let Ok(peer) = ctx.original_peer.parse() {
            let policy = &route.settings.identity;
            let proxy = session
                .digest()
                .and_then(|d| d.socket_digest.as_ref())
                .and_then(|d| d.proxy_protocol_addr.get())
                .and_then(|a| *a)
                .map(|a| a.ip());
            let client = policy.resolve(peer, &session.req_header().headers, proxy);
            ctx.request.remote_addr = client.to_string();
            ctx.scheme = policy
                .scheme(peer, &session.req_header().headers, self.tls)
                .into();
            if !policy.allows(client) {
                return Err(error(403, "client address denied"));
            }
        }
        if ctx.scheme != "https"
            && let Some(port) = route.settings.https_redirect_port
        {
            let location = https_redirect(&ctx.request.host, &ctx.original_uri, port);
            return self
                .reply(session, ctx, 308, String::new(), Some(location))
                .await;
        }
        let client_certificate = session
            .digest()
            .and_then(|d| d.ssl_digest.as_ref())
            .and_then(|d| d.extension.get::<crate::security::mtls::Peer>());
        self.authorize(&session.req_header().headers, client_certificate, ctx)
            .await?;
        let keepalive = route.settings.keepalive;
        let keepalive_seconds = keepalive
            .as_secs()
            .saturating_add(u64::from(keepalive.subsec_nanos() > 0));
        // Preserve parser decisions such as disabling reuse for ambiguous body framing.
        if session.get_keepalive().is_some() {
            session.set_keepalive(
                (!keepalive.is_zero() && self.shared.telemetry.draining.get() == 0)
                    .then_some(keepalive_seconds),
            );
        }
        session.set_read_timeout(Some(route.settings.client_body_timeout));
        session.set_write_timeout(Some(route.settings.send_timeout));
        if redirect {
            let query = if ctx.request.query.is_empty() {
                String::new()
            } else {
                format!("?{}", ctx.request.query)
            };
            return self
                .reply(
                    session,
                    ctx,
                    301,
                    String::new(),
                    Some(format!(
                        "{}{query}",
                        encode_path(&format!("{}/", ctx.request.path))
                    )),
                )
                .await;
        }
        if route.settings.max_body > 0
            && session
                .req_header()
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|n| n > route.settings.max_body)
        {
            return Err(error(413, "request body too large"));
        }
        ctx.rollout_stage = route.rollout.as_ref().map_or(0, |r| r.stage());
        if route.script.is_some() {
            self.acquire_plugin(ctx)?;
            let started = Instant::now();
            let inspected =
                body::inspect(session, route.settings.body_policy, route.settings.max_body).await;
            self.observe_inspection(ctx, started, &inspected);
            let inspected = inspected?;
            if let Some((status, body)) = self.request_plugin(ctx, inspected)? {
                return self.reply(session, ctx, status, body, None).await;
            }
        }

        match self.dispatch(ctx)? {
            policy::Dispatch::Proxy => Ok(false),
            policy::Dispatch::Reply(status, body, location) => {
                self.reply(session, ctx, status, body, location).await
            }
            policy::Dispatch::Static(route) => self.serve_file(session, ctx, &route).await,
        }
    }
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Context,
    ) -> Result<Box<HttpPeer>> {
        let backend = self.select_endpoint(ctx)?;
        let settings = &ctx.route.as_ref().unwrap().settings;
        let transport = if settings.gateway.is_some() {
            &backend.profile
        } else {
            &settings.upstream
        };
        let mut peer = HttpPeer::new(
            ctx.upstream_address.unwrap(),
            backend.tls,
            transport
                .server_name
                .clone()
                .unwrap_or_else(|| backend.hostname.clone()),
        );
        let (max, min) = transport.protocol.versions();
        peer.options.set_http_version(max, min);
        peer.options.ca = transport.ca.clone();
        peer.client_cert_key = transport.identity.clone();
        // Pingora's reuse key omits the custom CA and ALPN policy. Keep pools
        // separate so a CA withdrawal cannot reuse a previously trusted socket.
        // Connection tasks stay on one worker. Reuse on that worker keeps the
        // socket reactor and idle monitor local while retaining TLS isolation.
        let mut pool_key = std::collections::hash_map::DefaultHasher::new();
        transport.pool_key().hash(&mut pool_key);
        std::thread::current().id().hash(&mut pool_key);
        peer.group_key = pool_key.finish();
        peer.options.connection_timeout = Some(settings.connect_timeout);
        peer.options.read_timeout = Some(settings.read_timeout);
        peer.options.write_timeout = Some(settings.write_timeout);
        peer.options.idle_timeout = Some(settings.keepalive);
        peer.options.verify_cert = true;
        peer.options.verify_hostname = true;
        Ok(Box::new(peer))
    }
    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _socket: std::os::windows::io::RawSocket,
        _digest: Option<&pingora::protocols::Digest>,
        ctx: &mut Context,
    ) -> Result<()> {
        if let (Some(started), Some(backend)) = (ctx.upstream_started, &ctx.upstream_label) {
            self.shared
                .telemetry
                .traffic
                .upstream_connect
                .with_label_values(&[backend.as_str(), if reused { "true" } else { "false" }])
                .observe(started.elapsed().as_secs_f64());
        }
        Ok(())
    }
    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if response.status.is_informational()
            && response.status != http::StatusCode::SWITCHING_PROTOCOLS
        {
            return Ok(());
        }
        if let Some(span) = ctx.trace.as_mut().and_then(|t| t.upstream.as_mut()) {
            span.status = Some(response.status.as_u16());
        }
        if let (Some(started), Some(backend)) = (ctx.upstream_started, &ctx.upstream_label) {
            self.shared
                .telemetry
                .traffic
                .upstream_headers
                .with_label_values(&[backend])
                .observe(started.elapsed().as_secs_f64());
        }
        Ok(())
    }
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        request: &mut RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        self.upstream_headers(request, ctx)?;
        self.prepare_mirror(session, request, ctx);
        Ok(())
    }
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end: bool,
        ctx: &mut Context,
    ) -> Result<()> {
        // Pingora also delivers upgraded protocol frames through this hook.
        if session.was_upgraded() {
            return Ok(());
        }
        ctx.body_bytes = ctx
            .body_bytes
            .saturating_add(body.as_ref().map_or(0, |b| b.len() as u64));
        if ctx
            .route
            .as_ref()
            .is_some_and(|r| r.settings.max_body > 0 && ctx.body_bytes > r.settings.max_body)
        {
            return Err(error(413, "request body too large"));
        }
        self.mirror_body(body, end, ctx);
        Ok(())
    }
    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if let Some(value) = response.headers.get("grpc-status") {
            ctx.grpc_status = Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|v| *v <= 16)
                    .unwrap_or(2),
            );
        }
        self.response_headers(response, ctx)?;
        if self.shared.telemetry.draining.get() != 0
            && !session.is_http2()
            && response.status.as_u16() != 101
        {
            session.set_keepalive(None);
            response.insert_header("Connection", "close")?;
        }
        if let Some(route) = &ctx.route {
            crate::compression::prepare(session, response, &route.settings.compression);
        }
        Ok(())
    }
    async fn response_trailer_filter(
        &self,
        _session: &mut Session,
        trailers: &mut http::HeaderMap,
        ctx: &mut Context,
    ) -> Result<Option<Bytes>> {
        if let Some(value) = trailers.get("grpc-status") {
            ctx.grpc_status = Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|v| v.parse::<u16>().ok())
                    .filter(|v| *v <= 16)
                    .unwrap_or(2),
            );
        }
        Ok(None)
    }
    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &pingora::Error,
        ctx: &mut Context,
    ) -> pingora::proxy::FailToProxy {
        use pingora::{ErrorSource, ErrorType};
        let mut code = match e.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match e.esource() {
                ErrorSource::Upstream => match e.etype() {
                    ErrorType::ConnectTimedout
                    | ErrorType::TLSHandshakeTimedout
                    | ErrorType::ReadTimedout
                    | ErrorType::WriteTimedout => 504,
                    _ => 502,
                },
                ErrorSource::Downstream => match e.etype() {
                    ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                    _ => 400,
                },
                _ => 500,
            },
        };
        session.set_keepalive(None);
        if code > 0 && session.response_written().is_none() {
            let mut response = ResponseHeader::build(code, None).unwrap();
            response.insert_header("Content-Length", "0").unwrap();
            if code == 429 || code == 503 {
                response.insert_header("Retry-After", "1").unwrap();
            }
            if code == 401 {
                response
                    .insert_header("WWW-Authenticate", "Bearer")
                    .unwrap();
            }
            if self.response_headers(&mut response, ctx).is_err() {
                code = 500;
                // Failed hooks must not be retried or leak their staged changes.
                response = ResponseHeader::build(code, None).unwrap();
                response.insert_header("Content-Length", "0").unwrap();
                let _ = self.response_headers(&mut response, ctx);
            }
            ctx.status = code;
            if let Err(error) = session
                .write_response_header(Box::new(response), true)
                .await
            {
                log::debug!("error response write: {error}");
            }
        }
        pingora::proxy::FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
    async fn logging(&self, session: &mut Session, e: Option<&pingora::Error>, ctx: &mut Context) {
        self.complete(
            ctx,
            completion::Completion {
                version: session.req_header().version,
                status: session
                    .response_written()
                    .map(|r| r.status.as_u16())
                    .unwrap_or(if ctx.status != 0 { ctx.status } else { 502 }),
                request_bytes: session.body_bytes_read(),
                response_bytes: session.body_bytes_sent(),
                error: e,
            },
        );
    }
}

fn validate_connection_header(headers: &http::HeaderMap) -> Result<()> {
    if headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|v| {
            ["content-length", "transfer-encoding", "host"]
                .iter()
                .any(|name| v.trim().eq_ignore_ascii_case(name))
        })
    {
        return Err(error(
            400,
            "connection header names a framing or routing field",
        ));
    }
    Ok(())
}

fn request_host(request: &RequestHeader) -> Result<String> {
    request_host_parts(&request.headers, &request.uri, request.version)
        .map(std::borrow::Cow::into_owned)
}

fn request_host_parts<'a>(
    headers: &'a http::HeaderMap,
    uri: &'a http::Uri,
    version: http::Version,
) -> Result<std::borrow::Cow<'a, str>> {
    fn parse(value: &str) -> Result<std::borrow::Cow<'_, str>> {
        // Only a strict reg-name/decimal-port subset bypasses Authority's owning
        // parser. IPv6, escapes and unusual syntax retain its validation rules.
        let host = match value.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                host
            }
            None => value,
            _ => "",
        };
        if !host.is_empty()
            && value.len() <= 1024
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Ok(if host.bytes().any(|b| b.is_ascii_uppercase()) {
                std::borrow::Cow::Owned(host.to_ascii_lowercase())
            } else {
                std::borrow::Cow::Borrowed(host)
            });
        }
        let authority = value
            .parse::<http::uri::Authority>()
            .map_err(|_| error(400, "invalid request authority"))?;
        if authority.host().is_empty() || value.contains('@') {
            return Err(error(400, "invalid request authority"));
        }
        Ok(std::borrow::Cow::Owned(
            authority.host().to_ascii_lowercase(),
        ))
    }
    let mut fields = headers.get_all(http::header::HOST).iter();
    let field = fields.next();
    let host = field
        .map(|value| {
            let value = value
                .to_str()
                .map_err(|_| error(400, "invalid Host header"))?;
            parse(value)
        })
        .transpose()?;
    if fields.next().is_some() || (version == http::Version::HTTP_11 && host.is_none()) {
        return Err(error(400, "HTTP/1.1 requires exactly one Host header"));
    }
    if let (Some(authority), Some(field)) = (uri.authority(), field)
        && uri.scheme().is_some()
    {
        // Routing and Gateway forwarding must agree on the authority, including
        // its port. Raw CONNECT forwards opaque TCP and has no HTTP Host egress.
        if !field
            .as_bytes()
            .eq_ignore_ascii_case(authority.as_str().as_bytes())
        {
            return Err(error(400, "Host header differs from request authority"));
        }
    }
    // HTTP/2 may supply :authority without an HTTP/1 Host header.
    Ok(uri
        .authority()
        .map(|authority| parse(authority.as_str()))
        .transpose()?
        .or(host)
        .unwrap_or_default())
}

fn header_map(headers: &http::HeaderMap) -> BTreeMap<String, String> {
    headers
        .iter()
        .filter_map(|(k, v)| {
            v.to_str()
                .ok()
                .map(|v| (k.as_str().to_string(), v.to_string()))
        })
        .collect()
}
pub(crate) fn encode_path(path: &str) -> String {
    const ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'#')
        .add(b'%')
        .add(b'?')
        .add(b'<')
        .add(b'>')
        .add(b'`')
        .add(b'{')
        .add(b'}');
    percent_encoding::utf8_percent_encode(path, ESCAPE).to_string()
}
fn strip_hop_headers(request: &mut RequestHeader) {
    let connection: Vec<String> = request
        .headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(',').map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    for key in connection {
        request.remove_header(&key);
    }
    for key in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "upgrade",
        "te",
        "trailer",
    ] {
        request.remove_header(key);
    }
}
fn expand(input: &str, ctx: &Context, _tls: bool, proxy_host: &str) -> String {
    planning::Variables {
        request: &ctx.request,
        edits: &ctx.edits,
        original_uri: &ctx.original_uri,
        original_peer: &ctx.original_peer,
        scheme: &ctx.scheme,
        server_name: &ctx.server_name,
    }
    .expand(input, proxy_host)
}

pub(crate) fn https_redirect(host: &str, uri: &str, port: u16) -> String {
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let port = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    let path = uri
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.path_and_query().map(|p| p.as_str().to_owned()))
        .unwrap_or_else(|| "/".into());
    format!("https://{host}{port}{path}")
}

#[cfg(test)]
mod request_validation_tests {
    use super::*;

    #[test]
    fn routing_rejects_conflicting_hosts_and_ports_before_forwarding() {
        for version in [
            http::Version::HTTP_11,
            http::Version::HTTP_2,
            http::Version::HTTP_3,
        ] {
            for (target, host, accepted) in [
                ("http://public.test/", "private.test", false),
                ("http://public.test:8080/", "public.test:8081", false),
                ("http://public.test:8080/", "public.test", false),
                ("http://Public.test:8080/", "PUBLIC.test:8080", true),
                ("https://[2001:db8::1]:8443/", "[2001:DB8::1]:8443", true),
                ("https://[2001:db8::1]:8443/", "[2001:db8::2]:8443", false),
            ] {
                let uri = target.parse().unwrap();
                let mut headers = http::HeaderMap::new();
                headers.insert(http::header::HOST, host.parse().unwrap());
                assert_eq!(
                    request_host_parts(&headers, &uri, version).is_ok(),
                    accepted,
                    "{version:?} {target} {host}"
                );
            }
            let uri = "https://public.test/path".parse().unwrap();
            assert_eq!(
                request_host_parts(&http::HeaderMap::new(), &uri, version).is_ok(),
                version != http::Version::HTTP_11
            );
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "proxy.test".parse().unwrap());
        assert_eq!(
            request_host_parts(
                &headers,
                &"public.test:443".parse().unwrap(),
                http::Version::HTTP_11
            )
            .unwrap(),
            "public.test"
        );
    }

    #[test]
    fn plain_and_encoded_paths_keep_normalization_and_rejection_boundaries() {
        for (input, expected) in [
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/中", "/中"),
            ("/%E4%B8%AD", "/中"),
            ("/a//b/../c", "/a/c"),
            ("/a/%2e%2e/c", "/c"),
        ] {
            assert_eq!(normalized_path_view(input).unwrap(), expected);
        }
        for input in [
            "relative", "/%", "/%0", "/%GG", "/%FF", "/%00", "/%5C", "/\\", "/\0", "/\r", "/\n",
        ] {
            assert!(normalized_path_view(input).is_err(), "{input:?}");
        }
        assert!(normalized_path_view(&"/".repeat(8193)).is_err());
    }

    #[test]
    fn borrowed_hosts_preserve_authority_validation_and_header_cardinality() {
        let uri: http::Uri = "/".parse().unwrap();
        let base = b"Example.test:8080";
        let mut cases = vec![
            b"[2001:DB8::A]:443".to_vec(),
            b"test:999999999".to_vec(),
            b"".to_vec(),
            b"user@host".to_vec(),
            b"test:".to_vec(),
            vec![b'a'; 1100],
        ];
        for position in 0..base.len() {
            for byte in 0..=127 {
                let mut value = base.to_vec();
                value[position] = byte;
                cases.push(value);
            }
        }
        for value in cases {
            let Ok(value) = http::HeaderValue::from_bytes(&value) else {
                continue;
            };
            let expected = value.to_str().ok().and_then(|text| {
                let a = text.parse::<http::uri::Authority>().ok()?;
                (!a.host().is_empty() && !text.contains('@')).then(|| a.host().to_ascii_lowercase())
            });
            let mut headers = http::HeaderMap::new();
            headers.insert(http::header::HOST, value);
            let actual = request_host_parts(&headers, &uri, http::Version::HTTP_11);
            assert_eq!(actual.ok().map(|v| v.into_owned()), expected, "{headers:?}");
        }
        let mut headers = http::HeaderMap::new();
        assert!(request_host_parts(&headers, &uri, http::Version::HTTP_11).is_err());
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("one.test"),
        );
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("two.test"),
        );
        assert!(request_host_parts(&headers, &uri, http::Version::HTTP_11).is_err());
    }
}
