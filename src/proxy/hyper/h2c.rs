use super::{
    Listener,
    body::{Counters, Payload, RequestBody, ResponseBody},
    io::Connection,
};
use bytes::{Buf, Bytes};
use http::{HeaderValue, Request, Response, header};
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use std::sync::atomic::Ordering;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

#[derive(Clone)]
pub(super) struct InitialBodyReceived;

#[cold]
#[inline(never)]
pub(crate) fn upgrade(
    listener: Arc<Listener>,
    mut request: Request<Incoming>,
    peer: SocketAddr,
    state: Arc<Connection>,
    mut shutdown: crate::runtime::ShutdownWatch,
) -> Pin<Box<dyn std::future::Future<Output = Response<ResponseBody>> + Send>> {
    Box::pin(async move {
        let started = std::time::Instant::now();
        state.request_active.store(true, Ordering::Relaxed);
        let attempt = prepare(&request);
        let settings = match attempt {
            Ok(settings) if !listener.config.tls && listener.config.http2 => settings,
            Err(err) if err.to_string().contains("501:") => {
                return failure_status(state, 501, "unsupported transfer-encoding");
            }
            _ => return failure(state, "invalid h2c upgrade"),
        };
        let downstream = hyper::upgrade::on(&mut request);
        let marker = format!("{:032x}", rand::random::<u128>());
        let initial = {
            // Stream 1 is already processed by `serve_upgrade`; build a minimal synthetic
            // request (with no untrusted client headers) so `h2` never rejects Stream 1
            // with 431 (oversize header list) before `service` claims the pre-built response.
            let mut synthetic = Request::new(());
            *synthetic.method_mut() = request.method().clone();
            let request = &mut synthetic;
            super::request::strip_hop_headers(request.headers_mut());
            encode(request, &settings, &marker)
        };
        request.headers_mut().remove(header::UPGRADE);
        request.headers_mut().remove("http2-settings");
        let remaining_conn: Vec<String> = request
            .headers()
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|t| {
                !t.is_empty()
                    && !t.eq_ignore_ascii_case("upgrade")
                    && !t.eq_ignore_ascii_case("http2-settings")
            })
            .map(str::to_owned)
            .collect();
        request.headers_mut().remove(header::CONNECTION);
        if !remaining_conn.is_empty()
            && let Ok(val) = HeaderValue::from_str(&remaining_conn.join(", "))
        {
            request.headers_mut().insert(header::CONNECTION, val);
        }
        // HTTP/1 must consume its initial body before the socket changes framing.
        // Bound this exceptional negotiation buffer independently of unlimited routes.
        let permit = match listener.shared.requests.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => return failure_status(state, 503, "h2c request budget exhausted"),
        };
        let snapshot = listener.shared.snapshot.load_full();
        let header_timeout = snapshot.header_timeout(listener.address);
        let host = match crate::proxy::request_host_parts(
            request.headers(),
            request.uri(),
            request.version(),
        ) {
            Ok(host) => host.into_owned(),
            Err(_) => return failure_status(state, 400, "invalid Host header"),
        };
        let path = match crate::proxy::normalized_path(request.uri().path()) {
            Ok(path) => path,
            Err(_) => return failure_status(state, 400, "invalid request path"),
        };
        let mut probe_req = crate::script::RequestData {
            method: request.method().to_string(),
            host,
            path,
            query: request.uri().query().unwrap_or("").into(),
            headers: if snapshot.gateway.is_some() {
                crate::script::RequestHeaders::from_gateway(request.headers())
            } else {
                crate::script::RequestHeaders::default()
            },
            ..Default::default()
        };
        let mut probe_edits = crate::script::Edits::default();
        let route = match snapshot.resolve_with_rewrites(
            listener.address,
            &mut probe_req,
            &mut probe_edits,
        ) {
            Ok(crate::model::ResolvedRoute::Matched(route)) => Some(route),
            Ok(crate::model::ResolvedRoute::Redirect { route, .. }) => route,
            Ok(crate::model::ResolvedRoute::NotFound) => None,
            Err(_) => return failure_status(state, 500, "invalid rewrite"),
        };
        let request_deadline = route
            .as_ref()
            .and_then(|r| r.settings.gateway.as_ref())
            .and_then(|p| p.timeouts.request)
            .and_then(|d| started.checked_add(d));
        let timeout = route
            .as_ref()
            .map_or(Duration::from_secs(60), |r| r.settings.client_body_timeout);
        let max = route
            .as_ref()
            .map_or(1024 * 1024, |r| match r.settings.max_body {
                0 => 1024 * 1024,
                n => n.min(1024 * 1024),
            });
        if request.body().size_hint().lower() > max {
            return failure_status(state, 413, "h2c initial body exceeds limit");
        }
        let (mut parts, body) = request.into_parts();
        let counts = Arc::new(Counters::default());
        let mut body = RequestBody::new(Payload::Incoming(body), counts.clone(), max, timeout);
        if let Some(route) = &route {
            let _ = body.limit_upload_time(route.settings.client_body_total_timeout);
        }
        let collect_future = body.collect();
        let collected = match request_deadline {
            Some(at) => match tokio::time::timeout_at(at.into(), collect_future).await {
                Ok(result) => result,
                Err(_) => return failure_status(state, 504, "request deadline exceeded"),
            },
            None => collect_future.await,
        };
        let collected = match collected {
            Ok(collected) => collected,
            Err(_) => {
                return failure_status(
                    state,
                    counts.request_error_status(),
                    "invalid h2c initial body",
                );
            }
        };
        drop(permit);
        parts.version = http::Version::HTTP_2;
        parts.extensions.insert(InitialBodyReceived);
        // Preserve trailers as well as bytes when replaying the bounded body.
        // Keep trailer-less bodies as Payload::Full to preserve exact Content-Length
        // without injecting chunked Transfer-Encoding or boxing a StreamBody.
        let trailers = collected.trailers().cloned();
        let bytes = collected.to_bytes();
        let payload = if let Some(trailers) = trailers {
            let frames = std::iter::once(Ok::<_, super::body::BoxError>(hyper::body::Frame::data(
                bytes,
            )))
            .chain(std::iter::once(Ok(hyper::body::Frame::trailers(trailers))));
            Payload::Stream(Box::pin(http_body_util::StreamBody::new(
                futures::stream::iter(frames),
            )))
        } else {
            Payload::Full(http_body_util::Full::new(bytes))
        };
        let request = Request::from_parts(parts, payload);
        // Isolate HTTP/2 stream-state mutation until the upgrade succeeds so a non-2xx
        // rejection leaves the HTTP/1.1 connection non-multiplexed with intact send_timeout.
        let mut detached = Connection::default();
        detached.admission = state.admission.clone();
        detached.tls = state.tls;
        detached.proxy_address = state.proxy_address;
        detached.client_certificate = state.client_certificate.clone();
        let upgrade_state = Arc::new(detached);
        let mut response = super::request::serve_upgrade(
            &listener,
            request,
            peer,
            upgrade_state.clone(),
            started,
            snapshot,
        )
        .await
        .unwrap();
        if !response.status().is_success() {
            response.body_mut().rebind_failed_upgrade(state.clone());
            let draining = listener.shared.telemetry.draining.get() != 0;
            let no_keepalive = route
                .as_ref()
                .is_some_and(|r| r.settings.keepalive.is_zero());
            if response.status().is_client_error()
                || response.status().is_server_error()
                || draining
                || no_keepalive
            {
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            return response;
        }
        let (mut parts, mut body) = response.into_parts();
        body.rebind_connection(state.clone());
        super::request::strip_hop_headers(&mut parts.headers);
        let response = Arc::new(Mutex::new(Some(Response::from_parts(parts, body))));
        let task_state = state.clone();
        let preface_timeout = super::tls::handshake_timeout(header_timeout);
        let task = tokio::spawn(async move {
            let result = async {
            let upgraded = match tokio::time::timeout(preface_timeout, downstream).await {
                Ok(Ok(upgraded)) => upgraded,
                Ok(Err(err)) => {
                    task_state.request_active.store(false, Ordering::Relaxed);
                    return Err(err.into());
                }
                Err(err) => {
                    task_state.request_active.store(false, Ordering::Relaxed);
                    return Err(err.into());
                }
            };
            task_state.multiplexed.store(true, Ordering::Relaxed);
            task_state.request_active.store(false, Ordering::Relaxed);
            let mut stream = hyper_util::rt::TokioIo::new(upgraded);
            let mut preface = [0; 24];
            tokio::time::timeout(preface_timeout, stream.read_exact(&mut preface)).await??;
            if &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" { return Err("invalid HTTP/2 preface".into()); }
            let h2_shared = task_state.h2_shared();
            let stream = super::h2_headers::HeaderIo::new(
                Prefixed { prefix: Bytes::from(initial), stream }, header_timeout, Some(task_state.failure.clone()),
            )
            .with_shared_block(h2_shared.header_block.clone())
            .with_shared_activity(
                h2_shared.stream_activity.clone(),
                h2_shared.non_header_seen.clone(),
            );
            let service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                let listener = listener.clone(); let state = task_state.clone();
                let first = if request.headers().get("x-rgnix-upgrade-initial").is_some_and(|v| v.as_bytes() == marker.as_bytes()) {
                    response.lock().unwrap_or_else(|e| e.into_inner()).take()
                } else { None };
                request.headers_mut().remove("x-rgnix-upgrade-initial");
                async move {
                    match first { Some(response) => Ok::<_, std::convert::Infallible>(response), None => super::request::serve(&listener, request.map(Payload::Incoming), peer, state).await }
                }
            });
            let max_hdr = super::downstream_max_header_buf_size();
            let mut builder = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new());
            builder
                .timer(super::io::CoarseHyperTimer)
                .keep_alive_interval(super::h2_keepalive_interval())
                .keep_alive_timeout(super::h2_keepalive_timeout())
                .keep_alive_while_idle(false)
                .max_concurrent_streams(super::h2_max_concurrent_streams())
                .max_header_list_size(max_hdr.min(u32::MAX as usize) as u32)
                .adaptive_window(super::h2_adaptive_window())
                .enable_connect_protocol();
            if let Some(win) = super::h2_initial_stream_window() {
                builder.initial_stream_window_size(win);
            }
            if let Some(win) = super::h2_initial_conn_window() {
                builder.initial_connection_window_size(win);
            }
            if let Some(frame) = super::h2_max_frame_size() {
                builder.max_frame_size(frame);
            }
            let connection = builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                result = &mut connection => result?,
                _ = shutdown.changed() => { connection.as_mut().graceful_shutdown(); connection.await?; }
            }
            Ok::<_, super::body::BoxError>(())
        }.await;
            if let Err(error) = result {
                log::debug!("h2c upgrade: {error}");
            }
        });
        state.set_tunnel(task);
        let mut response = Response::new(ResponseBody::untracked(
            super::responses::reply(101, String::new(), None).into_body(),
            state,
        ));
        *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        response
            .headers_mut()
            .insert(header::UPGRADE, HeaderValue::from_static("h2c"));
        response
    })
}

struct Prefixed<T> {
    prefix: Bytes,
    stream: T,
}
impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.has_remaining() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }
}
super::delegate_async_write!(Prefixed, stream);

fn failure(state: Arc<Connection>, text: &str) -> Response<ResponseBody> {
    failure_status(state, 400, text)
}
fn failure_status(state: Arc<Connection>, status: u16, text: &str) -> Response<ResponseBody> {
    state.request_active.store(false, Ordering::Relaxed);
    let response = super::responses::reply(status, text.into(), None);
    let (mut parts, body) = response.into_parts();
    parts
        .headers
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    Response::from_parts(parts, ResponseBody::untracked(body, state))
}

fn prepare(request: &Request<Incoming>) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        request.version() == http::Version::HTTP_11,
        "h2c requires HTTP/1.1"
    );
    anyhow::ensure!(
        request.method() != http::Method::CONNECT,
        "CONNECT cannot upgrade via h2c"
    );
    crate::proxy::validate_connection_header(request.headers())?;
    if let Err(err) = crate::proxy::validate_request_transfer_encoding(request.headers()) {
        if let crate::error::ErrorType::HTTPStatus(501) = err.etype() {
            anyhow::bail!("501: {err}");
        }
        anyhow::bail!("{err}");
    }
    let nominated: Vec<_> = request
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    anyhow::ensure!(
        nominated.iter().any(|s| s.eq_ignore_ascii_case("upgrade"))
            && nominated
                .iter()
                .any(|s| s.eq_ignore_ascii_case("http2-settings")),
        "missing upgrade tokens"
    );
    let mut fields = request.headers().get_all("http2-settings").iter();
    let value = fields
        .next()
        .ok_or_else(|| anyhow::anyhow!("settings missing"))?
        .to_str()?;
    anyhow::ensure!(
        fields.next().is_none()
            && value.len() <= 256
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid settings encoding"
    );
    let mut encoded = value.replace('-', "+").replace('_', "/");
    while encoded.len() % 4 != 0 {
        encoded.push('=');
    }
    let decoded = openssl::base64::decode_block(&encoded)?;
    anyhow::ensure!(decoded.len() % 6 == 0, "invalid settings frame");
    // Pre-validate RFC 9113 §6.5.2 HTTP/2 SETTINGS bounds before committing 101.
    for chunk in decoded.as_chunks::<6>().0 {
        let id = u16::from_be_bytes([chunk[0], chunk[1]]);
        let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
        match id {
            0x2 => anyhow::ensure!(val <= 1, "invalid HTTP2-Settings ENABLE_PUSH"),
            0x4 => anyhow::ensure!(
                val <= 0x7fff_ffff,
                "invalid HTTP2-Settings INITIAL_WINDOW_SIZE"
            ),
            0x5 => anyhow::ensure!(
                (16384..=16_777_215).contains(&val),
                "invalid HTTP2-Settings MAX_FRAME_SIZE"
            ),
            _ => {}
        }
    }
    Ok(decoded)
}

fn encode<B>(request: &Request<B>, settings: &[u8], marker: &str) -> Vec<u8> {
    let mut header = Vec::new();
    // Stream 1 has already been fully processed by `serve_upgrade`; `synthetic` carries
    // no untrusted client headers so `h2` never rejects Stream 1 with 431 (oversize
    // header list) before invoking `service` to claim the pre-built response and its permits.
    for (name, value) in [
        (":method", request.method().as_str()),
        (":scheme", "http"),
        (":path", "/"),
        (":authority", "localhost"),
        ("x-rgnix-upgrade-initial", marker),
    ] {
        literal(&mut header, name.as_bytes(), value.as_bytes());
    }
    for (name, value) in request.headers() {
        if ![
            "host",
            "connection",
            "upgrade",
            "http2-settings",
            "transfer-encoding",
            "content-length",
            "keep-alive",
            "proxy-connection",
        ]
        .contains(&name.as_str())
            && (name.as_str() != "te" || value.as_bytes().eq_ignore_ascii_case(b"trailers"))
        {
            literal(&mut header, name.as_str().as_bytes(), value.as_bytes());
        }
    }
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    frame(&mut bytes, 4, 0, 0, settings);
    let chunks: Vec<_> = header.chunks(16384).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        frame(
            &mut bytes,
            if i == 0 { 1 } else { 9 },
            (if i == 0 { 1 } else { 0 }) | (if i + 1 == chunks.len() { 4 } else { 0 }),
            1,
            chunk,
        );
    }
    bytes
}
fn literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.push(0);
    for bytes in [name, value] {
        let mut n = bytes.len();
        if n < 127 {
            out.push(n as u8);
        } else {
            out.push(127);
            n -= 127;
            while n >= 128 {
                out.push((n as u8 & 127) | 128);
                n >>= 7;
            }
            out.push(n as u8);
        }
        out.extend_from_slice(bytes);
    }
}
fn frame(out: &mut Vec<u8>, kind: u8, flags: u8, stream: u32, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(bytes);
}
