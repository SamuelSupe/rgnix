use super::{
    Listener as RequestListener,
    body::{BoxError, Payload, ResponseBody},
    io::Connection,
};
use crate::runtime::{BackgroundService, ShutdownWatch};
use crate::{
    model,
    runtime::{Limits, Shared},
};
use anyhow::Result;
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use hyper::body::Frame;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub(crate) struct Listener {
    workers: Arc<[Arc<RequestListener>]>,
    next_worker: AtomicUsize,
    socket: Mutex<Option<std::net::UdpSocket>>,
    headers: Arc<tokio::sync::Semaphore>,
}

#[derive(Clone, Copy)]
pub(super) struct ResponseDeadline(pub std::time::Instant);

fn h3_conn_header_concurrency() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_H3_CONN_HEADER_CONCURRENCY", 32usize, 1, 1024)
    })
}

impl Listener {
    pub(crate) fn bind(
        shared: Arc<Shared>,
        config: &model::Listener,
        limits: &Limits,
    ) -> Result<Self> {
        let udp_buf = crate::runtime::env_parse_clamped(
            "RGNIX_H3_UDP_BUF_BYTES",
            0usize,
            0,
            64 * 1024 * 1024,
        );
        let socket = if udp_buf > 0 {
            let sock = socket2::Socket::new(
                socket2::Domain::for_address(config.address),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            let _ = sock.set_recv_buffer_size(udp_buf);
            let _ = sock.set_send_buffer_size(udp_buf);
            sock.set_nonblocking(true)?;
            sock.bind(&config.address.into())?;
            std::net::UdpSocket::from(sock)
        } else {
            let socket = std::net::UdpSocket::bind(config.address)?;
            socket.set_nonblocking(true)?;
            socket
        };
        let worker_count = limits.threads.max(1);
        let workers: Vec<Arc<RequestListener>> = (0..worker_count)
            .map(|worker| {
                let worker_shared = Arc::new(super::WorkerShared {
                    shared: shared.clone(),
                });
                Arc::new(RequestListener {
                    worker,
                    shared: shared.clone(),
                    worker_shared,
                    address: config.address,
                    socket: Arc::new(Mutex::new(None)),
                    drain_timeout: Duration::from_secs(limits.shutdown_timeout_seconds),
                    config: config.clone(),
                })
            })
            .collect();
        Ok(Self {
            workers: workers.into_boxed_slice().into(),
            next_worker: AtomicUsize::new(0),
            socket: Mutex::new(Some(socket)),
            headers: Arc::new(tokio::sync::Semaphore::new(limits.max_inflight)),
        })
    }

    fn next_worker_listener(&self) -> Arc<RequestListener> {
        let idx = self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len();
        self.workers[idx].clone()
    }

    fn primary(&self) -> &RequestListener {
        &self.workers[0]
    }
}

#[async_trait]
impl BackgroundService for Listener {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let result = self.run(&mut shutdown).await;
        if let Err(error) = result {
            log::error!("HTTP/3 listener: {error:#}");
        }
    }
}
impl Listener {
    async fn run(&self, shutdown: &mut ShutdownWatch) -> Result<()> {
        let primary = self.primary();
        let snapshot = primary.shared.snapshot.load_full();
        let config = snapshot
            .hyper
            .as_ref()
            .and_then(|h| h.quic.get(&primary.address))
            .ok_or_else(|| anyhow::anyhow!("missing HTTP/3 config for {}", primary.address))?
            .clone();
        drop(snapshot);
        let socket = self
            .socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap();
        let endpoint = quinn::Endpoint::new(
            Default::default(),
            Some(config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => { if let Err(error) = result { log::error!("HTTP/3 connection task: {error}"); } },
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break; };
                    let remote_ip = crate::identity::canonical_ip(incoming.remote_address().ip());
                    let trusted_proxy = primary.config.proxy_trusted.iter().any(|n| n.contains(&remote_ip));
                    let lease = if trusted_proxy {
                        primary.shared.hyper_admission.acquire_trusted(primary.address)
                    } else {
                        primary.shared.hyper_admission.acquire(primary.address, incoming.remote_address().ip())
                    };
                    let Ok(lease) = lease else { incoming.refuse(); continue; };
                    let snapshot = primary.shared.snapshot.load_full();
                    let Some(config) = snapshot
                        .hyper
                        .as_ref()
                        .and_then(|h| h.quic.get(&primary.address))
                        .cloned()
                    else {
                        incoming.refuse();
                        continue;
                    };
                    let header_timeout = snapshot.header_timeout(primary.address);
                    drop(snapshot);
                    let connecting = match incoming.accept_with(Arc::new(config)) {
                        Ok(connecting) => connecting,
                        Err(error) => {
                            primary.shared.telemetry.traffic.hyper_handshake_errors.inc();
                            if !trusted_proxy {
                                primary
                                    .shared
                                    .ban_client
                                    .record_tls_handshake_failure(remote_ip);
                            }
                            log::debug!("HTTP/3 handshake: {error}");
                            continue;
                        }
                    };
                    let listener = self.next_worker_listener();
                    let headers = self.headers.clone();
                    let stop = shutdown.clone();
                    let hs_timeout = super::tls::handshake_timeout(header_timeout);
                    tasks.spawn(async move {
                        let _lease = lease.clone();
                        match tokio::time::timeout(hs_timeout, connecting).await {
                            Ok(Ok(connection)) => {
                                if let Err(error) = serve(connection, listener, headers, header_timeout, stop, lease).await { log::debug!("HTTP/3 connection: {error:#}"); }
                            }
                            _ => {
                                listener.shared.telemetry.traffic.hyper_handshake_errors.inc();
                                if !trusted_proxy {
                                    listener
                                        .shared
                                        .ban_client
                                        .record_tls_handshake_failure(remote_ip);
                                }
                            }
                        }
                    });
                }
            }
        }
        let drained = tokio::time::timeout(primary.drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            tasks.abort_all();
        }
        endpoint.close(0u32.into(), b"shutdown");
        Ok(())
    }
}

async fn serve(
    connection: quinn::Connection,
    listener: Arc<RequestListener>,
    headers: Arc<tokio::sync::Semaphore>,
    header_timeout: Duration,
    mut shutdown: ShutdownWatch,
    lease: Arc<super::admission::Lease>,
) -> Result<()> {
    let peer = connection.remote_address();
    let hello = connection
        .handshake_data()
        .and_then(|data| data.downcast::<super::h3_tls::HandshakeData>().ok())
        .ok_or_else(|| anyhow::anyhow!("HTTP/3 TLS handshake metadata missing"))?;
    let snapshot = listener.shared.snapshot.load_full();
    // A resumed TLS handshake can skip certificate resolution. Apply expiry,
    // withdrawal, and mTLS checks before accepting application streams in that case too.
    let sni_raw = hello.server_name.as_deref().unwrap_or("");
    let tls_host = snapshot.indexed_tls_host(listener.address, sni_raw);
    let live_acme_cert = tls_host
        .filter(|h| !h.name.is_empty() && h.name != "_")
        .and_then(|h| {
            listener
                .shared
                .acme
                .as_deref()
                .and_then(|a| a.lookup_issued(sni_raw))
                .filter(|c| c.valid_time().is_ok() && c.matches_name(&h.name))
        });
    let certificate = live_acme_cert
        .as_deref()
        .or_else(|| tls_host.and_then(|host| host.certificate.as_deref()));
    if certificate.is_none_or(|cert| cert.valid_time().is_err()) {
        connection.close(0u32.into(), b"TLS certificate unavailable");
        anyhow::bail!("HTTP/3 certificate expired or withdrawn");
    }
    let mut state = Connection::default();
    state.tls = true;
    state.sni = Some(crate::certificates::normalize_sni(sni_raw).into_owned());
    state.tls_protocol = Some("TLSv1.3");
    state.tls_cipher = Some(crate::tls_policy::rustls_cipher_label(
        hello.negotiated_cipher_suite,
    ));
    state.tls_group = hello
        .negotiated_key_exchange_group
        .map(crate::tls_policy::rustls_group_label);
    listener
        .shared
        .telemetry
        .record_tls_handshake("downstream", "h3", "1.3", state.tls_group);
    if let Some(identity) = connection.peer_identity().and_then(|p| {
        p.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()
    }) && let Some(leaf) = identity.first()
    {
        let mut chain = openssl::stack::Stack::new()?;
        for cert in identity.iter().skip(1) {
            chain.push(openssl::x509::X509::from_der(cert.as_ref())?)?;
        }
        state.client_certificate = Some(Arc::new(crate::security::mtls::Peer::new(
            openssl::x509::X509::from_der(leaf.as_ref())?,
            chain,
        )));
    }
    if let Some(host) = tls_host
        && !host.client_auth.authorize(
            state
                .client_certificate
                .as_ref()
                .and_then(|c| c.downcast_ref()),
        )
    {
        connection.close(0u32.into(), b"client certificate required or rejected");
        anyhow::bail!("HTTP/3 client certificate rejected");
    }
    state.read_timeout_ms.store(
        header_timeout.as_millis().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
    drop(snapshot);
    let state = Arc::new(state);
    let mut h3_builder = h3::server::builder();
    h3_builder
        .max_field_section_size(super::downstream_max_header_buf_size() as u64)
        .enable_extended_connect(true);
    let build_fut = h3_builder.build(h3_quinn::Connection::new(connection.clone()));
    let mut server = tokio::select! {
        _ = shutdown.changed() => {
            connection.close(0u32.into(), b"shutdown");
            return Ok(());
        }
        res = tokio::time::timeout(header_timeout, build_fut) => {
            match res {
                Ok(Ok(server)) => server,
                Ok(Err(error)) => {
                    connection.close(0u32.into(), b"h3 init failed");
                    return Err(error.into());
                }
                Err(_) => {
                    connection.close(0u32.into(), b"h3 init timeout");
                    anyhow::bail!("HTTP/3 connection setup timed out");
                }
            }
        }
    };
    lease.established();
    let goaway_timeout = Duration::from_secs(1)
        .min(header_timeout)
        .max(Duration::from_millis(50));
    // Per-connection cap on concurrent header resolutions prevents one malicious QUIC
    // connection from exhausting the global `headers` semaphore and closing innocent peers.
    let conn_headers = Arc::new(tokio::sync::Semaphore::new(h3_conn_header_concurrency()));
    let mut streams = tokio::task::JoinSet::new();
    let mut draining = false;
    // Enforce idle expiration when no HTTP/3 streams are active so QUIC keep-alive
    // PINGs (needed to keep long-lived SSE/gRPC/CONNECT streams alive) never leak idle connections.
    let idle_deadline = tokio::time::sleep(header_timeout);
    tokio::pin!(idle_deadline);
    loop {
        if draining && streams.is_empty() {
            connection.close(0u32.into(), b"shutdown");
            break;
        }
        tokio::select! {
            _ = shutdown.changed(), if !draining => {
                let _ = tokio::time::timeout(goaway_timeout, server.shutdown(0)).await;
                draining = true;
            }
            _ = &mut idle_deadline, if streams.is_empty() && !draining => {
                let _ = tokio::time::timeout(goaway_timeout, server.shutdown(0)).await;
                connection.close(0u32.into(), b"idle timeout");
                break;
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result { log::error!("HTTP/3 request task: {error}"); }
                if streams.is_empty() {
                    let idle = Duration::from_millis(state.read_timeout_ms.load(Ordering::Relaxed));
                    idle_deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                }
            },
            request = server.accept() => {
                let Some(mut resolver) = request? else { break; };
                let Ok(conn_permit) = conn_headers.clone().try_acquire_owned() else {
                    resolver.frame_stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                    continue;
                };
                let Ok(permit) = headers.clone().try_acquire_owned() else {
                    drop(conn_permit);
                    resolver.frame_stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                    continue;
                };
                let listener = listener.clone(); let state = state.clone();
                streams.spawn(async move {
                    let resolved = tokio::time::timeout(header_timeout, resolver.resolve_request()).await;
                    drop(permit);
                    drop(conn_permit);
                    match resolved {
                    Ok(Ok((mut request, stream))) => {
                        *request.version_mut() = http::Version::HTTP_3;
                        if let Err(error) = handle(request, stream, listener, peer, state).await { log::debug!("HTTP/3 stream: {error:#}"); }
                    },
                    Ok(Err(error)) => log::debug!("HTTP/3 request headers: {error}"),
                    Err(error) => log::debug!("HTTP/3 request header timeout: {error}"),
                    }
                });
            }
        }
    }
    while streams.join_next().await.is_some() {}
    state.wait_tunnel().await;
    Ok(())
}

/// Parses HTTP/3 `Content-Length` headers per RFC 9114 §4.1.2, rejecting
/// non-numeric values or conflicting duplicate `Content-Length` fields.
pub(crate) fn parse_h3_content_length(headers: &http::HeaderMap) -> Result<Option<u64>> {
    crate::proxy::parse_validated_content_length(headers).map_err(anyhow::Error::msg)
}

async fn handle(
    mut request: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    listener: Arc<RequestListener>,
    peer: std::net::SocketAddr,
    state: Arc<Connection>,
) -> Result<()> {
    if let Some(protocol) = request.extensions_mut().remove::<h3::ext::Protocol>() {
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from(protocol.as_str()));
    }
    if request.method() == http::Method::CONNECT {
        return handle_tunnel(request, stream, listener, peer, state).await;
    }
    let mut stream = stream;
    let expected = match parse_h3_content_length(request.headers()) {
        Ok(expected) => expected,
        Err(error) => {
            stream.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
            return Err(error);
        }
    };
    if let Some(len) = expected {
        // Deduplicate validated duplicate Content-Length headers before forwarding.
        request
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, len.into());
    }
    let (mut send, receive) = stream.split();
    let input = futures::stream::try_unfold(
        (receive, false, 0u64),
        move |(mut receive, done, mut received)| async move {
            if done {
                return Ok::<_, BoxError>(None);
            }
            if let Some(mut data) = receive.recv_data().await? {
                let data = data.copy_to_bytes(data.remaining());
                received = received.saturating_add(data.len() as u64);
                if expected.is_some_and(|n| received > n) {
                    return Err("HTTP/3 request exceeds Content-Length".into());
                }
                return Ok(Some((Frame::data(data), (receive, false, received))));
            }
            if expected.is_some_and(|n| received != n) {
                return Err("incomplete HTTP/3 request body".into());
            }
            Ok(receive
                .recv_trailers()
                .await?
                .map(|trailers| (Frame::trailers(trailers), (receive, true, received))))
        },
    );
    let request =
        request.map(|_| Payload::Stream(Box::pin(http_body_util::StreamBody::new(input))));
    let mut request = request;
    let (sender, mut hints) = hyper::ext::SendInformational::channel();
    request.extensions_mut().insert(sender);
    let response = super::request::serve(&listener, request, peer, state);
    tokio::pin!(response);
    let mut completed = None;
    while let Some(hint) = next_hint(response.as_mut(), &mut hints, &mut completed).await {
        let timeout = hint
            .extensions()
            .get::<hyper::ext::H2Timeouts>()
            .map_or(Duration::from_secs(60), |t| t.write);
        let idle = std::time::Instant::now() + timeout;
        let deadline = hint
            .extensions()
            .get::<ResponseDeadline>()
            .map_or(idle, |d| idle.min(d.0));
        let result = tokio::time::timeout_at(deadline.into(), send.send_response(hint))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|r| r.map_err(Into::into));
        if let Err(error) = result {
            send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err(error);
        }
    }
    drop(hints);
    deliver(completed.unwrap().unwrap(), &mut send).await
}

async fn next_hint<T>(
    mut response: std::pin::Pin<&mut impl Future<Output = T>>,
    hints: &mut hyper::ext::InformationalReceiver,
    completed: &mut Option<T>,
) -> Option<http::Response<()>> {
    use std::task::Poll;
    std::future::poll_fn(|cx| {
        // Polling the service can enqueue 1xx responses and complete in the same
        // turn. Drain the queue before final headers without waiting for clones.
        if completed.is_none()
            && let Poll::Ready(result) = response.as_mut().poll(cx)
        {
            *completed = Some(result);
        }
        match hints.poll_recv(cx) {
            Poll::Ready(Some(hint)) => Poll::Ready(Some(hint)),
            _ if completed.is_some() => Poll::Ready(None),
            _ => Poll::Pending,
        }
    })
    .await
}

async fn deliver(
    response: http::Response<ResponseBody>,
    send: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
) -> Result<()> {
    let (parts, mut body) = response.into_parts();
    let settings = body.settings();
    let timeout = settings.map_or(Duration::from_secs(60), |s| s.send_timeout);
    let deadline = body.response_deadline();
    let delivery = async {
        tokio::time::timeout(
            timeout,
            send.send_response(http::Response::from_parts(parts, ())),
        )
        .await??;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(anyhow::Error::from_boxed)?;
            match frame.into_data() {
                Ok(data) => {
                    tokio::time::timeout(timeout, send.send_data(data)).await??;
                }
                Err(frame) => {
                    if let Ok(mut trailers) = frame.into_trailers() {
                        crate::proxy::filter_response_trailer_map(&mut trailers);
                        if !trailers.is_empty() {
                            tokio::time::timeout(timeout, send.send_trailers(trailers)).await??;
                        }
                    }
                }
            }
        }
        tokio::time::timeout(timeout, send.finish()).await??;
        Ok::<_, anyhow::Error>(())
    };
    let (result, expired) = match deadline {
        Some(at) => match tokio::time::timeout_at(at.into(), delivery).await {
            Ok(result) => (result, false),
            Err(_) => (
                Err(anyhow::anyhow!("response delivery deadline exceeded")),
                true,
            ),
        },
        None => (delivery.await, false),
    };
    if expired {
        body.fail_delivery(super::super::error(
            504,
            "response delivery deadline exceeded",
        ));
    }
    if let Err(error) = result {
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        return Err(error);
    }
    body.delivered();
    Ok(())
}

async fn handle_tunnel(
    mut request: http::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    listener: Arc<RequestListener>,
    peer: std::net::SocketAddr,
    state: Arc<Connection>,
) -> Result<()> {
    let (ready, upgrade) = tokio::sync::oneshot::channel();
    let (mut delivered, delivery) = tokio::sync::oneshot::channel();
    let (write_shutdown, shutdown_complete) = tokio::sync::oneshot::channel();
    request
        .extensions_mut()
        .insert(super::tunnel::H3Upgrade(Arc::new(Mutex::new(Some(
            super::tunnel::H3Transport {
                ready: upgrade,
                delivered: delivery,
                write_shutdown,
            },
        )))));
    let response = super::request::serve(
        &listener,
        request.map(|_| Payload::Full(http_body_util::Full::new(Bytes::new()))),
        peer,
        state,
    )
    .await
    .unwrap();
    let accepted = response
        .extensions()
        .get::<super::tunnel::H3Accepted>()
        .cloned();
    let (mut send, mut receive) = stream.split();
    let Some(settings) = accepted else {
        let result = deliver(response, &mut send).await;
        receive.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        return result;
    };
    let recv_in_flight = std::sync::atomic::AtomicBool::new(false);
    let transfer = async {
        let (parts, _) = response.into_parts();
        tokio::time::timeout(
            settings.write,
            send.send_response(http::Response::from_parts(parts, ())),
        )
        .await??;
        let (client, bridge) = tokio::io::duplex(65536);
        ready
            .send(client)
            .map_err(|_| anyhow::anyhow!("HTTP/3 tunnel cancelled before acceptance"))?;
        let (mut reader, mut writer) = tokio::io::split(bridge);
        let activity = Arc::new(tokio::sync::Notify::new());
        let incoming_activity = activity.clone();
        let incoming = async {
            use tokio::io::AsyncWriteExt;
            loop {
                let mut idle = std::pin::pin!(tokio::time::sleep(settings.read));
                let mut recv_fut = std::pin::pin!(receive.recv_data());
                recv_in_flight.store(true, std::sync::atomic::Ordering::Relaxed);
                let next = loop {
                    tokio::select! {
                        res = &mut recv_fut => {
                            recv_in_flight.store(false, std::sync::atomic::Ordering::Relaxed);
                            break res?;
                        }
                        _ = incoming_activity.notified() => {
                            idle.as_mut().reset(tokio::time::Instant::now() + settings.read);
                        }
                        _ = &mut idle => anyhow::bail!("HTTP/3 tunnel idle timeout"),
                    }
                };
                let Some(mut data) = next else {
                    break;
                };
                incoming_activity.notify_one();
                while data.has_remaining() {
                    let bytes = data.chunk();
                    tokio::time::timeout(settings.read, writer.write_all(bytes)).await??;
                    let n = bytes.len();
                    data.advance(n);
                }
            }
            writer.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };
        let outgoing_activity = activity;
        let outgoing = async {
            use tokio::io::AsyncReadExt;
            let mut buffer = vec![0; 16384];
            loop {
                let n = reader.read(&mut buffer).await?;
                if n == 0 {
                    break;
                }
                outgoing_activity.notify_one();
                tokio::time::timeout(
                    settings.write,
                    send.send_data(Bytes::copy_from_slice(&buffer[..n])),
                )
                .await??;
            }
            // Duplex shutdown wakes the reader before poll_shutdown returns on
            // another worker. Wait for its outcome: dropping a failed bridge
            // also produces EOF, but only an orderly half-close permits QUIC FIN.
            shutdown_complete
                .await
                .map_err(|_| anyhow::anyhow!("HTTP/3 tunnel transport failed"))?;
            tokio::time::timeout(settings.write, send.finish()).await??;
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(incoming, outgoing)?;
        Ok::<_, anyhow::Error>(())
    };
    let result = tokio::select! {
        biased;
        // The guarded tunnel owns this receiver through final delivery. Its
        // cancellation must interrupt QUIC writes, not just close the duplex.
        _ = delivered.closed() => Err(anyhow::anyhow!("HTTP/3 tunnel cancelled")),
        result = transfer => result,
    };
    if result.is_err() {
        send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        // h3-quinn moves its inner RecvStream into an internal read future while
        // `recv_data()` is pending; calling `stop_sending()` after dropping a
        // pending `recv_data()` panics with `Option::unwrap()`. Dropping `receive`
        // still sends QUIC STOP_SENDING cleanly via `quinn::RecvStream::drop`.
        if !recv_in_flight.load(std::sync::atomic::Ordering::Relaxed) {
            receive.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
    let _ = delivered.send(result.is_ok());
    result?;
    Ok(())
}

#[tokio::test]
async fn queued_hints_precede_a_final_response_ready_in_the_same_poll() -> Result<()> {
    let (sender, mut hints) = hyper::ext::SendInformational::channel();
    let response = async {
        for status in [102, 103] {
            sender
                .try_send(http::Response::builder().status(status).body(()).unwrap())
                .unwrap();
        }
        200
    };
    let mut statuses = Vec::new();
    tokio::pin!(response);
    let mut completed = None;
    while let Some(hint) = tokio::time::timeout(
        Duration::from_secs(1),
        next_hint(response.as_mut(), &mut hints, &mut completed),
    )
    .await?
    {
        statuses.push(hint.status().as_u16());
    }
    statuses.push(completed.unwrap());
    assert_eq!(statuses, [102, 103, 200]);
    Ok(())
}

#[test]
fn h3_listener_distributes_connections_round_robin_across_workers() -> Result<()> {
    let config = model::Listener {
        address: "127.0.0.1:0".parse()?,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let snapshot = model::RuntimeSnapshot::empty(vec![config.clone()]);
    let shared = Shared::for_test(snapshot);
    let mut limits = super::admission::test_limits();
    limits.threads = 4;
    let listener = Listener::bind(shared, &config, &limits)?;
    let sequence: Vec<usize> = (0..8)
        .map(|_| listener.next_worker_listener().worker)
        .collect();
    assert_eq!(sequence, [0, 1, 2, 3, 0, 1, 2, 3]);
    Ok(())
}

#[tokio::test]
async fn h3_control_stream_handles_many_priority_update_and_interleaved_grease_and_idle_expires()
-> Result<()> {
    use rustls::pki_types::CertificateDer;

    fn encode_varint(v: u64, out: &mut Vec<u8>) {
        if v < (1 << 6) {
            out.push(v as u8);
        } else if v < (1 << 14) {
            out.extend_from_slice(&(0x4000u16 | v as u16).to_be_bytes());
        } else if v < (1 << 30) {
            out.extend_from_slice(&(0x8000_0000u32 | v as u32).to_be_bytes());
        } else {
            out.extend_from_slice(&(0xc000_0000_0000_0000u64 | v).to_be_bytes());
        }
    }

    let (cert, _, model_cert) =
        crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert.to_der()?))?;

    let addr: std::net::SocketAddr = "127.0.0.1:18399".parse()?;
    let listener_cfg = model::Listener {
        address: addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let settings = model::Settings {
        http3: true,
        keepalive: Duration::from_millis(250),
        client_header_timeout: Duration::from_millis(250),
        ..Default::default()
    };
    let route = Arc::new(model::Route {
        id: "h3-ok".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: model::PathMatch::NginxPrefix("/".into()),
        action: model::Action::Return {
            status: 200,
            text: "h3-pong".into(),
        },
        settings,
        script: None,
        plugin_config: None,
        allowed_backends: Default::default(),
    });
    let mut snapshot = model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snapshot.certificates.push(model::TlsHost {
        listener: addr,
        name: "localhost".into(),
        ingress: false,
        default: true,
        certificate: Some(Arc::new(model_cert)),
        client_auth: crate::security::mtls::Policy::default(),
    });
    snapshot.hosts.push(model::VirtualHost {
        listener: addr,
        names: vec!["localhost".into()],
        default: true,
        ingress: false,
        rewrites: vec![],
        routes: vec![route],
    });
    snapshot.reindex();
    let server_cfg = super::h3_tls::config(
        snapshot.tls_names(addr).unwrap().clone(),
        &listener_cfg,
        Duration::from_secs(10),
        None,
    )?;
    let shared = Shared::for_test(snapshot);
    let req_listener = Arc::new(RequestListener {
        worker: 0,
        shared: shared.clone(),
        worker_shared: Arc::new(super::WorkerShared { shared }),
        address: addr,
        socket: Arc::new(Mutex::new(None)),
        drain_timeout: Duration::from_secs(1),
        config: listener_cfg,
    });

    let server_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
    let bound = server_ep.local_addr()?;

    let provider = crate::tls_policy::TlsPolicy::default().rustls_provider()?;
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cli = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli)?;
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cli)));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let headers = Arc::new(tokio::sync::Semaphore::new(64));
        for _ in 0..3 {
            let Some(incoming) = server_ep.accept().await else {
                break;
            };
            let conn = incoming.await.unwrap();
            let listener = req_listener.clone();
            let headers = headers.clone();
            let rx = stop_rx.clone();
            tokio::spawn(async move {
                let lease = listener
                    .shared
                    .hyper_admission
                    .acquire(bound, conn.remote_address().ip())
                    .unwrap();
                let _ = serve(
                    conn,
                    listener,
                    headers,
                    Duration::from_millis(300),
                    rx,
                    lease,
                )
                .await;
            });
        }
    });

    // Connection 1: 100 PRIORITY_UPDATE_REQUEST + 50 interleaved (GREASE, PRIORITY_UPDATE_PUSH)
    // frames must NOT trigger the unknown-frame DoS kill, request must succeed, and 0-stream idle
    // connection must expire cleanly at keepalive (~250ms) despite QUIC keep_alive_interval.
    let conn = client_ep.connect(bound, "localhost")?.await?;
    let mut ctrl = conn.open_uni().await?;
    let mut ctrl_bytes = Vec::new();
    encode_varint(0x00, &mut ctrl_bytes); // Control stream type
    encode_varint(0x04, &mut ctrl_bytes); // SETTINGS
    encode_varint(0, &mut ctrl_bytes);
    for i in 0..100u64 {
        encode_varint(0x0f0700, &mut ctrl_bytes); // PRIORITY_UPDATE (request)
        let mut payload = Vec::new();
        encode_varint(i * 4, &mut payload);
        payload.extend_from_slice(b"u=3, i");
        encode_varint(payload.len() as u64, &mut ctrl_bytes);
        ctrl_bytes.extend_from_slice(&payload);
    }
    for i in 0..50u64 {
        encode_varint(0x1f * i + 0x21, &mut ctrl_bytes); // GREASE unknown frame
        encode_varint(0, &mut ctrl_bytes);
        encode_varint(0x0f0701, &mut ctrl_bytes); // PRIORITY_UPDATE (push)
        let mut payload = Vec::new();
        encode_varint(i, &mut payload);
        encode_varint(payload.len() as u64, &mut ctrl_bytes);
        ctrl_bytes.extend_from_slice(&payload);
    }
    ctrl.write_all(&ctrl_bytes).await?;

    let (mut send, mut recv) = conn.open_bi().await?;
    let mut qpack = Vec::new();
    qpack.extend_from_slice(&[0x00, 0x00]); // QPACK required insert count = 0, delta base = 0
    qpack.push(0xd1); // :method: GET (static index 17)
    qpack.push(0xd7); // :scheme: https (static index 23)
    qpack.push(0xc1); // :path: / (static index 1)
    qpack.push(0x50); // :authority literal (static index 0, non-huffman)
    qpack.push(9); // "localhost".len()
    qpack.extend_from_slice(b"localhost");
    let mut req_frame = Vec::new();
    encode_varint(0x01, &mut req_frame); // HEADERS
    encode_varint(qpack.len() as u64, &mut req_frame);
    req_frame.extend_from_slice(&qpack);
    send.write_all(&req_frame).await?;
    send.finish()?;

    let resp_bytes = tokio::time::timeout(Duration::from_secs(3), recv.read_to_end(4096)).await??;
    assert!(
        resp_bytes.windows(7).any(|w| w == b"h3-pong"),
        "expected h3-pong response after 150 PRIORITY_UPDATE + 50 GREASE control frames, got {} bytes",
        resp_bytes.len()
    );

    assert!(
        tokio::time::timeout(Duration::from_secs(2), conn.closed())
            .await
            .is_ok(),
        "idle HTTP/3 connection with 0 active streams must expire cleanly"
    );
    drop(ctrl);

    // Connection 2: 65 CONSECUTIVE unknown/GREASE frames with no intervening known frame must
    // still be rejected with H3_FRAME_ERROR (0x0106) to prevent unknown-frame DoS.
    let conn2 = client_ep.connect(bound, "localhost")?.await?;
    let mut ctrl2 = conn2.open_uni().await?;
    let mut flood = Vec::new();
    encode_varint(0x00, &mut flood); // Control stream type
    encode_varint(0x04, &mut flood); // SETTINGS
    encode_varint(0, &mut flood);
    for i in 0..65u64 {
        encode_varint(0x1f * i + 0x21, &mut flood); // Consecutive GREASE frames
        encode_varint(0, &mut flood);
    }
    ctrl2.write_all(&flood).await?;
    let close_err = tokio::time::timeout(Duration::from_secs(2), conn2.closed()).await?;
    match close_err {
        quinn::ConnectionError::ApplicationClosed(app) => {
            assert_eq!(
                app.error_code,
                0x0106u32.into(),
                "expected H3_FRAME_ERROR (0x0106) for 65 consecutive unknown frames"
            );
        }
        other => panic!("expected ApplicationClosed(H3_FRAME_ERROR), got {other:?}"),
    }
    drop(ctrl2);

    // Connection 3 (Regression for Z3 CE-PROXY-8): a complete control frame whose declared
    // payload is too short for its inner varint (empty GOAWAY [0x07, 0x00]) must immediately
    // fail with H3_FRAME_ERROR (0x0106) instead of stalling FrameDecoder as Incomplete.
    let conn3 = client_ep.connect(bound, "localhost")?.await?;
    let mut ctrl3 = conn3.open_uni().await?;
    ctrl3.write_all(&[0x00, 0x04, 0x00, 0x07, 0x00]).await?;
    let close_err3 = tokio::time::timeout(Duration::from_millis(500), conn3.closed()).await?;
    match close_err3 {
        quinn::ConnectionError::ApplicationClosed(app) => {
            assert_eq!(
                app.error_code,
                0x0106u32.into(),
                "expected H3_FRAME_ERROR (0x0106) for empty GOAWAY frame"
            );
        }
        other => panic!("expected ApplicationClosed(H3_FRAME_ERROR), got {other:?}"),
    }
    drop(ctrl3);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), srv_task).await;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn h3_build_times_out_under_uni_stream_starvation_and_releases_handshake_slot()
-> anyhow::Result<()> {
    let (cert, key, _) = crate::certificates::test_self_signed("localhost", &["localhost"], &[], 7);
    let cert_der = rustls::pki_types::CertificateDer::from(cert.to_der()?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;
    let model_cert = model::Certificate::from_parts(cert, vec![], key);
    let addr: std::net::SocketAddr = "127.0.0.1:443".parse()?;
    let listener_cfg = model::Listener {
        address: addr,
        tls: true,
        http2: true,
        proxy_protocol: false,
        proxy_trusted: vec![],
        tls_policy: Default::default(),
    };
    let settings = model::Settings {
        http3: true,
        keepalive: Duration::from_millis(150),
        client_header_timeout: Duration::from_millis(150),
        ..Default::default()
    };
    let route = Arc::new(model::Route {
        id: "h3-starve".into(),
        metrics: Default::default(),
        namespace: None,
        tenant: None,
        rollout: None,
        matcher: model::PathMatch::NginxPrefix("/".into()),
        action: model::Action::Return {
            status: 200,
            text: "ok".into(),
        },
        settings,
        script: None,
        plugin_config: None,
        allowed_backends: Default::default(),
    });
    let mut snapshot = model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
    snapshot.certificates.push(model::TlsHost {
        listener: addr,
        name: "localhost".into(),
        ingress: false,
        default: true,
        certificate: Some(Arc::new(model_cert)),
        client_auth: crate::security::mtls::Policy::default(),
    });
    snapshot.hosts.push(model::VirtualHost {
        listener: addr,
        names: vec!["localhost".into()],
        default: true,
        ingress: false,
        rewrites: vec![],
        routes: vec![route],
    });
    snapshot.reindex();
    let server_cfg = super::h3_tls::config(
        snapshot.tls_names(addr).unwrap().clone(),
        &listener_cfg,
        Duration::from_secs(10),
        None,
    )?;
    let shared = Shared::for_test(snapshot);
    let req_listener = Arc::new(RequestListener {
        worker: 0,
        shared: shared.clone(),
        worker_shared: Arc::new(super::WorkerShared {
            shared: shared.clone(),
        }),
        address: addr,
        socket: Arc::new(Mutex::new(None)),
        drain_timeout: Duration::from_secs(1),
        config: listener_cfg,
    });
    let server_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
    let bound = server_ep.local_addr()?;

    // Client advertises 0 unidirectional streams so `h3::server::Builder::build().await` blocks
    // waiting to open the server's 3 H3 control/QPACK uni streams.
    let provider = crate::tls_policy::TlsPolicy::default().rustls_provider()?;
    let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cli.alpn_protocols = vec![b"h3".to_vec()];
    let quic_cli = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli)?;
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_uni_streams(0u32.into());
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_cli));
    client_cfg.transport_config(Arc::new(transport));
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
    client_ep.set_default_client_config(client_cfg);

    let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let srv_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let lease = req_listener
            .shared
            .hyper_admission
            .acquire(bound, conn.remote_address().ip())
            .unwrap();
        let headers = Arc::new(tokio::sync::Semaphore::new(64));
        serve(
            conn,
            req_listener,
            headers,
            Duration::from_millis(150),
            stop_rx,
            lease,
        )
        .await
    });

    let conn = client_ep.connect(bound, "localhost")?.await?;
    let res = tokio::time::timeout(Duration::from_secs(2), srv_task)
        .await
        .expect("starved h3::server::Builder::build() must time out instead of hanging")
        .unwrap();
    assert!(res.is_err(), "expected H3 build timeout error, got {res:?}");
    assert!(
        tokio::time::timeout(Duration::from_secs(1), conn.closed())
            .await
            .is_ok(),
        "peer connection must be closed on H3 build timeout"
    );
    assert_eq!(shared.telemetry.traffic.hyper_connections.get(), 0);
    assert_eq!(shared.telemetry.traffic.hyper_pending.get(), 0);
    Ok(())
}
