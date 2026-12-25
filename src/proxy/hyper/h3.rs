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
    sync::{Arc, Mutex},
    time::Duration,
};

pub(crate) struct Listener {
    listener: Arc<RequestListener>,
    socket: Mutex<Option<std::net::UdpSocket>>,
    headers: Arc<tokio::sync::Semaphore>,
}

#[derive(Clone, Copy)]
pub(super) struct ResponseDeadline(pub std::time::Instant);

impl Listener {
    pub(crate) fn bind(
        shared: Arc<Shared>,
        config: &model::Listener,
        limits: &Limits,
    ) -> Result<Self> {
        let socket = std::net::UdpSocket::bind(config.address)?;
        socket.set_nonblocking(true)?;
        let worker_shared = Arc::new(super::WorkerShared {
            shared: shared.clone(),
        });
        Ok(Self {
            listener: Arc::new(RequestListener {
                worker: 0,
                shared,
                worker_shared,
                address: config.address,
                socket: Arc::new(Mutex::new(None)),
                drain_timeout: Duration::from_secs(limits.shutdown_timeout_seconds),
                config: config.clone(),
            }),
            socket: Mutex::new(Some(socket)),
            headers: Arc::new(tokio::sync::Semaphore::new(limits.max_inflight)),
        })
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
        let snapshot = self.listener.shared.snapshot.load_full();
        let config = snapshot
            .hyper
            .as_ref()
            .and_then(|h| h.quic.get(&self.listener.address))
            .ok_or_else(|| anyhow::anyhow!("missing HTTP/3 config for {}", self.listener.address))?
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
                    let Ok(lease) = self.listener.shared.hyper_admission.acquire(self.listener.address, incoming.remote_address().ip()) else { incoming.refuse(); continue; };
                    let snapshot = self.listener.shared.snapshot.load_full();
                    let Some(config) = snapshot
                        .hyper
                        .as_ref()
                        .and_then(|h| h.quic.get(&self.listener.address))
                        .cloned()
                    else {
                        incoming.refuse();
                        continue;
                    };
                    let header_timeout = snapshot.header_timeout(self.listener.address);
                    drop(snapshot);
                    let connecting = match incoming.accept_with(Arc::new(config)) {
                        Ok(connecting) => connecting,
                        Err(error) => {
                            self.listener.shared.telemetry.traffic.hyper_handshake_errors.inc();
                            log::debug!("HTTP/3 handshake: {error}");
                            continue;
                        }
                    };
                    let listener = self.listener.clone();
                    let headers = self.headers.clone();
                    let stop = shutdown.clone();
                    tasks.spawn(async move {
                        let _lease = lease.clone();
                        match tokio::time::timeout(Duration::from_secs(10), connecting).await {
                            Ok(Ok(connection)) => {
                                lease.established();
                                if let Err(error) = serve(connection, listener, headers, header_timeout, stop).await { log::debug!("HTTP/3 connection: {error:#}"); }
                            }
                            _ => { listener.shared.telemetry.traffic.hyper_handshake_errors.inc(); }
                        }
                    });
                }
            }
        }
        let drained = tokio::time::timeout(self.listener.drain_timeout, async {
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
) -> Result<()> {
    let peer = connection.remote_address();
    let hello = connection
        .handshake_data()
        .and_then(|data| data.downcast::<super::h3_tls::HandshakeData>().ok())
        .ok_or_else(|| anyhow::anyhow!("HTTP/3 TLS handshake metadata missing"))?;
    let snapshot = listener.shared.snapshot.load_full();
    // A resumed TLS handshake can skip certificate resolution. Apply expiry,
    // withdrawal, and mTLS checks before accepting application streams in that case too.
    let tls_host =
        snapshot.indexed_tls_host(listener.address, hello.server_name.as_deref().unwrap_or(""));
    let certificate = tls_host.and_then(|host| host.certificate.as_ref());
    if certificate.is_none_or(|cert| cert.valid_time().is_err()) {
        connection.close(0u32.into(), b"TLS certificate unavailable");
        anyhow::bail!("HTTP/3 certificate expired or withdrawn");
    }
    let mut state = Connection::default();
    state.tls = true;
    state.sni = Some(
        crate::certificates::normalize_sni(hello.server_name.as_deref().unwrap_or("")).into_owned(),
    );
    state.tls_protocol = Some("TLSv1.3");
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
    drop(snapshot);
    let state = Arc::new(state);
    let mut server = h3::server::builder()
        .max_field_section_size(65536)
        .enable_extended_connect(true)
        .build(h3_quinn::Connection::new(connection.clone()))
        .await?;
    // Per-connection cap on concurrent header resolutions prevents one malicious QUIC
    // connection from exhausting the global `headers` semaphore and closing innocent peers.
    let conn_headers = Arc::new(tokio::sync::Semaphore::new(32));
    let mut streams = tokio::task::JoinSet::new();
    let mut draining = false;
    loop {
        tokio::select! {
            _ = shutdown.changed(), if !draining => { server.shutdown(0).await?; draining = true; }
            Some(result) = streams.join_next(), if !streams.is_empty() => { if let Err(error) = result { log::error!("HTTP/3 request task: {error}"); } },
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
    let mut expected: Option<u64> = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        let s = value
            .to_str()
            .map_err(|_| anyhow::anyhow!("invalid HTTP/3 Content-Length"))?;
        anyhow::ensure!(
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()),
            "invalid HTTP/3 Content-Length"
        );
        let parsed = s
            .parse::<u64>()
            .map_err(|_| anyhow::anyhow!("invalid HTTP/3 Content-Length"))?;
        if let Some(prev) = expected {
            anyhow::ensure!(
                prev == parsed,
                "conflicting duplicate HTTP/3 Content-Length headers"
            );
        } else {
            expected = Some(parsed);
        }
    }
    Ok(expected)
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
