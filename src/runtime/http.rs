use super::{BackgroundService, ShutdownWatch};
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{
    Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const DEFAULT_MAX_CONTROL_PER_IP: usize = 64;
const DEFAULT_MAX_CONTROL_TOTAL: usize = 256;
const DEFAULT_CONTROL_IDLE_SECS: u64 = 60;
const DEFAULT_CONTROL_REQUEST_SECS: u64 = 30;

fn control_max_per_ip() -> usize {
    super::env_parse_clamped(
        "RGNIX_CONTROL_MAX_PER_IP",
        DEFAULT_MAX_CONTROL_PER_IP,
        1,
        4096,
    )
}

fn control_idle_timeout() -> Duration {
    Duration::from_secs(super::env_parse_clamped(
        "RGNIX_CONTROL_IDLE_TIMEOUT_SECS",
        DEFAULT_CONTROL_IDLE_SECS,
        5,
        3600,
    ))
}

pub(crate) fn control_request_timeout() -> Duration {
    Duration::from_secs(super::env_parse_clamped(
        "RGNIX_CONTROL_REQUEST_TIMEOUT_SECS",
        DEFAULT_CONTROL_REQUEST_SECS,
        1,
        300,
    ))
}

struct InflightGuard {
    inflight: Arc<AtomicUsize>,
    last_active_ms: Arc<AtomicU64>,
    origin: Instant,
}
impl InflightGuard {
    fn enter(inflight: Arc<AtomicUsize>, last_active_ms: Arc<AtomicU64>, origin: Instant) -> Self {
        inflight.fetch_add(1, Ordering::AcqRel);
        last_active_ms.store(origin.elapsed().as_millis() as u64, Ordering::Release);
        Self {
            inflight,
            last_active_ms,
            origin,
        }
    }
}
impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.last_active_ms
            .store(self.origin.elapsed().as_millis() as u64, Ordering::Release);
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct Session {
    head: http::request::Parts,
    body: Incoming,
}
impl Session {
    #[cfg(test)]
    pub(crate) fn from_request(request: Request<Incoming>) -> Self {
        let (head, body) = request.into_parts();
        Self { head, body }
    }
    pub fn req_header(&self) -> &http::request::Parts {
        &self.head
    }
    pub async fn read_request_body(&mut self) -> Result<Option<Bytes>> {
        while let Some(frame) = self.body.frame().await {
            if let Ok(data) = frame?.into_data() {
                return Ok(Some(data));
            }
        }
        Ok(None)
    }
}

#[async_trait]
pub(crate) trait Handler: Send + Sync {
    async fn response(&self, session: &mut Session) -> Response<Vec<u8>>;
}

pub(crate) struct Listener {
    socket: Mutex<Option<std::net::TcpListener>>,
    handler: Arc<dyn Handler>,
    telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    tls: Option<(
        &'static str,
        openssl::ssl::SslContext,
        crate::admission::tls::ReloadingCertificate,
    )>,
    max_per_ip: usize,
    max_connections: usize,
    idle_timeout: Duration,
    request_timeout: Duration,
}
impl Listener {
    pub fn bind(
        address: SocketAddr,
        handler: impl Handler + 'static,
        certificate: Option<(&'static str, crate::admission::tls::ReloadingCertificate)>,
        telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    ) -> Result<Self> {
        Self::bind_with_client_ca(address, handler, certificate, None, telemetry)
    }

    pub fn bind_with_client_ca(
        address: SocketAddr,
        handler: impl Handler + 'static,
        certificate: Option<(&'static str, crate::admission::tls::ReloadingCertificate)>,
        client_ca: Option<&std::path::Path>,
        telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    ) -> Result<Self> {
        let max_per_ip = control_max_per_ip();
        let max_connections = max_per_ip.saturating_mul(4).max(DEFAULT_MAX_CONTROL_TOTAL);
        Self::bind_with_limits(
            address,
            handler,
            certificate,
            client_ca,
            telemetry,
            max_per_ip,
            max_connections,
            control_idle_timeout(),
            control_request_timeout(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_with_limits(
        address: SocketAddr,
        handler: impl Handler + 'static,
        certificate: Option<(&'static str, crate::admission::tls::ReloadingCertificate)>,
        client_ca: Option<&std::path::Path>,
        telemetry: Option<Arc<crate::telemetry::Telemetry>>,
        max_per_ip: usize,
        max_connections: usize,
        idle_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self> {
        let socket = std::net::TcpListener::bind(address)?;
        socket.set_nonblocking(true)?;
        let tls = if let Some((role, certificate)) = certificate {
            let mut builder =
                openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls())?;
            builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
            crate::tls_policy::TlsPolicy::default().apply_openssl(
                &mut builder,
                false,
                crate::tls_policy::CryptoCapabilities::detect(),
            )?;
            let alpn_protos: &'static [u8] = if role == "admission" {
                // Kubernetes admission webhooks run behind a ClusterIP Service:
                // advertising h2 would pin kube-apiserver to one conntrack-bound
                // pod connection, defeating endpoint removal and TLS rotation.
                b"\x08http/1.1"
            } else {
                b"\x02h2\x08http/1.1"
            };
            builder.set_alpn_select_callback(move |_, offered| {
                openssl::ssl::select_next_proto(alpn_protos, offered)
                    .ok_or(openssl::ssl::AlpnError::NOACK)
            });
            if let Some(ca_path) = client_ca {
                let bytes = crate::controls::read_bounded(ca_path, 4 * 1024 * 1024)?;
                let certs = openssl::x509::X509::stack_from_pem(&bytes)?;
                anyhow::ensure!(
                    !certs.is_empty(),
                    "admission client CA bundle contains no certificates"
                );
                let mut store = openssl::x509::store::X509StoreBuilder::new()?;
                for cert in certs {
                    store.add_cert(cert)?;
                }
                builder.set_verify_cert_store(store.build())?;
                builder.set_verify(
                    openssl::ssl::SslVerifyMode::PEER
                        | openssl::ssl::SslVerifyMode::FAIL_IF_NO_PEER_CERT,
                );
            }
            // Each new SSL installs the current certificate. Resumption must not
            // authenticate a withdrawn identity through this shared context.
            builder.set_options(openssl::ssl::SslOptions::NO_TICKET);
            builder.set_num_tickets(0)?;
            builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::OFF);
            Some((role, builder.build().into_context(), certificate))
        } else {
            None
        };
        Ok(Self {
            socket: Mutex::new(Some(socket)),
            handler: Arc::new(handler),
            telemetry,
            tls,
            max_per_ip: max_per_ip.max(1),
            max_connections: max_connections.max(1),
            idle_timeout,
            request_timeout,
        })
    }
}

async fn serve(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    handler: Arc<dyn Handler>,
    mut shutdown: ShutdownWatch,
    idle_timeout: Duration,
    request_timeout: Duration,
    persistent: bool,
) -> Result<()> {
    let origin = Instant::now();
    let inflight = Arc::new(AtomicUsize::new(0));
    let last_active_ms = Arc::new(AtomicU64::new(0));
    let svc_inflight = inflight.clone();
    let svc_last = last_active_ms.clone();
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = handler.clone();
        let inflight = svc_inflight.clone();
        let last = svc_last.clone();
        async move {
            // RAII guard ensures HTTP/2 RST_STREAM cancellations never leak `inflight`.
            let _guard = InflightGuard::enter(inflight, last, origin);
            let (head, body) = request.into_parts();
            let response = match tokio::time::timeout(
                request_timeout,
                handler.response(&mut Session { head, body }),
            )
            .await
            {
                Ok(resp) => resp,
                Err(_) => Response::builder()
                    .status(StatusCode::GATEWAY_TIMEOUT)
                    .header("Content-Type", "text/plain")
                    .body(b"control request timed out\n".to_vec())
                    .expect("static 504 response"),
            };
            Ok::<_, Infallible>(response.map(|body| Full::new(Bytes::from(body))))
        }
    });
    if !persistent {
        let conn = http1::Builder::new()
            .keep_alive(false)
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(5))
            .serve_connection(TokioIo::new(io), service);
        tokio::pin!(conn);
        let write_grace = idle_timeout.clamp(Duration::from_millis(50), Duration::from_secs(15));
        let conn_deadline = tokio::time::sleep(request_timeout.saturating_add(write_grace));
        tokio::pin!(conn_deadline);
        tokio::select! {
            res = conn.as_mut() => return res.map_err(|e| anyhow::anyhow!("{e}")),
            _ = shutdown.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(3), conn.as_mut()).await;
                return Ok(());
            }
            _ = &mut conn_deadline => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                return Err(anyhow::anyhow!("non-persistent control connection timed out"));
            }
        }
    }
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .keep_alive(true)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5));
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(10))
        .max_concurrent_streams(64);
    let conn = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    let tick_period = (idle_timeout / 4).clamp(Duration::from_millis(25), Duration::from_secs(5));
    let mut idle_tick = tokio::time::interval(tick_period);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    idle_tick.tick().await;
    loop {
        tokio::select! {
            res = conn.as_mut() => {
                return res.map_err(|e| anyhow::anyhow!("{e}"));
            }
            _ = shutdown.changed() => {
                conn.as_mut().graceful_shutdown();
                let _ = tokio::time::timeout(Duration::from_secs(3), conn.as_mut()).await;
                return Ok(());
            }
            _ = idle_tick.tick() => {
                let now_ms = origin.elapsed().as_millis() as u64;
                let idle_ms = now_ms.saturating_sub(last_active_ms.load(Ordering::Acquire));
                if inflight.load(Ordering::Acquire) == 0
                    && idle_ms >= idle_timeout.as_millis() as u64
                {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                    return Ok(());
                }
            }
        }
    }
}

async fn serve_overload(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    status: StatusCode,
    message: &'static str,
    persistent: bool,
) -> Result<()> {
    let served = Arc::new(tokio::sync::Notify::new());
    let notify = served.clone();
    let service = service_fn(move |_request: Request<Incoming>| {
        let notify = notify.clone();
        async move {
            let response = Response::builder()
                .status(status)
                .header("Content-Type", "text/plain")
                .header("Retry-After", "1")
                .body(Full::new(Bytes::from_static(message.as_bytes())))
                .expect("static overload response");
            notify.notify_one();
            Ok::<_, Infallible>(response)
        }
    });
    if !persistent {
        return http1::Builder::new()
            .keep_alive(false)
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(2))
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"));
    }
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(2));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(1);
    let conn = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => res.map_err(|e| anyhow::anyhow!("{e}")),
        _ = served.notified() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(1), conn.as_mut()).await;
            Ok(())
        }
    }
}

struct PerIpPermit {
    ip: std::net::IpAddr,
    counts: Arc<Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
}
impl PerIpPermit {
    fn try_acquire(
        counts: &Arc<Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
        limit: usize,
    ) -> Option<Self> {
        let mut guard = counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(ip).or_insert(0);
        if *count >= limit {
            return None;
        }
        *count += 1;
        Some(Self {
            ip,
            counts: counts.clone(),
        })
    }
}
impl Drop for PerIpPermit {
    fn drop(&mut self) {
        let mut guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = guard.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

pub(crate) struct ControlTlsAcceptor {
    context: openssl::ssl::SslContext,
    certificate: crate::admission::tls::ReloadingCertificate,
}

impl ControlTlsAcceptor {
    pub(crate) fn from_source(
        source: Arc<dyn crate::admission::tls::CertificateSource>,
        registry: &prometheus::Registry,
        kind: &'static str,
    ) -> Result<Self> {
        let certificate =
            crate::admission::tls::ReloadingCertificate::from_source(source, registry, kind)?;
        let mut builder =
            openssl::ssl::SslAcceptor::mozilla_intermediate_v5(openssl::ssl::SslMethod::tls())?;
        builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
        crate::tls_policy::TlsPolicy::default().apply_openssl(
            &mut builder,
            false,
            crate::tls_policy::CryptoCapabilities::detect(),
        )?;
        builder.set_alpn_select_callback(move |_, offered| {
            openssl::ssl::select_next_proto(b"\x08http/1.1", offered)
                .ok_or(openssl::ssl::AlpnError::NOACK)
        });
        builder.set_options(openssl::ssl::SslOptions::NO_TICKET);
        builder.set_num_tickets(0)?;
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::OFF);
        Ok(Self {
            context: builder.build().into_context(),
            certificate,
        })
    }

    pub(crate) fn reloader(&self) -> crate::admission::tls::ReloadingCertificate {
        self.certificate.clone()
    }

    pub(crate) async fn accept(
        &self,
        stream: tokio::net::TcpStream,
        timeout: Duration,
    ) -> Result<crate::proxy::hyper::tls::Stream> {
        let ssl = accept_control_tls(&self.context, &self.certificate, stream, timeout).await?;
        Ok(crate::proxy::hyper::tls::Stream::Tls(Box::new(ssl)))
    }
}

async fn accept_control_tls(
    context: &openssl::ssl::SslContext,
    certificate: &crate::admission::tls::ReloadingCertificate,
    stream: tokio::net::TcpStream,
    timeout: Duration,
) -> Result<crate::proxy::hyper::tls::SslStream> {
    let mut ssl = openssl::ssl::Ssl::new(context)?;
    certificate.install(&mut ssl)?;
    crate::proxy::hyper::tls::accept_ssl(ssl, stream, timeout).await
}

#[async_trait]
impl BackgroundService for Listener {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let Some(socket) = self.socket.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            let _ = shutdown.changed().await;
            return;
        };
        let socket = tokio::net::TcpListener::from_std(socket).expect("validated control socket");
        let permits = Arc::new(tokio::sync::Semaphore::new(self.max_connections));
        let reject_permits = Arc::new(tokio::sync::Semaphore::new(64));
        let per_ip = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = connections.join_next(), if !connections.is_empty() => {},
                accepted = socket.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(connection) => connection,
                        Err(error) => {
                            log::debug!("control accept: {error}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let ip_permit = PerIpPermit::try_acquire(&per_ip, peer.ip(), self.max_per_ip);
                    let ip_ok = ip_permit.is_some();
                    let global_permit = if ip_ok {
                        permits.clone().try_acquire_owned().ok()
                    } else {
                        None
                    };
                    let (Some(ip_permit), Some(permit)) = (ip_permit, global_permit) else {
                        let (status, message) = if !ip_ok {
                            (
                                StatusCode::TOO_MANY_REQUESTS,
                                "control per-IP connection limit exceeded\n",
                            )
                        } else {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                "control connection limit exceeded\n",
                            )
                        };
                        if let Ok(rpermit) = reject_permits.clone().try_acquire_owned() {
                            let tls = self.tls.clone();
                            connections.spawn(async move {
                                let _rpermit = rpermit;
                                let _ = tokio::time::timeout(Duration::from_secs(2), async move {
                                    if let Some((role, context, certificate)) = tls {
                                        let stream = accept_control_tls(
                                            &context,
                                            &certificate,
                                            stream,
                                            Duration::from_secs(2),
                                        )
                                        .await?;
                                        serve_overload(
                                            crate::proxy::hyper::tls::Stream::Tls(Box::new(stream)),
                                            status,
                                            message,
                                            role != "admission",
                                        )
                                        .await
                                    } else {
                                        serve_overload(stream, status, message, true).await
                                    }
                                })
                                .await;
                            });
                        }
                        continue;
                    };
                    let handler = self.handler.clone();
                    let tls = self.tls.clone();
                    let telemetry = self.telemetry.clone();
                    let conn_shutdown = shutdown.clone();
                    let idle_timeout = self.idle_timeout;
                    let request_timeout = self.request_timeout;
                    connections.spawn(async move {
                        let _ip_permit = ip_permit;
                        let _permit = permit;
                        let result = async move {
                            if let Some((role, context, certificate)) = tls {
                                let stream = accept_control_tls(
                                    &context,
                                    &certificate,
                                    stream,
                                    crate::proxy::hyper::tls_handshake_timeout(),
                                )
                                .await?;
                                let alpn = if stream.ssl().selected_alpn_protocol() == Some(b"h2") {
                                    "h2"
                                } else {
                                    "h1"
                                };
                                if let Some(telemetry) = &telemetry {
                                    telemetry.record_tls_handshake(
                                        role,
                                        alpn,
                                        crate::tls_policy::openssl_version_short(stream.ssl()),
                                        crate::tls_policy::openssl_negotiated_group(stream.ssl()),
                                    );
                                }
                                serve(
                                    crate::proxy::hyper::tls::Stream::Tls(Box::new(stream)),
                                    handler,
                                    conn_shutdown,
                                    idle_timeout,
                                    request_timeout,
                                    role != "admission",
                                )
                                .await
                            } else {
                                serve(
                                    stream,
                                    handler,
                                    conn_shutdown,
                                    idle_timeout,
                                    request_timeout,
                                    true,
                                )
                                .await
                            }
                        }
                        .await;
                        if let Err(error) = result {
                            log::debug!("control HTTP: {error}");
                        }
                    });
                }
            }
        }
        // Control requests are bounded; finish them while business listeners drain.
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while connections.join_next().await.is_some() {}
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct OkHandler;
    #[async_trait]
    impl Handler for OkHandler {
        async fn response(&self, session: &mut Session) -> Response<Vec<u8>> {
            Response::builder()
                .status(200)
                .header("Content-Type", "text/plain")
                .body(session.req_header().uri.path().as_bytes().to_vec())
                .unwrap()
        }
    }

    fn spawn_test_server(
        handler: impl Handler + 'static,
        max_per_ip: usize,
        max_conns: usize,
        idle_timeout: Duration,
    ) -> (
        SocketAddr,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = Listener::bind_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            handler,
            None,
            None,
            None,
            max_per_ip,
            max_conns,
            idle_timeout,
            Duration::from_secs(5),
        )
        .unwrap();
        let addr = listener
            .socket
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .local_addr()
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(async move { listener.start(stop_rx).await });
        (addr, stop_tx, server)
    }

    async fn raw_http_request(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn control_listener_supports_http1_keepalive_http2_and_returns_429_503_on_overload() {
        let (addr, stop_tx, server) = spawn_test_server(OkHandler, 1, 2, Duration::from_secs(60));

        // 1. HTTP/1.1 keep-alive: two sequential requests on a single TCP stream.
        let mut conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        let n1 = conn.read(&mut buf).await.unwrap();
        let r1 = String::from_utf8_lossy(&buf[..n1]);
        assert!(r1.starts_with("HTTP/1.1 200 OK"), "first response: {r1}");
        assert!(r1.contains("/first"));

        // While conn #1 is held open (occupying the per-IP cap of 1), a second connection
        // from the same IP must receive HTTP 429 Too Many Requests instead of silent EOF/reset!
        let r429 =
            raw_http_request(addr, b"GET /overflow HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            r429.starts_with("HTTP/1.1 429 Too Many Requests"),
            "expected HTTP 429 instead of silent drop, got: {r429:?}"
        );
        assert!(r429.to_ascii_lowercase().contains("retry-after: 1"));

        // Second request on the kept-alive first connection succeeds!
        conn.write_all(b"GET /second HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf2 = Vec::new();
        conn.read_to_end(&mut buf2).await.unwrap();
        let r2 = String::from_utf8_lossy(&buf2);
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "second response: {r2}");
        assert!(r2.contains("/second"));
        drop(conn);
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 2. HTTP/2 prior-knowledge multiplexed requests on one TCP connection.
        let h2_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(h2_stream))
                .await
                .unwrap();
        let h2_driver = tokio::spawn(async move {
            let _ = h2_conn.await;
        });
        let req_a = Request::builder()
            .uri("http://localhost/h2-a")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let req_b = Request::builder()
            .uri("http://localhost/h2-b")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let (res_a, res_b) = tokio::join!(sender.send_request(req_a), sender.send_request(req_b));
        let (res_a, res_b) = (res_a.unwrap(), res_b.unwrap());
        assert_eq!(res_a.status(), StatusCode::OK);
        assert_eq!(res_b.status(), StatusCode::OK);
        assert_eq!(
            res_a.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"/h2-a")
        );
        assert_eq!(
            res_b.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"/h2-b")
        );
        drop(sender);
        let _ = h2_driver.await;

        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn control_listener_returns_503_when_global_limit_exhausted() {
        let (addr, stop_tx, server) = spawn_test_server(OkHandler, 4, 1, Duration::from_secs(60));

        let mut first = tokio::net::TcpStream::connect(addr).await.unwrap();
        first
            .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = first.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));

        let r503 = raw_http_request(
            addr,
            b"GET /global-overflow HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            r503.starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected HTTP 503 on global limit exhaustion, got: {r503:?}"
        );

        drop(first);
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http2_cancelled_stream_does_not_leak_inflight_or_disable_idle_timeout() {
        struct SlowHandler(Arc<tokio::sync::Notify>);
        #[async_trait]
        impl Handler for SlowHandler {
            async fn response(&self, _session: &mut Session) -> Response<Vec<u8>> {
                self.0.notify_one();
                tokio::time::sleep(Duration::from_secs(10)).await;
                Response::builder().status(200).body(vec![]).unwrap()
            }
        }
        let entered = Arc::new(tokio::sync::Notify::new());
        let (addr, stop_tx, server) = spawn_test_server(
            SlowHandler(entered.clone()),
            4,
            8,
            Duration::from_millis(120),
        );
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, h2_conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        let h2_driver = tokio::spawn(h2_conn);
        let req = Request::builder()
            .uri("http://localhost/cancel-me")
            .body(Full::new(Bytes::new()))
            .unwrap();
        // Start an HTTP/2 stream, wait for handler entry, then drop the response future to send RST_STREAM.
        {
            let pending = sender.send_request(req);
            tokio::pin!(pending);
            tokio::select! {
                _ = entered.notified() => {}
                _ = &mut pending => panic!("slow handler should still be running"),
            }
        }
        // Keeping `sender` open, the server must still close the idle H2 connection via idle_timeout!
        tokio::time::timeout(Duration::from_secs(3), h2_driver)
            .await
            .expect("H2 connection hung forever after RST_STREAM (inflight counter leaked!)")
            .unwrap()
            .ok();
        drop(sender);
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn admission_tls_listener_disables_h2_and_keepalive_while_admin_tls_retains_both() {
        use std::io::{Read, Write};

        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 7);
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let registry = prometheus::Registry::new();
        let admission_cert = crate::admission::tls::ReloadingCertificate::new_for(
            cert_path.clone(),
            key_path.clone(),
            &registry,
            "admission",
        )
        .unwrap();
        let admin_cert = crate::admission::tls::ReloadingCertificate::new_for(
            cert_path, key_path, &registry, "admin",
        )
        .unwrap();

        let spawn_tls = |role: &'static str, rc: crate::admission::tls::ReloadingCertificate| {
            let listener = Listener::bind_with_limits(
                "127.0.0.1:0".parse().unwrap(),
                OkHandler,
                Some((role, rc)),
                None,
                None,
                8,
                16,
                Duration::from_secs(60),
                Duration::from_secs(5),
            )
            .unwrap();
            let addr = listener
                .socket
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .local_addr()
                .unwrap();
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let server = tokio::spawn(async move { listener.start(stop_rx).await });
            (addr, stop_tx, server)
        };

        let (adm_addr, adm_stop, adm_server) = spawn_tls("admission", admission_cert);
        let (admin_addr, admin_stop, admin_server) = spawn_tls("admin", admin_cert);

        // 1. Admission TLS listener: refuses h2 ALPN (negotiates http/1.1) and closes after 1 response.
        tokio::task::spawn_blocking(move || {
            let mut connector =
                openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap();
            connector.set_verify(openssl::ssl::SslVerifyMode::NONE);
            connector.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
            let connector = connector.build();
            let tcp = std::net::TcpStream::connect(adm_addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut tls = connector.connect("localhost", tcp).unwrap();
            assert_eq!(
                tls.ssl().selected_alpn_protocol(),
                Some(&b"http/1.1"[..]),
                "admission webhook listener must not negotiate h2"
            );
            tls.write_all(b"GET /admission HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut resp = Vec::new();
            match tls.read_to_end(&mut resp) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Err(e) => panic!("admission listener did not close connection after response: {e}"),
            }
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 200 OK"),
                "unexpected admission response: {text:?}"
            );
            assert!(
                text.to_ascii_lowercase().contains("connection: close"),
                "admission listener must disable keep-alive: {text:?}"
            );
            assert!(text.ends_with("/admission"));
        })
        .await
        .unwrap();

        // 2. Admin TLS listener: negotiates h2 when offered, and preserves HTTP/1.1 keep-alive.
        tokio::task::spawn_blocking(move || {
            let mut h2_conn =
                openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap();
            h2_conn.set_verify(openssl::ssl::SslVerifyMode::NONE);
            h2_conn.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
            let tcp = std::net::TcpStream::connect(admin_addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let tls = h2_conn.build().connect("localhost", tcp).unwrap();
            assert_eq!(
                tls.ssl().selected_alpn_protocol(),
                Some(&b"h2"[..]),
                "admin TLS listener should retain h2 ALPN"
            );
            drop(tls);

            let mut h1_conn =
                openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls()).unwrap();
            h1_conn.set_verify(openssl::ssl::SslVerifyMode::NONE);
            h1_conn.set_alpn_protos(b"\x08http/1.1").unwrap();
            let tcp = std::net::TcpStream::connect(admin_addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut tls = h1_conn.build().connect("localhost", tcp).unwrap();
            assert_eq!(tls.ssl().selected_alpn_protocol(), Some(&b"http/1.1"[..]));
            tls.write_all(b"GET /admin-1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let mut buf = [0u8; 512];
            let n1 = tls.read(&mut buf).unwrap();
            let r1 = String::from_utf8_lossy(&buf[..n1]);
            assert!(r1.starts_with("HTTP/1.1 200 OK") && r1.contains("/admin-1"));

            tls.write_all(b"GET /admin-2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut r2_bytes = Vec::new();
            match tls.read_to_end(&mut r2_bytes) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
                Err(e) => panic!("admin listener did not close on Connection: close: {e}"),
            }
            let r2 = String::from_utf8_lossy(&r2_bytes);
            assert!(r2.starts_with("HTTP/1.1 200 OK") && r2.contains("/admin-2"));
        })
        .await
        .unwrap();

        let _ = adm_stop.send(true);
        let _ = admin_stop.send(true);
        adm_server.await.unwrap();
        admin_server.await.unwrap();
    }

    #[tokio::test]
    async fn non_persistent_control_connection_times_out_on_stalled_response_write() {
        struct LargeReply;
        #[async_trait]
        impl Handler for LargeReply {
            async fn response(&self, _session: &mut Session) -> Response<Vec<u8>> {
                Response::builder()
                    .status(StatusCode::OK)
                    .body(vec![b'x'; 8192])
                    .unwrap()
            }
        }
        // Tiny 64-byte duplex buffer so writing an 8 KiB response blocks until peer reads.
        let (mut client, server) = tokio::io::duplex(64);
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve(
            server,
            Arc::new(LargeReply),
            stop_rx,
            Duration::from_millis(80),
            Duration::from_millis(80),
            false,
        ));
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"GET /admission HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        // Peer intentionally never reads the response; non-persistent `serve` must time out.
        let res = tokio::time::timeout(Duration::from_secs(4), srv)
            .await
            .expect("stalled non-persistent control connection must not hang forever")
            .unwrap();
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        drop(client);
    }
}
