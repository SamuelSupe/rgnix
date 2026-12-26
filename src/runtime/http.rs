use super::{BackgroundService, ShutdownWatch};
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, service::service_fn};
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
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const CONTROL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn control_max_per_ip() -> usize {
    std::env::var("RGNIX_CONTROL_MAX_PER_IP")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map_or(DEFAULT_MAX_CONTROL_PER_IP, |v| v.clamp(1, 4096))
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
        )
    }

    fn bind_with_limits(
        address: SocketAddr,
        handler: impl Handler + 'static,
        certificate: Option<(&'static str, crate::admission::tls::ReloadingCertificate)>,
        client_ca: Option<&std::path::Path>,
        telemetry: Option<Arc<crate::telemetry::Telemetry>>,
        max_per_ip: usize,
        max_connections: usize,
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
            builder.set_alpn_select_callback(|_, offered| {
                openssl::ssl::select_next_proto(b"\x02h2\x08http/1.1", offered)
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
        })
    }
}

async fn serve(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    handler: Arc<dyn Handler>,
    mut shutdown: ShutdownWatch,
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
            inflight.fetch_add(1, Ordering::AcqRel);
            last.store(origin.elapsed().as_millis() as u64, Ordering::Release);
            let (head, body) = request.into_parts();
            let response = match tokio::time::timeout(
                CONTROL_REQUEST_TIMEOUT,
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
            last.store(origin.elapsed().as_millis() as u64, Ordering::Release);
            inflight.fetch_sub(1, Ordering::AcqRel);
            Ok::<_, Infallible>(response.map(|body| Full::new(Bytes::from(body))))
        }
    });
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
    let mut idle_tick = tokio::time::interval(Duration::from_secs(5));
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
                    && idle_ms >= CONTROL_IDLE_TIMEOUT.as_millis() as u64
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
                                    if let Some((_, context, certificate)) = tls {
                                        let mut ssl = openssl::ssl::Ssl::new(&context)?;
                                        certificate.install(&mut ssl)?;
                                        let stream = crate::proxy::hyper::tls::accept_ssl(
                                            ssl,
                                            stream,
                                            Duration::from_secs(2),
                                        )
                                        .await?;
                                        serve_overload(
                                            crate::proxy::hyper::tls::Stream::Tls(Box::new(stream)),
                                            status,
                                            message,
                                        )
                                        .await
                                    } else {
                                        serve_overload(stream, status, message).await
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
                    connections.spawn(async move {
                        let _ip_permit = ip_permit;
                        let _permit = permit;
                        let result = async move {
                            if let Some((role, context, certificate)) = tls {
                                let mut ssl = openssl::ssl::Ssl::new(&context)?;
                                certificate.install(&mut ssl)?;
                                let stream = crate::proxy::hyper::tls::accept_ssl(
                                    ssl,
                                    stream,
                                    Duration::from_secs(5),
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
                                )
                                .await
                            } else {
                                serve(stream, handler, conn_shutdown).await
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

    #[tokio::test]
    async fn control_listener_supports_http1_keepalive_http2_and_returns_429_503_on_overload() {
        let listener = Listener::bind_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            OkHandler,
            None,
            None,
            None,
            1,
            2,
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
        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second
            .write_all(b"GET /overflow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf429 = Vec::new();
        second.read_to_end(&mut buf429).await.unwrap();
        let r429 = String::from_utf8_lossy(&buf429);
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
        let res_a = res_a.unwrap();
        let res_b = res_b.unwrap();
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
        let listener = Listener::bind_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            OkHandler,
            None,
            None,
            None,
            4,
            1,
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

        let mut first = tokio::net::TcpStream::connect(addr).await.unwrap();
        first
            .write_all(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = first.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200 OK"));

        let mut second = tokio::net::TcpStream::connect(addr).await.unwrap();
        second
            .write_all(b"GET /global-overflow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf503 = Vec::new();
        second.read_to_end(&mut buf503).await.unwrap();
        let r503 = String::from_utf8_lossy(&buf503);
        assert!(
            r503.starts_with("HTTP/1.1 503 Service Unavailable"),
            "expected HTTP 503 on global limit exhaustion, got: {r503:?}"
        );

        drop(first);
        let _ = stop_tx.send(true);
        server.await.unwrap();
    }
}
