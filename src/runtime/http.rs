use super::{BackgroundService, ShutdownWatch};
use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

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
        })
    }
}

async fn serve(
    io: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let service = service_fn(move |request: Request<Incoming>| {
        let handler = handler.clone();
        async move {
            let (head, body) = request.into_parts();
            let response = handler.response(&mut Session { head, body }).await;
            Ok::<_, Infallible>(response.map(|body| Full::new(Bytes::from(body))))
        }
    });
    http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .serve_connection(TokioIo::new(io), service)
        .await?;
    Ok(())
}

const MAX_CONTROL_PER_IP: usize = 16;

struct PerIpPermit {
    ip: std::net::IpAddr,
    counts: Arc<Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
}
impl PerIpPermit {
    fn try_acquire(
        counts: &Arc<Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
        ip: std::net::IpAddr,
    ) -> Option<Self> {
        let mut guard = counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = guard.entry(ip).or_insert(0);
        if *count >= MAX_CONTROL_PER_IP {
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
        let permits = Arc::new(tokio::sync::Semaphore::new(128));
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
                    let Some(ip_permit) = PerIpPermit::try_acquire(&per_ip, peer.ip()) else { continue; };
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let handler = self.handler.clone();
                    let tls = self.tls.clone();
                    let telemetry = self.telemetry.clone();
                    connections.spawn(async move {
                        let _ip_permit = ip_permit;
                        let _permit = permit;
                        // Bound TLS, request headers, handler execution and response delivery.
                        let result = tokio::time::timeout(Duration::from_secs(30), async move {
                            if let Some((role, context, certificate)) = tls {
                                let mut ssl = openssl::ssl::Ssl::new(&context)?;
                                certificate.install(&mut ssl)?;
                                let stream = crate::proxy::hyper::tls::accept_ssl(ssl, stream, Duration::from_secs(5)).await?;
                                if let Some(telemetry) = &telemetry {
                                    telemetry.record_tls_handshake(
                                        role,
                                        "h1",
                                        crate::tls_policy::openssl_version_short(stream.ssl()),
                                        crate::tls_policy::openssl_negotiated_group(stream.ssl()),
                                    );
                                }
                                serve(crate::proxy::hyper::tls::Stream::Tls(Box::new(stream)), handler).await
                            } else { serve(stream, handler).await }
                        }).await;
                        if let Ok(Err(error)) = result { log::debug!("control HTTP: {error}"); }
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
