macro_rules! delegate_async_write {
    ($ty:ident, $field:ident) => {
        impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for $ty<T> {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.$field).poll_write(cx, buf)
            }
            fn poll_write_vectored(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[std::io::IoSlice<'_>],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.$field).poll_write_vectored(cx, buf)
            }
            fn is_write_vectored(&self) -> bool {
                self.$field.is_write_vectored()
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.$field).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.$field).poll_shutdown(cx)
            }
        }
    };
}
pub(super) use delegate_async_write;

pub(super) const DEFAULT_MAX_HEADER_BUFFER_BYTES: usize = 65536;
const MIN_MAX_HEADER_BUFFER_BYTES: usize = 8192;
const MAX_MAX_HEADER_BUFFER_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn tls_handshake_timeout() -> std::time::Duration {
    tls::handshake_timeout(std::time::Duration::from_secs(5))
}

pub(super) fn downstream_max_header_buf_size() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_MAX_HEADER_BUFFER_BYTES",
            DEFAULT_MAX_HEADER_BUFFER_BYTES,
            MIN_MAX_HEADER_BUFFER_BYTES,
            MAX_MAX_HEADER_BUFFER_BYTES,
        )
    })
}

pub(crate) fn upstream_max_header_buf_size(route_buffer_size: usize) -> usize {
    static BASE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_UPSTREAM_MAX_HEADER_BUFFER_BYTES",
            DEFAULT_MAX_HEADER_BUFFER_BYTES,
            MIN_MAX_HEADER_BUFFER_BYTES,
            MAX_MAX_HEADER_BUFFER_BYTES,
        )
    });
    base.max(route_buffer_size)
        .clamp(MIN_MAX_HEADER_BUFFER_BYTES, MAX_MAX_HEADER_BUFFER_BYTES)
}

pub(crate) fn listen_backlog() -> i32 {
    static BACKLOG: std::sync::OnceLock<i32> = std::sync::OnceLock::new();
    *BACKLOG.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_LISTEN_BACKLOG", 1024i32, 128, 65_535)
    })
}

fn proxy_protocol_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_millis(crate::runtime::env_parse_clamped(
            "RGNIX_PROXY_PROTOCOL_TIMEOUT_MS",
            2000u64,
            100,
            30_000,
        ))
    })
}

pub(super) fn h2_keepalive_interval() -> Option<Duration> {
    static INTERVAL: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    *INTERVAL.get_or_init(|| {
        let secs =
            crate::runtime::env_parse_clamped("RGNIX_H2_KEEPALIVE_INTERVAL_SECS", 30u64, 0, 600);
        (secs > 0).then(|| Duration::from_secs(secs))
    })
}

pub(super) fn h2_keepalive_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_H2_KEEPALIVE_TIMEOUT_SECS",
            15u64,
            1,
            300,
        ))
    })
}

pub(super) fn h2_max_concurrent_streams() -> u32 {
    static MAX: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_H2_MAX_CONCURRENT_STREAMS", 200u32, 1, 100_000)
    })
}

pub(super) fn h2_initial_stream_window() -> Option<u32> {
    static WIN: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *WIN.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<u32>(
            "RGNIX_H2_INITIAL_STREAM_WINDOW",
            64 * 1024,
            64 * 1024 * 1024,
        )
    })
}

pub(super) fn h2_initial_conn_window() -> Option<u32> {
    static WIN: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *WIN.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<u32>(
            "RGNIX_H2_INITIAL_CONN_WINDOW",
            64 * 1024,
            128 * 1024 * 1024,
        )
    })
}

pub(super) fn h2_adaptive_window() -> bool {
    static ADAPTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ADAPTIVE.get_or_init(|| {
        std::env::var("RGNIX_H2_ADAPTIVE_WINDOW")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
    })
}

pub(super) fn h2_max_frame_size() -> Option<u32> {
    static FRAME: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *FRAME.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<u32>("RGNIX_H2_MAX_FRAME_SIZE", 16_384, 16_777_215)
    })
}

pub(crate) fn upstream_h2_keepalive_interval() -> Option<Duration> {
    static INTERVAL: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    *INTERVAL.get_or_init(|| {
        let secs = crate::runtime::env_parse_clamped(
            "RGNIX_UPSTREAM_H2_KEEPALIVE_INTERVAL_SECS",
            0u64,
            0,
            600,
        );
        (secs > 0).then(|| Duration::from_secs(secs))
    })
}

pub(crate) fn upstream_h2_keepalive_timeout() -> Duration {
    static TIMEOUT: std::sync::OnceLock<Duration> = std::sync::OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_UPSTREAM_H2_KEEPALIVE_TIMEOUT_SECS",
            15u64,
            1,
            300,
        ))
    })
}

pub(crate) fn upstream_h2_keepalive_while_idle() -> bool {
    static IDLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *IDLE.get_or_init(|| {
        std::env::var("RGNIX_UPSTREAM_H2_KEEPALIVE_WHILE_IDLE")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
    })
}

pub(crate) mod admission;
pub(crate) mod body;
pub(crate) mod buffering;
pub(crate) mod cache;
pub(crate) mod h2_headers;
pub(crate) mod h2c;
#[cfg(feature = "http3")]
pub(crate) mod h3;
#[cfg(feature = "http3")]
pub(crate) mod h3_tls;
pub(crate) mod inline;
pub(crate) mod io;
pub(crate) mod plain;
pub(crate) mod prepared;
pub(crate) mod request;
pub(crate) mod responses;
pub(crate) mod retry;
pub(crate) mod tls;
pub(crate) mod tunnel;
pub(crate) mod upload;
pub(crate) mod upstream;
pub(crate) mod websocket;
pub(crate) use prepared::Prepared;

use crate::runtime::{BackgroundService, ShutdownWatch};
use crate::{
    model::*,
    runtime::{Limits, Shared},
};
use anyhow::{Result, ensure};
use async_trait::async_trait;
use hyper_util::client::legacy::Client;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

type ProxyClient = Client<upstream::Connector, body::RequestBody>;

/// Per-worker padded handle around `Arc<Shared>` so cloning/dropping it on every
/// request touches only this worker's private L1 cache line instead of bouncing
/// the global `Shared` strong refcount across CPU cores.
#[repr(align(128))]
pub(crate) struct WorkerShared {
    pub shared: Arc<Shared>,
}

#[derive(Clone)]
pub(crate) struct Listener {
    pub(crate) worker: usize,
    shared: Arc<Shared>,
    pub(crate) worker_shared: Arc<WorkerShared>,
    address: SocketAddr,
    socket: Arc<Mutex<Option<std::net::TcpListener>>>,
    drain_timeout: Duration,
    config: crate::model::Listener,
}

pub(crate) fn validate(snapshot: &RuntimeSnapshot) -> Result<()> {
    let caps = crate::tls_policy::CryptoCapabilities::detect();
    for listener in &snapshot.listeners {
        let enabled = snapshot
            .hosts
            .iter()
            .filter(|h| h.listener == listener.address)
            .flat_map(|h| &h.routes)
            .any(|r| r.settings.http3);
        ensure!(
            !enabled || cfg!(feature = "http3"),
            "HTTP/3 requires the http3 build feature"
        );
        ensure!(
            !enabled || (listener.tls && !listener.proxy_protocol && listener.address.port() != 0),
            "HTTP/3 requires TLS, a fixed UDP port, and no PROXY protocol"
        );
        listener.tls_policy.validate(enabled && listener.tls)?;
        if listener.tls {
            listener.tls_policy.openssl_groups(false, caps)?;
        }
    }
    for backend in snapshot.backends.values() {
        backend.profile.tls_policy.validate(false)?;
        if backend.tls {
            backend.profile.tls_policy.openssl_groups(true, caps)?;
            if backend.options.health.is_some() {
                backend.profile.tls_policy.rustls_client_kx_groups()?;
            }
        }
    }
    for host in &snapshot.hosts {
        const FRAMING_HEADERS: &[&str] = &[
            "connection",
            "upgrade",
            "content-length",
            "transfer-encoding",
            "trailer",
        ];
        for route in &host.routes {
            let s = &route.settings;
            s.upstream.tls_policy.validate(false)?;
            s.upstream.tls_policy.openssl_groups(true, caps)?;
            ensure!(
                !matches!(route.action, Action::Return { status, .. } if status < 200),
                "Hyper cannot use informational status as a final response: {}",
                route.id
            );
            ensure!(
                s.request_headers
                    .iter()
                    .all(|(k, _)| !FRAMING_HEADERS.contains(&k.to_ascii_lowercase().as_str())),
                "Hyper cannot override request framing headers: {}",
                route.id
            );
            ensure!(
                s.response_headers
                    .iter()
                    .all(|h| !FRAMING_HEADERS.contains(&h.name.to_ascii_lowercase().as_str())),
                "Hyper cannot override response framing headers: {}",
                route.id
            );
        }
    }
    Ok(())
}

impl Listener {
    #[cfg(test)]
    pub(crate) fn for_test(shared: Arc<Shared>, config: crate::model::Listener) -> Arc<Self> {
        let worker_shared = Arc::new(WorkerShared {
            shared: shared.clone(),
        });
        Arc::new(Self {
            worker: 0,
            shared,
            worker_shared,
            address: config.address,
            socket: Arc::new(Mutex::new(None)),
            drain_timeout: Duration::from_secs(5),
            config,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test_bound(
        shared: Arc<Shared>,
        config: crate::model::Listener,
        socket: std::net::TcpListener,
    ) -> Self {
        let worker_shared = Arc::new(WorkerShared {
            shared: shared.clone(),
        });
        Self {
            worker: 0,
            shared,
            worker_shared,
            address: config.address,
            socket: Arc::new(Mutex::new(Some(socket))),
            drain_timeout: Duration::from_secs(5),
            config,
        }
    }

    pub(crate) fn bind(
        shared: Arc<Shared>,
        config: &crate::model::Listener,
        limits: &Limits,
    ) -> Result<Vec<Self>> {
        let address = config.address;
        let mut listeners = Vec::with_capacity(limits.threads);
        #[cfg(target_os = "linux")]
        let mut bind_address = address;
        for worker in 0..limits.threads {
            #[cfg(target_os = "linux")]
            let socket = {
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(address),
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                socket.set_reuse_address(true)?;
                socket.set_reuse_port(worker > 0)?;
                socket.set_nonblocking(true)?;
                socket.bind(&bind_address.into())?;
                // The first bind stays exclusive; only this listener's workers join its port.
                socket.set_reuse_port(limits.threads > 1)?;
                socket.listen(listen_backlog())?;
                let socket = std::net::TcpListener::from(socket);
                bind_address = socket.local_addr()?;
                socket
            };
            #[cfg(not(target_os = "linux"))]
            let socket = if let Some(listener) = listeners.first() {
                let listener: &Self = listener;
                listener
                    .socket
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .try_clone()?
            } else {
                let socket = std::net::TcpListener::bind(address)?;
                socket.set_nonblocking(true)?;
                socket
            };
            listeners.push(Self {
                worker,
                shared: shared.clone(),
                worker_shared: Arc::new(WorkerShared {
                    shared: shared.clone(),
                }),
                address,
                socket: Arc::new(Mutex::new(Some(socket))),
                drain_timeout: Duration::from_secs(limits.shutdown_timeout_seconds),
                config: config.clone(),
            });
        }
        Ok(listeners)
    }
}

async fn drive_connection<C, E>(
    mut connection: std::pin::Pin<&mut C>,
    mut stop: ShutdownWatch,
    graceful: impl FnOnce(std::pin::Pin<&mut C>),
) -> Result<(), E>
where
    C: std::future::Future<Output = Result<(), E>>,
{
    let stop_probe = stop.clone();
    let shutdown_fut = stop.changed();
    tokio::pin!(shutdown_fut);
    let mut shutdown_registered = false;
    let mut shutdown_waker: Option<std::task::Waker> = None;
    let outcome = futures::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(res) = std::future::Future::poll(connection.as_mut(), cx) {
            return std::task::Poll::Ready(Ok(res));
        }
        if !shutdown_registered
            || !matches!(stop_probe.has_changed(), Ok(false))
            || !shutdown_waker
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
        {
            if std::future::Future::poll(shutdown_fut.as_mut(), cx).is_ready() {
                return std::task::Poll::Ready(Err(()));
            }
            shutdown_registered = true;
            match &mut shutdown_waker {
                Some(w) => w.clone_from(cx.waker()),
                None => shutdown_waker = Some(cx.waker().clone()),
            }
        }
        std::task::Poll::Pending
    })
    .await;
    match outcome {
        Ok(res) => res,
        Err(()) => {
            graceful(connection.as_mut());
            connection.await
        }
    }
}

enum AcceptSource {
    Tokio(tokio::net::TcpListener),
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    Uring(crate::io_uring::net::UringListener),
}

enum AcceptedStream {
    Tokio(tokio::net::TcpStream),
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    Uring(std::net::TcpStream),
}

impl AcceptSource {
    async fn accept(&mut self) -> std::io::Result<(AcceptedStream, SocketAddr)> {
        match self {
            Self::Tokio(listener) => listener
                .accept()
                .await
                .map(|(stream, peer)| (AcceptedStream::Tokio(stream), peer)),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::Uring(listener) => listener
                .accept()
                .await
                .map(|(stream, peer)| (AcceptedStream::Uring(stream), peer)),
        }
    }
}

#[async_trait]
impl BackgroundService for Listener {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let socket = self
            .socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap();
        #[cfg(all(target_os = "linux", feature = "io-uring"))]
        let mut listener = if crate::io_uring::net_is_active() {
            match crate::io_uring::net::UringListener::from_std(socket) {
                Ok(uring) => AcceptSource::Uring(uring),
                Err(error) => {
                    log::error!("Hyper io_uring listener {}: {error}", self.address);
                    return;
                }
            }
        } else {
            match tokio::net::TcpListener::from_std(socket) {
                Ok(listener) => AcceptSource::Tokio(listener),
                Err(error) => {
                    log::error!("Hyper listener {}: {error}", self.address);
                    return;
                }
            }
        };
        #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
        let mut listener = match tokio::net::TcpListener::from_std(socket) {
            Ok(listener) => AcceptSource::Tokio(listener),
            Err(error) => {
                log::error!("Hyper listener {}: {error}", self.address);
                return;
            }
        };
        let request_listener = Arc::new(self.clone());
        let mut connections = tokio::task::JoinSet::new();
        let mut backoff = Duration::from_millis(25);
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                Some(result) = connections.join_next(), if !connections.is_empty() => {
                    if let Err(error) = result { log::error!("Hyper connection task: {error}"); }
                },
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            backoff = Duration::from_millis(25);
                            let peer_ip = crate::identity::canonical_ip(peer.ip());
                            let trusted_proxy = self.config.proxy_trusted.iter().any(|n| n.contains(&peer_ip));
                            if self.config.proxy_protocol && !trusted_proxy {
                                continue;
                            }
                            let lease = if trusted_proxy {
                                self.shared.hyper_admission.acquire_trusted(self.address)
                            } else {
                                self.shared.hyper_admission.acquire(self.address, peer.ip())
                            };
                            let Ok(lease) = lease else { continue; };
                            match &stream {
                                AcceptedStream::Tokio(s) => {
                                    let _ = s.set_nodelay(true);
                                }
                                #[cfg(all(target_os = "linux", feature = "io-uring"))]
                                AcceptedStream::Uring(s) => {
                                    let _ = s.set_nodelay(true);
                                }
                            }
                            let stop = shutdown.clone();
                            let listener = request_listener.clone();
                            connections.spawn(async move {
                                let _lease = lease.clone();
                                let mut state = io::Connection::default();
                                state.tls = listener.config.tls;
                                state.admission = Some(lease);
                                let mut plain_stream = match stream {
                                    AcceptedStream::Tokio(s) => tls::Stream::Plain(s),
                                    #[cfg(all(target_os = "linux", feature = "io-uring"))]
                                    AcceptedStream::Uring(s) => {
                                        if listener.config.tls {
                                            match tokio::net::TcpStream::from_std(s) {
                                                Ok(s) => tls::Stream::Plain(s),
                                                Err(error) => {
                                                    log::debug!("Hyper accepted TLS stream wrap: {error}");
                                                    return;
                                                }
                                            }
                                        } else {
                                            match crate::io_uring::net::UringTcpStream::from_std(s) {
                                                Ok(s) => tls::Stream::PlainUring(s),
                                                Err(error) => {
                                                    log::debug!("Hyper accepted io_uring stream wrap: {error}");
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                };
                                if listener.config.proxy_protocol {
                                    match tokio::time::timeout(proxy_protocol_timeout(), crate::proxy_protocol::read(&mut plain_stream)).await {
                                        Ok(Ok(address)) => {
                                            let real_addr = address.map(|a| SocketAddr::new(crate::identity::canonical_ip(a.ip()), a.port()));
                                            if let Some(real_addr) = real_addr
                                                && state.admission.as_ref().is_some_and(|lease| lease.rekey(real_addr.ip()).is_err())
                                            {
                                                return;
                                            }
                                            state.proxy_address = real_addr;
                                        }
                                        _ => return,
                                    }
                                }
                                let snapshot = listener.shared.snapshot.load_full();
                                let acceptor = snapshot.hyper.as_ref().unwrap().acceptors.get(&listener.address).cloned();
                                let header_timeout = snapshot.header_timeout(listener.address);
                                state.read_timeout_ms.store(header_timeout.as_millis().min(u64::MAX as u128) as u64, std::sync::atomic::Ordering::Relaxed);
                                drop(snapshot);
                                let stream = if let Some(acceptor) = &acceptor {
                                    let tls::Stream::Plain(stream) = plain_stream else {
                                        log::error!("Hyper TLS listener received non-tokio stream");
                                        return;
                                    };
                                    let hs_timeout = tls::handshake_timeout(header_timeout);
                                    let accepted = match acceptor {
                                        tls::ServerAcceptor::OpenSsl(acc) => {
                                            let active = listener
                                                .shared
                                                .telemetry
                                                .traffic
                                                .hyper_connections
                                                .get()
                                                .max(0) as usize;
                                            tls::accept_with_release_buffers(
                                                acc,
                                                stream,
                                                hs_timeout,
                                                tls::should_release_buffers(active),
                                            )
                                            .await
                                            .map(|s| {
                                                let ssl = s.ssl();
                                                let sni = ssl
                                                    .servername(openssl::ssl::NameType::HOST_NAME)
                                                    .unwrap_or("")
                                                    .to_owned();
                                                let client_cert =
                                                    crate::security::mtls::peer(ssl);
                                                let ver =
                                                    crate::tls_policy::openssl_version_label(ssl);
                                                let ver_short =
                                                    crate::tls_policy::openssl_version_short(ssl);
                                                let cipher =
                                                    crate::tls_policy::openssl_cipher_label(ssl);
                                                let group =
                                                    crate::tls_policy::openssl_negotiated_group(ssl);
                                                let proto = if ssl.selected_alpn_protocol()
                                                    == Some(b"h2")
                                                {
                                                    "h2"
                                                } else {
                                                    "h1"
                                                };
                                                (
                                                    tls::Stream::Tls(Box::new(s)),
                                                    sni,
                                                    client_cert,
                                                    ver,
                                                    ver_short,
                                                    cipher,
                                                    group,
                                                    proto,
                                                )
                                            })
                                        }
                                        tls::ServerAcceptor::Rustls(cfg) => {
                                            tls::accept_rustls(cfg.clone(), stream, hs_timeout)
                                                .await
                                                .map(|s| {
                                                    let c = s.conn();
                                                    let sni =
                                                        c.server_name().unwrap_or("").to_owned();
                                                    let ver =
                                                        crate::tls_policy::rustls_version_label(
                                                            c.protocol_version(),
                                                        );
                                                    let ver_short =
                                                        crate::tls_policy::rustls_version_short(
                                                            c.protocol_version(),
                                                        );
                                                    let cipher =
                                                        crate::tls_policy::rustls_cipher_label(
                                                            c.negotiated_cipher_suite(),
                                                        );
                                                    let group = c
                                                        .negotiated_key_exchange_group()
                                                        .map(|g| {
                                                            crate::tls_policy::rustls_group_label(
                                                                g.name(),
                                                            )
                                                        });
                                                    let proto =
                                                        if c.alpn_protocol() == Some(b"h2") {
                                                            "h2"
                                                        } else {
                                                            "h1"
                                                        };
                                                    (
                                                        tls::Stream::Rustls(Box::new(s)),
                                                        sni,
                                                        None,
                                                        ver,
                                                        ver_short,
                                                        cipher,
                                                        group,
                                                        proto,
                                                    )
                                                })
                                        }
                                    };
                                    match accepted {
                                        Ok((
                                            tls_stream,
                                            sni,
                                            client_cert,
                                            tls_protocol,
                                            ver_short,
                                            tls_cipher,
                                            tls_group,
                                            proto,
                                        )) => {
                                            state.sni = Some(
                                                crate::certificates::normalize_sni(&sni)
                                                    .into_owned(),
                                            );
                                            let live = listener.shared.snapshot.load();
                                            let cert_ok = live
                                                .indexed_tls_host(listener.address, &sni)
                                                .is_some_and(|h| {
                                                    listener
                                                        .shared
                                                        .acme
                                                        .as_deref()
                                                        .and_then(|a| a.lookup_issued(&sni))
                                                        .filter(|c| {
                                                            c.valid_time().is_ok()
                                                                && c.matches_name(&h.name)
                                                        })
                                                        .is_some()
                                                        || h.certificate
                                                            .as_ref()
                                                            .is_some_and(|c| c.valid_time().is_ok())
                                                });
                                            if !cert_ok {
                                                listener.shared.telemetry.traffic.hyper_handshake_errors.inc();
                                                log::debug!("Hyper TLS certificate expired or withdrawn on active snapshot");
                                                return;
                                            }
                                            state.client_certificate = client_cert;
                                            state.tls_protocol = Some(tls_protocol);
                                            state.tls_cipher = Some(tls_cipher);
                                            state.tls_group = tls_group;
                                            listener.shared.telemetry.record_tls_handshake(
                                                "downstream",
                                                proto,
                                                ver_short,
                                                state.tls_group,
                                            );
                                            tls_stream
                                        }
                                        Err(error) => {
                                            listener.shared.telemetry.traffic.hyper_handshake_errors.inc();
                                            if !listener.config.proxy_protocol && !trusted_proxy {
                                                listener
                                                    .shared
                                                    .ban_client
                                                    .record_tls_handshake_failure(peer_ip);
                                            }
                                            log::debug!("Hyper TLS handshake: {error:#}");
                                            return;
                                        }
                                    }
                                } else { plain_stream };
                                let h2 = stream.h2() || (!listener.config.tls && listener.config.http2);
                                if h2 {
                                    let state = Arc::new(state);
                                    let stream = io::TrackedIo::new(stream, state.clone(), header_timeout, h2);
                                    let request_listener = listener.clone();
                                    let request_state = state.clone();
                                    let upgrade_stop = stop.clone();
                                    let service = hyper::service::service_fn(move |request| {
                                        let listener = request_listener.clone();
                                        let state = request_state.clone();
                                        let is_h2c_upgrade = !listener.config.tls
                                            && listener.config.http2
                                            && request.version() == http::Version::HTTP_11
                                            && request
                                                .headers()
                                                .get(http::header::UPGRADE)
                                                .is_some_and(|v| {
                                                    v.as_bytes().eq_ignore_ascii_case(b"h2c")
                                                });
                                        let stop = is_h2c_upgrade.then(|| upgrade_stop.clone());
                                        async move {
                                            if let Some(lease) = &state.admission { lease.established(); }
                                            if let Some(stop) = stop {
                                                Ok(h2c::upgrade(listener, request, peer, state, stop).await)
                                            } else { request::serve(&listener, request.map(body::Payload::Incoming), peer, state).await }
                                        }
                                    });
                                    let max_hdr = downstream_max_header_buf_size();
                                    let mut builder = hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                                    builder.http1().timer(io::CoarseHyperTimer).header_read_timeout(header_timeout).max_buf_size(max_hdr);
                                    {
                                        let mut h2b = builder.http2();
                                        h2b.timer(io::CoarseHyperTimer)
                                            .keep_alive_interval(h2_keepalive_interval())
                                            .keep_alive_timeout(h2_keepalive_timeout())
                                            .keep_alive_while_idle(false)
                                            .max_concurrent_streams(h2_max_concurrent_streams())
                                            .max_header_list_size(max_hdr.min(u32::MAX as usize) as u32)
                                            .adaptive_window(h2_adaptive_window())
                                            .enable_connect_protocol();
                                        if let Some(win) = h2_initial_stream_window() {
                                            h2b.initial_stream_window_size(win);
                                        }
                                        if let Some(win) = h2_initial_conn_window() {
                                            h2b.initial_connection_window_size(win);
                                        }
                                        if let Some(frame) = h2_max_frame_size() {
                                            h2b.max_frame_size(frame);
                                        }
                                    }
                                    let builder = if listener.config.tls { builder.http2_only() } else { builder };
                                    let connection = builder.serve_connection_with_upgrades(stream, service);
                                    tokio::pin!(connection);
                                    if let Err(error) = drive_connection(connection, stop, |c| c.graceful_shutdown()).await {
                                        log::debug!("Hyper connection {peer}: {error}");
                                    }
                                    state.wait_tunnel().await;
                                } else {
                                    let (info_tx, info_rx) = hyper::ext::SendInformational::connection_channel();
                                    state.informational = Some(info_tx);
                                    let state = Arc::new(state);
                                    let stream = io::TrackedIo::new(stream, state.clone(), header_timeout, h2);
                                    let request_listener = listener.clone();
                                    let request_state = state.clone();
                                    let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                                        request::serve_h1(&request_listener, request.map(body::Payload::Incoming), peer, &request_state)
                                    });
                                    let mut builder = ::hyper::server::conn::http1::Builder::new();
                                    builder.timer(io::CoarseHyperTimer).header_read_timeout(header_timeout).max_buf_size(downstream_max_header_buf_size());
                                    let connection = builder.serve_connection_with_informational(stream, service, info_rx).with_upgrades();
                                    tokio::pin!(connection);
                                    if let Err(error) = drive_connection(connection, stop, |c| c.graceful_shutdown()).await {
                                        log::debug!("Hyper connection {peer}: {error}");
                                    }
                                    state.wait_tunnel().await;
                                }
                            });
                        }
                        Err(error) => {
                            let reason = admission::accept_error(&error).unwrap_or("fatal");
                            self.shared.telemetry.traffic.hyper_accept_errors.with_label_values(&[reason]).inc();
                            if reason == "fatal" { log::error!("Hyper accept: {error}"); break; }
                            log::warn!("Hyper accept temporarily unavailable: {error}");
                            tokio::select! { _ = shutdown.changed() => break, _ = tokio::time::sleep(backoff) => {} }
                            backoff = (backoff * 2).min(Duration::from_secs(1));
                        }
                    }
                }
            }
        }
        drop(listener);
        let _ = tokio::time::timeout(self.drain_timeout, async {
            while connections.join_next().await.is_some() {}
        })
        .await;
    }
}
