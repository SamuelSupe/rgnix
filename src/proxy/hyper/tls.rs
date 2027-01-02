use crate::{
    certificates::TlsHosts,
    model::{Certificate, Listener as ListenerConfig},
    security::mtls,
    upstream::Transport,
};
use anyhow::{Context, Result, bail, ensure};
use rustls::pki_types::ServerName;
use std::{
    collections::HashMap,
    io,
    os::fd::AsRawFd,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
    net::TcpStream,
};

pub(super) fn tls_session_cache_size() -> usize {
    static SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SIZE.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_TLS_SESSION_CACHE_SIZE", 4096, 0, 1_048_576)
    })
}

pub(super) fn tls_session_tickets() -> usize {
    static TICKETS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *TICKETS.get_or_init(|| crate::runtime::env_parse_clamped("RGNIX_TLS_SESSION_TICKETS", 2, 0, 8))
}

pub(super) fn handshake_timeout(header_timeout: Duration) -> Duration {
    static ENV_OVERRIDE: std::sync::OnceLock<Option<Duration>> = std::sync::OnceLock::new();
    if let Some(override_dur) = *ENV_OVERRIDE.get_or_init(|| {
        std::env::var("RGNIX_TLS_HANDSHAKE_TIMEOUT")
            .ok()
            .and_then(|raw| crate::config::duration(raw.trim()).ok())
            .filter(|d| !d.is_zero())
    }) {
        return override_dur;
    }
    header_timeout.clamp(Duration::from_secs(1), Duration::from_secs(10))
}

fn warn_legacy_openssl_backend_once() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    if let Ok(val) = std::env::var("RGNIX_TLS_BACKEND")
        && val.trim().eq_ignore_ascii_case("openssl")
    {
        WARNED.call_once(|| {
            log::warn!(
                "RGNIX_TLS_BACKEND=openssl is deprecated and ignored: rgnix now uses a single pure rustls + aws-lc-rs TLS stack"
            );
        });
    }
}

#[derive(Debug)]
struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

struct DirectCertResolver {
    certificates: Arc<TlsHosts>,
    keys: Vec<Option<Arc<rustls::sign::CertifiedKey>>>,
}

impl std::fmt::Debug for DirectCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectCertResolver").finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for DirectCertResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = hello.server_name().unwrap_or("");
        let (index, host) = self.certificates.select(sni)?;
        host.certificate.as_ref()?.valid_time().ok()?;
        self.keys[index].clone()
    }
}

pub(crate) struct DynamicAcceptor {
    certificates: Arc<TlsHosts>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    alpn_protocols: Vec<Vec<u8>>,
    acme: Option<Arc<crate::acme::AcmeState>>,
    /// Per-(host_index, cert_arc_ptr) ServerConfig cache. Rotating an ACME cert
    /// changes `cert_arc_ptr` and allocates a brand-new `ServerSessionMemoryCache`,
    /// invalidating any tickets issued for the previous certificate.
    host_configs: Mutex<HashMap<(usize, usize), Arc<rustls::ServerConfig>>>,
    /// Per-challenge-cert ServerConfig cache for `acme-tls/1`.
    acme_configs: Mutex<HashMap<usize, Arc<rustls::ServerConfig>>>,
}

impl DynamicAcceptor {
    fn build_host_config(
        &self,
        host: &crate::model::TlsHost,
        cert: &Certificate,
    ) -> Result<Arc<rustls::ServerConfig>> {
        let certified_key = cert.to_rustls_certified_key(&self.provider)?;
        let builder = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(self.versions)?;
        let builder = match host
            .client_auth
            .rustls_client_verifier(self.provider.clone())?
        {
            Some(verifier) => builder.with_client_cert_verifier(verifier),
            None => builder.with_no_client_auth(),
        };
        let mut cfg = builder.with_cert_resolver(Arc::new(FixedCertResolver(certified_key)));
        let cache_size = tls_session_cache_size();
        let tickets = tls_session_tickets();
        if host.client_auth.mode != mtls::Mode::Off || cache_size == 0 {
            cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            cfg.send_tls13_tickets = 0;
        } else {
            cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(cache_size);
            cfg.send_tls13_tickets = tickets;
        }
        cfg.max_early_data_size = 0;
        cfg.alpn_protocols = self.alpn_protocols.clone();
        Ok(Arc::new(cfg))
    }

    fn config_for_host(
        &self,
        index: usize,
        host: &crate::model::TlsHost,
        cert: &Arc<Certificate>,
    ) -> Result<Arc<rustls::ServerConfig>> {
        let key = (index, Arc::as_ptr(cert) as usize);
        if let Some(cached) = self
            .host_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(cached);
        }
        let built = self.build_host_config(host, cert)?;
        let mut map = self.host_configs.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 128 {
            map.clear();
        }
        map.insert(key, built.clone());
        Ok(built)
    }

    fn config_for_acme_alpn(&self, cert: &Arc<Certificate>) -> Result<Arc<rustls::ServerConfig>> {
        let key = Arc::as_ptr(cert) as usize;
        if let Some(cached) = self
            .acme_configs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(cached);
        }
        let certified_key = cert.to_rustls_certified_key(&self.provider)?;
        let mut cfg = rustls::ServerConfig::builder_with_provider(self.provider.clone())
            .with_protocol_versions(self.versions)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCertResolver(certified_key)));
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
        cfg.max_early_data_size = 0;
        cfg.alpn_protocols = vec![crate::acme::ACME_TLS_ALPN.to_vec()];
        let built = Arc::new(cfg);
        let mut map = self.acme_configs.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 64 {
            map.clear();
        }
        map.insert(key, built.clone());
        Ok(built)
    }

    fn resolve_accepted(
        &self,
        hello: &rustls::server::ClientHello<'_>,
    ) -> Result<(Arc<rustls::ServerConfig>, bool)> {
        let raw_sni = hello.server_name().unwrap_or("");
        let offers_acme_alpn = hello
            .alpn()
            .is_some_and(|mut alpn| alpn.any(|proto| proto == crate::acme::ACME_TLS_ALPN));

        if offers_acme_alpn
            && !raw_sni.is_empty()
            && let Some(acme) = &self.acme
            && acme.has_active_alpn01()
            && let Some(alpn_cert) = acme.lookup_tls_alpn01(raw_sni)
            && alpn_cert.valid_time().is_ok()
        {
            return Ok((self.config_for_acme_alpn(&alpn_cert)?, true));
        }

        let (index, host) = self
            .certificates
            .select(raw_sni)
            .ok_or_else(|| anyhow::anyhow!("unknown TLS host"))?;

        let live_cert = (!host.name.is_empty() && host.name != "_")
            .then(|| {
                self.acme
                    .as_ref()
                    .and_then(|a| a.lookup_issued(raw_sni))
                    .filter(|c| c.valid_time().is_ok() && c.matches_name(&host.name))
            })
            .flatten();

        let effective = live_cert
            .or_else(|| host.certificate.clone())
            .ok_or_else(|| anyhow::anyhow!("TLS certificate withdrawn"))?;
        effective.valid_time()?;

        Ok((self.config_for_host(index, host, &effective)?, false))
    }
}

#[derive(Clone)]
pub(crate) enum ServerAcceptor {
    Direct(Arc<rustls::ServerConfig>),
    Dynamic(Arc<DynamicAcceptor>),
}

pub(super) fn server_acceptor(
    certificates: Arc<TlsHosts>,
    listener: &ListenerConfig,
    acme: Option<Arc<crate::acme::AcmeState>>,
) -> Result<ServerAcceptor> {
    warn_legacy_openssl_backend_once();
    let provider = listener.tls_policy.rustls_provider()?;
    let versions = listener.tls_policy.rustls_protocol_versions();
    let alpn_protocols = if listener.http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };

    let has_mtls = certificates
        .hosts
        .iter()
        .any(|h| h.client_auth.mode != mtls::Mode::Off);
    let has_acme = acme.is_some();

    if has_mtls || has_acme || certificates.hosts.is_empty() {
        // Validate every host's static cert + mTLS verifier eagerly at config load time.
        for host in &certificates.hosts {
            if let Some(cert) = &host.certificate {
                let _ = cert.to_rustls_certified_key(&provider)?;
            }
            let _ = host.client_auth.rustls_client_verifier(provider.clone())?;
        }
        return Ok(ServerAcceptor::Dynamic(Arc::new(DynamicAcceptor {
            certificates,
            provider,
            versions,
            alpn_protocols,
            acme,
            host_configs: Mutex::new(HashMap::new()),
            acme_configs: Mutex::new(HashMap::new()),
        })));
    }

    let keys = certificates
        .hosts
        .iter()
        .map(|host| {
            host.certificate
                .as_ref()
                .map(|certificate| certificate.to_rustls_certified_key(&provider))
                .transpose()
        })
        .collect::<Result<Vec<_>>>()?;

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DirectCertResolver { certificates, keys }));
    let cache_size = tls_session_cache_size();
    let tickets = tls_session_tickets();
    if cache_size > 0 {
        cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(cache_size);
        cfg.send_tls13_tickets = tickets;
    } else {
        cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        cfg.send_tls13_tickets = 0;
    }
    cfg.max_early_data_size = 0;
    cfg.alpn_protocols = alpn_protocols;
    Ok(ServerAcceptor::Direct(Arc::new(cfg)))
}

pub(crate) async fn accept_rustls(
    config: Arc<rustls::ServerConfig>,
    socket: TcpStream,
    timeout: Duration,
) -> Result<RustlsStream> {
    let conn = rustls::ServerConnection::new(config)?;
    let mut stream = RustlsStream::new(conn, socket);
    let handshake = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_handshake(cx));
    tokio::time::timeout(timeout, handshake).await??;
    Ok(stream)
}

async fn write_accepted_alert(socket: &TcpStream, mut alert: rustls::server::AcceptedAlert) {
    let fd = socket.as_raw_fd();
    let mut io = rustls_socket::FdIo(fd);
    for _ in 0..8 {
        match socket.try_io(Interest::WRITABLE, || alert.write(&mut io)) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if socket.writable().await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

async fn accept_dynamic(
    dyn_acc: &DynamicAcceptor,
    socket: TcpStream,
    timeout: Duration,
) -> Result<RustlsStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut acceptor = rustls::server::Acceptor::default();

    let accepted = tokio::time::timeout_at(deadline, async {
        loop {
            let fd = socket.as_raw_fd();
            match socket.try_io(Interest::READABLE, || {
                acceptor.read_tls(&mut rustls_socket::FdIo(fd))
            }) {
                Ok(0) => {
                    return Err(anyhow::Error::from(io::Error::from(
                        io::ErrorKind::UnexpectedEof,
                    )));
                }
                Ok(_) => match acceptor.accept() {
                    Ok(Some(accepted)) => return Ok(accepted),
                    Ok(None) => continue,
                    Err((err, alert)) => {
                        write_accepted_alert(&socket, alert).await;
                        return Err(err.into());
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    socket.readable().await?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    let (config, is_acme_alpn) = dyn_acc.resolve_accepted(&accepted.client_hello())?;
    let conn = match accepted.into_connection(config) {
        Ok(conn) => conn,
        Err((err, alert)) => {
            write_accepted_alert(&socket, alert).await;
            return Err(err.into());
        }
    };

    let mut stream = RustlsStream::new(conn, socket);
    let handshake = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_handshake(cx));
    tokio::time::timeout_at(deadline, handshake)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

    if is_acme_alpn || stream.conn().alpn_protocol() == Some(crate::acme::ACME_TLS_ALPN) {
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        bail!("acme-tls/1 validation handshake complete");
    }
    Ok(stream)
}

pub(super) async fn accept_server(
    acceptor: &ServerAcceptor,
    socket: TcpStream,
    timeout: Duration,
) -> Result<RustlsStream> {
    match acceptor {
        ServerAcceptor::Direct(cfg) => accept_rustls(cfg.clone(), socket, timeout).await,
        ServerAcceptor::Dynamic(dyn_acc) => accept_dynamic(dyn_acc, socket, timeout).await,
    }
}

#[derive(Clone)]
pub(crate) struct TlsConnector {
    config: Arc<rustls::ClientConfig>,
}

pub(crate) fn connector(transport: &Transport) -> Result<TlsConnector> {
    crate::tls_policy::init_crypto_provider();
    let mut tls_config = transport.tls_policy.rustls_client_config_with_sans(
        transport.ca_pem.as_deref(),
        transport.identity_pem.as_ref(),
        &transport.subject_alt_names,
    )?;
    tls_config.alpn_protocols = match transport.protocol {
        crate::upstream::Protocol::Http1 => vec![b"http/1.1".to_vec()],
        crate::upstream::Protocol::Http2 => vec![b"h2".to_vec()],
        crate::upstream::Protocol::Auto => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    Ok(TlsConnector {
        config: Arc::new(tls_config),
    })
}

pub(crate) async fn connect(
    connector: &TlsConnector,
    name: &str,
    socket: TcpStream,
    require_h2: bool,
) -> Result<Stream> {
    connect_with_sans(connector, name, socket, require_h2, &[]).await
}

pub(crate) async fn connect_with_sans(
    connector: &TlsConnector,
    name: &str,
    socket: TcpStream,
    require_h2: bool,
    _subject_alt_names: &[crate::upstream::SubjectAltName],
) -> Result<Stream> {
    ensure!(
        !name.is_empty() && !name.contains('\0'),
        "invalid upstream TLS server name"
    );
    let server_name = ServerName::try_from(name.to_owned())
        .with_context(|| format!("invalid upstream TLS server name {name:?}"))?;
    let conn = rustls::ClientConnection::new(connector.config.clone(), server_name)?;
    let mut stream = RustlsClientStream::new(conn, socket);
    futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_handshake(cx)).await?;
    ensure!(
        !require_h2 || stream.conn().alpn_protocol() == Some(b"h2"),
        "upstream did not negotiate required HTTP/2"
    );
    Ok(Stream::ClientTls(Box::new(stream)))
}

#[cfg(unix)]
pub(crate) use rustls_socket::{RustlsClientStream, RustlsStream};
#[cfg(not(unix))]
compile_error!("rgnix TLS requires a Unix target");

#[cfg(unix)]
mod rustls_socket {
    use std::{
        io::{self, BufRead, Write},
        ops::{Deref, DerefMut},
        os::fd::{AsRawFd, RawFd},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
        net::TcpStream,
    };

    pub(super) struct FdIo(pub(super) RawFd);

    impl io::Read for FdIo {
        #[inline]
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }
    }

    impl io::Write for FdIo {
        #[inline]
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = unsafe { libc::write(self.0, buf.as_ptr().cast(), buf.len()) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        #[inline]
        fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
            let mut iovs = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; 16];
            let mut count = 0usize;
            for slice in bufs {
                if slice.is_empty() {
                    continue;
                }
                iovs[count] = libc::iovec {
                    iov_base: slice.as_ptr() as *mut libc::c_void,
                    iov_len: slice.len(),
                };
                count += 1;
                if count == iovs.len() {
                    break;
                }
            }
            if count == 0 {
                return Ok(0);
            }
            if count == 1 {
                let n = unsafe { libc::write(self.0, iovs[0].iov_base, iovs[0].iov_len) };
                return if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                };
            }
            let n = unsafe { libc::writev(self.0, iovs.as_ptr(), count as libc::c_int) };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }

        #[inline]
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    thread_local! {
        static TLS_WRITE_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    pub(crate) struct RustlsSocket<C> {
        conn: C,
        tcp: TcpStream,
        eof: bool,
        close_notify_sent: bool,
    }

    pub(crate) type RustlsStream = RustlsSocket<rustls::ServerConnection>;
    pub(crate) type RustlsClientStream = RustlsSocket<rustls::ClientConnection>;

    enum ReadDecrypted {
        Progress,
        NeedRead,
        CleanEof,
    }

    impl<C, D> RustlsSocket<C>
    where
        C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut + Unpin,
        D: rustls::SideData,
    {
        pub(super) fn new(conn: C, tcp: TcpStream) -> Self {
            Self {
                conn,
                tcp,
                eof: false,
                close_notify_sent: false,
            }
        }

        #[inline]
        pub fn conn(&self) -> &C {
            &self.conn
        }

        #[inline]
        pub fn get_ref(&self) -> &TcpStream {
            &self.tcp
        }

        #[inline]
        fn try_write_tls_once(&mut self) -> io::Result<usize> {
            let fd = self.tcp.as_raw_fd();
            self.tcp
                .try_io(Interest::WRITABLE, || self.conn.write_tls(&mut FdIo(fd)))
        }

        #[inline]
        fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            while self.conn.wants_write() {
                match self.try_write_tls_once() {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match self.tcp.poll_write_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(()))
        }

        #[inline]
        fn read_decrypted_into(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<ReadDecrypted> {
            let mut reader = self.conn.reader();
            let avail = match reader.fill_buf() {
                Ok(slice) => slice,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(ReadDecrypted::NeedRead);
                }
                Err(e) => return Err(e),
            };
            if avail.is_empty() {
                return Ok(ReadDecrypted::CleanEof);
            }
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            reader.consume(take);
            Ok(ReadDecrypted::Progress)
        }

        pub(super) fn poll_handshake(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            loop {
                while this.conn.wants_write() {
                    match this.poll_drain_write(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                }
                if !this.conn.is_handshaking() {
                    return Poll::Ready(Ok(()));
                }
                if !this.conn.wants_read() {
                    continue;
                }
                let fd = this.tcp.as_raw_fd();
                match this
                    .tcp
                    .try_io(Interest::READABLE, || this.conn.read_tls(&mut FdIo(fd)))
                {
                    Ok(0) => {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    Ok(_) => {
                        if let Err(err) = this.conn.process_new_packets() {
                            let _ = this.try_write_tls_once();
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match this.tcp.poll_read_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl<C, D> AsyncRead for RustlsSocket<C>
    where
        C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut + Unpin,
        D: rustls::SideData,
    {
        #[inline]
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            loop {
                match this.read_decrypted_into(buf) {
                    Ok(ReadDecrypted::Progress) => return Poll::Ready(Ok(())),
                    Ok(ReadDecrypted::CleanEof) => {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Ok(ReadDecrypted::NeedRead) => {}
                    Err(e) => {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
                            this.eof = true;
                        }
                        return Poll::Ready(Err(e));
                    }
                }
                while this.conn.wants_write() {
                    match this.try_write_tls_once() {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            match this.tcp.poll_write_ready(cx) {
                                Poll::Ready(Ok(())) => continue,
                                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                                Poll::Pending => break,
                            }
                        }
                        Err(e) => return Poll::Ready(Err(e)),
                    }
                }
                if this.eof {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                let fd = this.tcp.as_raw_fd();
                match this
                    .tcp
                    .try_io(Interest::READABLE, || this.conn.read_tls(&mut FdIo(fd)))
                {
                    Ok(0) => {
                        this.eof = true;
                        if let Err(err) = this.conn.process_new_packets() {
                            let _ = this.try_write_tls_once();
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                        continue;
                    }
                    Ok(_) => {
                        if let Err(err) = this.conn.process_new_packets() {
                            let _ = this.try_write_tls_once();
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match this.tcp.poll_read_ready(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl<C, D> AsyncWrite for RustlsSocket<C>
    where
        C: Deref<Target = rustls::ConnectionCommon<D>> + DerefMut + Unpin,
        D: rustls::SideData,
    {
        #[inline]
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.get_mut();
            if this.conn.wants_write() {
                match this.poll_drain_write(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            let n = this.conn.writer().write(buf)?;
            while this.conn.wants_write() {
                match this.try_write_tls_once() {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(n))
        }

        #[inline]
        fn is_write_vectored(&self) -> bool {
            true
        }

        #[inline]
        fn poll_write_vectored(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if this.conn.wants_write() {
                match this.poll_drain_write(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
            }
            const MAX_COALESCE: usize = 16 * 1024;
            let mut first: Option<&[u8]> = None;
            let mut multi = false;
            for slice in bufs {
                if slice.is_empty() {
                    continue;
                }
                if first.is_none() {
                    first = Some(slice);
                } else {
                    multi = true;
                    break;
                }
            }
            let Some(first_slice) = first else {
                return Poll::Ready(Ok(0));
            };
            let total = if !multi || first_slice.len() >= MAX_COALESCE {
                this.conn.writer().write(first_slice)?
            } else {
                TLS_WRITE_SCRATCH.with(|cell| {
                    let mut scratch = cell.borrow_mut();
                    scratch.clear();
                    if scratch.capacity() < MAX_COALESCE {
                        scratch.reserve(MAX_COALESCE);
                    }
                    for slice in bufs {
                        if slice.is_empty() {
                            continue;
                        }
                        let rem = MAX_COALESCE.saturating_sub(scratch.len());
                        if rem == 0 {
                            break;
                        }
                        let take = slice.len().min(rem);
                        scratch.extend_from_slice(&slice[..take]);
                    }
                    this.conn.writer().write(&scratch)
                })?
            };
            while this.conn.wants_write() {
                match this.try_write_tls_once() {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(total))
        }

        #[inline]
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match this.poll_drain_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            Pin::new(&mut this.tcp).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if !this.close_notify_sent {
                this.close_notify_sent = true;
                this.conn.send_close_notify();
            }
            match this.poll_drain_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            Pin::new(&mut this.tcp).poll_shutdown(cx)
        }
    }
}

pub(crate) enum Stream {
    Plain(TcpStream),
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    PlainUring(crate::io_uring::net::UringTcpStream),
    Rustls(Box<RustlsStream>),
    ClientTls(Box<RustlsClientStream>),
}

impl Stream {
    pub fn reset_on_drop(&self) {
        match self {
            Self::Plain(stream) => {
                #[allow(deprecated)]
                let _ = stream.set_linger(Some(std::time::Duration::ZERO));
            }
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(stream) => stream.set_linger_zero(),
            Self::Rustls(stream) => {
                #[allow(deprecated)]
                let _ = stream.get_ref().set_linger(Some(std::time::Duration::ZERO));
            }
            Self::ClientTls(stream) => {
                #[allow(deprecated)]
                let _ = stream.get_ref().set_linger(Some(std::time::Duration::ZERO));
            }
        }
    }

    pub fn h2(&self) -> bool {
        match self {
            Self::Rustls(s) => s.conn().alpn_protocol() == Some(b"h2"),
            Self::ClientTls(s) => s.conn().alpn_protocol() == Some(b"h2"),
            _ => false,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => Pin::new(s).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => Pin::new(s).poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => s.is_write_vectored(),
            Self::Rustls(_) | Self::ClientTls(_) => true,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => Pin::new(s).poll_flush(cx),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => Pin::new(s).poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::ClientTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
pub(crate) fn parse_client_hello_sni_ext(
    raw: &[u8],
) -> std::result::Result<Option<&str>, &'static str> {
    if raw.len() < 2 {
        return Err("truncated sni list length");
    }
    let list_len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    if 2 + list_len != raw.len() {
        return Err("sni list length mismatch");
    }
    let mut rest = &raw[2..];
    let mut host: Option<&str> = None;
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err("truncated sni entry header");
        }
        let name_type = rest[0];
        let name_len = u16::from_be_bytes([rest[1], rest[2]]) as usize;
        rest = &rest[3..];
        if rest.len() < name_len {
            return Err("truncated sni entry value");
        }
        let entry = &rest[..name_len];
        rest = &rest[name_len..];
        if name_type == 0 {
            if host.is_some() {
                return Err("duplicate sni host_name");
            }
            if entry.is_empty() {
                return Err("empty sni host_name");
            }
            if entry.contains(&0) {
                return Err("embedded nul in sni host_name");
            }
            let s = std::str::from_utf8(entry).map_err(|_| "invalid utf-8 in sni host_name")?;
            host = Some(s);
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_policy::{KxGroup, PqcMode, TlsPolicy};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
        {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
        {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    const TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
        &[&rustls::version::TLS13, &rustls::version::TLS12];

    fn insecure_client_config(
        policy: &TlsPolicy,
        alpn: Vec<Vec<u8>>,
        resumption: bool,
        versions: &'static [&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ClientConfig> {
        let provider = policy.rustls_provider().unwrap();
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
            .with_no_client_auth();
        cfg.alpn_protocols = alpn;
        cfg.resumption = if resumption {
            rustls::client::Resumption::in_memory_sessions(64)
        } else {
            rustls::client::Resumption::disabled()
        };
        Arc::new(cfg)
    }

    fn make_listener_cfg(addr: SocketAddr, policy: TlsPolicy) -> ListenerConfig {
        ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: policy,
        }
    }

    #[tokio::test]
    async fn tls_accept_and_small_socket_buffers_handle_multi_record_and_vectored_writes() {
        let (_, _, cert) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let hosts = crate::certificates::TlsIndex::build(&[crate::model::TlsHost {
            listener: addr,
            name: "localhost".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(cert)),
            client_auth: mtls::Policy::default(),
        }])
        .listener(addr)
        .unwrap()
        .clone();
        let acc =
            server_acceptor(hosts, &make_listener_cfg(addr, TlsPolicy::default()), None).unwrap();
        let (server_tcp, client_tcp) = tcp_pair().await;
        let _ = socket2::SockRef::from(&server_tcp).set_send_buffer_size(4096);
        let _ = socket2::SockRef::from(&client_tcp).set_recv_buffer_size(4096);

        let cli_cfg = insecure_client_config(
            &TlsPolicy::default(),
            vec![b"http/1.1".to_vec()],
            false,
            TLS13_ONLY,
        );
        let cli_conn = TlsConnector { config: cli_cfg };
        let (srv, cli) = tokio::join!(
            accept_server(&acc, server_tcp, Duration::from_secs(5)),
            connect(&cli_conn, "localhost", client_tcp, false)
        );
        let mut srv = srv.unwrap();
        let mut cli = cli.unwrap();

        assert_eq!(
            srv.conn().negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );

        let bufs = [
            io::IoSlice::new(b"first-"),
            io::IoSlice::new(b"record"),
            io::IoSlice::new(b"second-record"),
        ];
        let written = cli.write_vectored(&bufs).await.unwrap();
        assert_eq!(written, 25);
        let mut out = [0u8; 25];
        srv.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"first-recordsecond-record");

        assert_eq!(
            handshake_timeout(Duration::from_secs(60)),
            Duration::from_secs(10)
        );
        assert_eq!(
            handshake_timeout(Duration::from_secs(3)),
            Duration::from_secs(3)
        );
        assert_eq!(
            handshake_timeout(Duration::from_millis(200)),
            Duration::from_secs(1)
        );
    }

    #[tokio::test]
    async fn four_mode_pqc_handshakes_including_secp384r1_mlkem1024_and_tls12_fallback() {
        let (_, _, cert) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1);
        let cert = Arc::new(cert);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let run_pair =
            |server_policy: TlsPolicy,
             client_policy: TlsPolicy,
             client_versions: &'static [&'static rustls::SupportedProtocolVersion]| {
                let cert = cert.clone();
                async move {
                    let hosts = crate::certificates::TlsIndex::build(&[crate::model::TlsHost {
                        listener: addr,
                        name: "localhost".into(),
                        ingress: false,
                        default: true,
                        certificate: Some(cert),
                        client_auth: mtls::Policy::default(),
                    }])
                    .listener(addr)
                    .unwrap()
                    .clone();
                    let acc =
                        server_acceptor(hosts, &make_listener_cfg(addr, server_policy), None)?;
                    let (s_tcp, c_tcp) = tcp_pair().await;
                    let cli_conn = TlsConnector {
                        config: insecure_client_config(
                            &client_policy,
                            vec![],
                            false,
                            client_versions,
                        ),
                    };
                    let (s, c) = tokio::join!(
                        accept_server(&acc, s_tcp, Duration::from_secs(5)),
                        connect(&cli_conn, "localhost", c_tcp, false)
                    );
                    let s = s?;
                    let _c = c?;
                    Ok::<_, anyhow::Error>(
                        s.conn()
                            .negotiated_key_exchange_group()
                            .map(|g| crate::tls_policy::rustls_group_label(g.name())),
                    )
                }
            };

        // 1. Default Preferred negotiates X25519MLKEM768
        assert_eq!(
            run_pair(TlsPolicy::default(), TlsPolicy::default(), TLS12_AND_13)
                .await
                .unwrap(),
            Some("X25519MLKEM768")
        );

        // 2. Native SecP384r1MLKEM1024 end-to-end handshake
        let p384 = TlsPolicy {
            pqc: PqcMode::Required,
            groups: Some(vec![KxGroup::SecP384r1MLKEM1024]),
            ..Default::default()
        };
        assert_eq!(
            run_pair(p384.clone(), p384, TLS13_ONLY).await.unwrap(),
            Some("SecP384r1MLKEM1024")
        );

        // 3. Required PQC rejects classical-only TLS 1.3 and TLS 1.2 clients
        let req = TlsPolicy {
            pqc: PqcMode::Required,
            ..Default::default()
        };
        let classical = TlsPolicy {
            pqc: PqcMode::Disabled,
            ..Default::default()
        };
        assert!(
            run_pair(req.clone(), classical.clone(), TLS13_ONLY)
                .await
                .is_err()
        );
        assert!(run_pair(req, classical.clone(), TLS12_ONLY).await.is_err());

        // 4. Preferred degrades cleanly to classical X25519
        assert_eq!(
            run_pair(TlsPolicy::default(), classical, TLS13_ONLY)
                .await
                .unwrap(),
            Some("X25519")
        );
    }

    #[tokio::test]
    async fn multi_sni_resumption_isolates_hosts_rotations_and_mtls() {
        let (_, _, cert_a) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let (_, _, cert_b) =
            crate::certificates::test_self_signed("b.example.test", &["b.example.test"], &[], 1);
        let (ca_cert, _, _) =
            crate::certificates::test_self_signed("ca.test", &["ca.test"], &[], 1);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let mut mtls_policy = mtls::Policy {
            mode: mtls::Mode::Required,
            ..Default::default()
        };
        mtls_policy
            .set_ca(String::from_utf8(ca_cert.to_pem().unwrap()).unwrap())
            .unwrap();

        let build_acc = |with_mtls_b: bool| {
            let hosts = crate::certificates::TlsIndex::build(&[
                crate::model::TlsHost {
                    listener: addr,
                    name: "a.example.test".into(),
                    ingress: false,
                    default: false,
                    certificate: Some(Arc::new(
                        Certificate::parse(&cert_a.leaf_pem(), cert_a.key_pkcs8_pem().as_bytes())
                            .unwrap(),
                    )),
                    client_auth: mtls::Policy::default(),
                },
                crate::model::TlsHost {
                    listener: addr,
                    name: "b.example.test".into(),
                    ingress: false,
                    default: false,
                    certificate: Some(Arc::new(
                        Certificate::parse(&cert_b.leaf_pem(), cert_b.key_pkcs8_pem().as_bytes())
                            .unwrap(),
                    )),
                    client_auth: if with_mtls_b {
                        mtls_policy.clone()
                    } else {
                        mtls::Policy::default()
                    },
                },
            ])
            .listener(addr)
            .unwrap()
            .clone();
            server_acceptor(hosts, &make_listener_cfg(addr, TlsPolicy::default()), None).unwrap()
        };

        let acc1 = build_acc(false);
        let cli_cfg = insecure_client_config(
            &TlsPolicy::default(),
            vec![b"http/1.1".to_vec()],
            true,
            TLS13_ONLY,
        );

        async fn handshake(
            acc: &ServerAcceptor,
            cli_cfg: Arc<rustls::ClientConfig>,
            sni: &str,
        ) -> Result<bool> {
            let (s_tcp, c_tcp) = tcp_pair().await;
            let cli_conn = TlsConnector { config: cli_cfg };
            let (s, c) = tokio::join!(
                accept_server(acc, s_tcp, Duration::from_secs(5)),
                connect(&cli_conn, sni, c_tcp, false)
            );
            let mut s = s?;
            let mut c = c?;
            let resumed = s.conn().handshake_kind() == Some(rustls::HandshakeKind::Resumed);
            // Exchange 1 byte so TLS 1.3 NewSessionTicket is delivered to client.
            s.write_all(b"k").await?;
            s.flush().await?;
            let mut byte = [0u8; 1];
            c.read_exact(&mut byte).await?;
            Ok(resumed)
        }

        // Same host resumes on same publication
        assert!(
            !handshake(&acc1, cli_cfg.clone(), "a.example.test")
                .await
                .unwrap()
        );
        assert!(
            handshake(&acc1, cli_cfg.clone(), "a.example.test")
                .await
                .unwrap()
        );
        // Different SNI does NOT resume using a's ticket
        assert!(
            !handshake(&acc1, cli_cfg.clone(), "b.example.test")
                .await
                .unwrap()
        );
        // Rotated publication does NOT resume old ticket
        let acc2 = build_acc(false);
        assert!(
            !handshake(&acc2, cli_cfg.clone(), "a.example.test")
                .await
                .unwrap()
        );
        // Shared port with mTLS on host B: host A succeeds without client cert, host B rejects without client cert!
        let acc_mtls = build_acc(true);
        assert!(
            !handshake(&acc_mtls, cli_cfg.clone(), "a.example.test")
                .await
                .unwrap()
        );
        assert!(
            handshake(&acc_mtls, cli_cfg, "b.example.test")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn acme_tls_alpn01_closes_after_handshake_normalizes_sni_and_invalidates_resumption() {
        let (_, _, cert_a1) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let (_, _, cert_a2) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 2);
        let (ca_cert, _, _) =
            crate::certificates::test_self_signed("ca.test", &["ca.test"], &[], 1);
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let mut mtls_policy = mtls::Policy {
            mode: mtls::Mode::Required,
            ..Default::default()
        };
        mtls_policy
            .set_ca(String::from_utf8(ca_cert.to_pem().unwrap()).unwrap())
            .unwrap();

        let acme = crate::acme::AcmeState::new();
        let key = crate::acme::generate_p256_key().unwrap();
        let ka = crate::acme::key_authorization("alpn-tok-1", &key).unwrap();
        let alpn_cert = crate::acme::build_tls_alpn01_certificate("a.example.test", &ka).unwrap();
        let expected_alpn_der = alpn_cert.leaf_der.clone();
        acme.set_tls_alpn01("a.example.test", alpn_cert);

        let hosts = crate::certificates::TlsIndex::build(&[crate::model::TlsHost {
            listener: addr,
            name: "a.example.test".into(),
            ingress: false,
            default: false,
            certificate: Some(Arc::new(cert_a1)),
            client_auth: mtls_policy,
        }])
        .listener(addr)
        .unwrap()
        .clone();
        let acc = server_acceptor(
            hosts,
            &make_listener_cfg(addr, TlsPolicy::default()),
            Some(acme.clone()),
        )
        .unwrap();

        // 1. acme-tls/1 serves challenge cert (even with uppercase SNI + mTLS on host) and closes cleanly.
        let (s_tcp, c_tcp) = tcp_pair().await;
        let alpn_cli = TlsConnector {
            config: insecure_client_config(
                &TlsPolicy::default(),
                vec![crate::acme::ACME_TLS_ALPN.to_vec()],
                false,
                TLS13_ONLY,
            ),
        };
        let (s_res, c_res) = tokio::join!(
            accept_server(&acc, s_tcp, Duration::from_secs(5)),
            connect(&alpn_cli, "A.EXAMPLE.TEST", c_tcp, false)
        );
        assert!(
            s_res.is_err(),
            "acme-tls/1 must close connection after handshake"
        );
        let Stream::ClientTls(c_stream) = c_res.unwrap() else {
            panic!("expected client TLS stream");
        };
        assert_eq!(
            c_stream.conn().alpn_protocol(),
            Some(crate::acme::ACME_TLS_ALPN)
        );
        assert_eq!(
            c_stream.conn().peer_certificates().unwrap()[0].as_ref(),
            expected_alpn_der.as_slice()
        );

        // 2. Non-acme-tls/1 ALPN still enforces mTLS and cannot bypass client cert requirement.
        let (s_tcp, c_tcp) = tcp_pair().await;
        let h1_cli = TlsConnector {
            config: insecure_client_config(
                &TlsPolicy::default(),
                vec![b"http/1.1".to_vec()],
                false,
                TLS13_ONLY,
            ),
        };
        let (s_res, _) = tokio::join!(
            accept_server(&acc, s_tcp, Duration::from_secs(5)),
            connect(&h1_cli, "a.example.test", c_tcp, false)
        );
        assert!(s_res.is_err(), "mTLS must still reject client without cert");

        // 3. ACME cert rotation on non-mTLS listener invalidates session resumption tickets!
        let hosts2 = crate::certificates::TlsIndex::build(&[crate::model::TlsHost {
            listener: addr,
            name: "a.example.test".into(),
            ingress: false,
            default: false,
            certificate: Some(Arc::new(cert_a2)),
            client_auth: mtls::Policy::default(),
        }])
        .listener(addr)
        .unwrap()
        .clone();
        let acme2 = crate::acme::AcmeState::new();
        let acc2 = server_acceptor(
            hosts2,
            &make_listener_cfg(addr, TlsPolicy::default()),
            Some(acme2.clone()),
        )
        .unwrap();
        let cli_cfg = insecure_client_config(
            &TlsPolicy::default(),
            vec![b"http/1.1".to_vec()],
            true,
            TLS13_ONLY,
        );
        let do_hs = || async {
            let (s_tcp, c_tcp) = tcp_pair().await;
            let cli_conn = TlsConnector {
                config: cli_cfg.clone(),
            };
            let (s, c) = tokio::join!(
                accept_server(&acc2, s_tcp, Duration::from_secs(5)),
                connect(&cli_conn, "a.example.test", c_tcp, false)
            );
            let mut s = s.unwrap();
            let mut c = c.unwrap();
            let resumed = s.conn().handshake_kind() == Some(rustls::HandshakeKind::Resumed);
            s.write_all(b"x").await.unwrap();
            s.flush().await.unwrap();
            let mut b = [0u8; 1];
            c.read_exact(&mut b).await.unwrap();
            resumed
        };
        assert!(!do_hs().await);
        assert!(do_hs().await);
        let rotated = crate::acme::build_bootstrap_certificate("a.example.test").unwrap();
        acme2.set_issued("a.example.test", rotated);
        assert!(
            !do_hs().await,
            "ACME live cert swap must invalidate prior TLS 1.3 resumption tickets"
        );
    }

    #[tokio::test]
    async fn acme_cert_is_not_substituted_for_unmatched_fallback_or_wildcard_default_host() {
        let (_, _, pub_cert) = crate::certificates::test_self_signed(
            "public.example.test",
            &["public.example.test"],
            &[],
            1,
        );
        let (_, _, adm_cert) = crate::certificates::test_self_signed(
            "admin.example.test",
            &["admin.example.test"],
            &[],
            1,
        );
        let expected_adm_der = adm_cert.leaf_der.clone();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let acme = crate::acme::AcmeState::new();
        acme.set_issued("public.example.test", Arc::new(pub_cert));

        let hosts = crate::certificates::TlsIndex::build(&[crate::model::TlsHost {
            listener: addr,
            name: "_".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(adm_cert)),
            client_auth: mtls::Policy::default(),
        }])
        .listener(addr)
        .unwrap()
        .clone();
        let acc = server_acceptor(
            hosts,
            &make_listener_cfg(addr, TlsPolicy::default()),
            Some(acme),
        )
        .unwrap();

        let (s_tcp, c_tcp) = tcp_pair().await;
        let cli = TlsConnector {
            config: insecure_client_config(
                &TlsPolicy::default(),
                vec![b"http/1.1".to_vec()],
                false,
                TLS13_ONLY,
            ),
        };
        let (s_res, c_res) = tokio::join!(
            accept_server(&acc, s_tcp, Duration::from_secs(5)),
            connect(&cli, "public.example.test", c_tcp, false)
        );
        let _s = s_res.unwrap();
        let Stream::ClientTls(c) = c_res.unwrap() else {
            panic!("expected client TLS stream");
        };
        assert_eq!(
            c.conn().peer_certificates().unwrap()[0].as_ref(),
            expected_adm_der.as_slice(),
            "wildcard/default `_` host must not substitute an unrelated domain's ACME certificate"
        );
    }
}
