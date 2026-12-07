use crate::{model::Listener as ListenerConfig, upstream::Transport};
use anyhow::{Result, ensure};
use openssl::ssl::{
    AlpnError, NameType, SniError, Ssl, SslAcceptor, SslConnector, SslMethod, SslRef, SslVersion,
};
use std::{net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

pub(super) fn acceptor(
    snapshot: &crate::model::RuntimeSnapshot,
    listener: &ListenerConfig,
) -> Result<SslAcceptor> {
    let mut certificates = snapshot.clone();
    certificates.hyper = None;
    certificates.hosts.clear();
    certificates.backends.clear();
    certificates
        .certificates
        .retain(|host| host.listener == listener.address);
    let certificates = Arc::new(certificates);
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    listener.tls_policy.apply_openssl(
        &mut builder,
        false,
        crate::tls_policy::CryptoCapabilities::detect(),
    )?;
    builder.set_read_ahead(true);
    // Userspace OpenSSL outperforms kernel TLS on small keepalive proxy frames.
    #[cfg(target_os = "linux")]
    builder.clear_options(openssl::ssl::SslOptions::from_bits_retain(1 << 3));
    disable_release_buffers(&mut builder);
    let address = listener.address;
    // Selection happens for each handshake, including after Secret removal.
    // A listener with no current certificate must fail closed.
    builder.set_servername_callback(move |ssl, _| {
        install_certificate(ssl, &certificates, address).map_err(|_| SniError::ALERT_FATAL)
    });
    let hosts: Vec<_> = snapshot
        .certificates
        .iter()
        .filter(|c| c.listener == address)
        .collect();
    if hosts.len() == 1 && hosts[0].client_auth.mode == crate::security::mtls::Mode::Off {
        // Each publication owns new ticket keys and an isolated cache. Withdrawn
        // certificates cannot authenticate new connections through an old session.
        let mut session_id = [0; 32];
        openssl::rand::rand_bytes(&mut session_id)?;
        builder.set_session_id_context(&session_id)?;
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::SERVER);
    } else {
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::OFF);
        builder.set_options(openssl::ssl::SslOptions::NO_TICKET);
        // NO_TICKET alone still allows stateful TLS 1.3 tickets.
        builder.set_num_tickets(0)?;
    }
    let protocols: &'static [u8] = if listener.http2 {
        b"\x02h2\x08http/1.1"
    } else {
        b"\x08http/1.1"
    };
    builder.set_alpn_select_callback(move |_, offered| {
        openssl::ssl::select_next_proto(protocols, offered).ok_or(AlpnError::NOACK)
    });
    Ok(builder.build())
}

fn install_certificate(
    ssl: &mut SslRef,
    snapshot: &crate::model::RuntimeSnapshot,
    address: SocketAddr,
) -> Result<()> {
    let name = ssl.servername(NameType::HOST_NAME).unwrap_or("").to_owned();
    let host = snapshot
        .tls_host(address, &name)
        .ok_or_else(|| anyhow::anyhow!("unknown TLS host"))?;
    let cert = host
        .certificate
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("TLS certificate withdrawn"))?;
    cert.valid_time()?;
    host.client_auth.configure(ssl)?;
    ssl.set_certificate(&cert.leaf)?;
    ssl.set_private_key(&cert.key)?;
    for certificate in &cert.chain {
        ssl.add_chain_cert(certificate.clone())?;
    }
    Ok(())
}

pub(super) async fn accept(acceptor: &SslAcceptor, socket: TcpStream) -> Result<SslStream> {
    let ssl = Ssl::new(acceptor.context())?;
    accept_ssl(ssl, socket, Duration::from_secs(10)).await
}

pub(crate) async fn accept_ssl(
    ssl: Ssl,
    socket: TcpStream,
    timeout: Duration,
) -> Result<SslStream> {
    let mut stream = SslStream::new(ssl, socket)?;
    let handshake = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_accept(cx));
    tokio::time::timeout(timeout, handshake).await??;
    Ok(stream)
}

pub(super) fn connector(transport: &Transport) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    transport.tls_policy.apply_openssl(
        &mut builder,
        true,
        crate::tls_policy::CryptoCapabilities::detect(),
    )?;
    builder.set_read_ahead(true);
    // Userspace OpenSSL outperforms kernel TLS on small keepalive proxy frames.
    #[cfg(target_os = "linux")]
    builder.clear_options(openssl::ssl::SslOptions::from_bits_retain(1 << 3));
    disable_release_buffers(&mut builder);
    if let Some(certs) = &transport.ca {
        let mut store = openssl::x509::store::X509StoreBuilder::new()?;
        for certificate in certs.iter() {
            store.add_cert(certificate.clone())?;
        }
        builder.set_cert_store(store.build());
    }
    if let Some((cert, key)) = &transport.identity_pem {
        let mut chain = openssl::x509::X509::stack_from_pem(cert.as_bytes())?.into_iter();
        let leaf = chain
            .next()
            .ok_or_else(|| anyhow::anyhow!("empty client certificate"))?;
        builder.set_certificate(&leaf)?;
        for cert in chain {
            builder.add_extra_chain_cert(cert)?;
        }
        let key = openssl::pkey::PKey::private_key_from_pem(key.as_bytes())?;
        builder.set_private_key(&key)?;
        builder.check_private_key()?;
    }
    builder.set_alpn_protos(match transport.protocol {
        crate::upstream::Protocol::Http1 => b"\x08http/1.1",
        crate::upstream::Protocol::Http2 => b"\x02h2",
        crate::upstream::Protocol::Auto => b"\x02h2\x08http/1.1",
    })?;
    Ok(builder.build())
}

pub(super) async fn connect(
    connector: &SslConnector,
    name: &str,
    socket: TcpStream,
    require_h2: bool,
) -> Result<Stream> {
    let ssl = connector.configure()?.into_ssl(name)?;
    let mut stream = SslStream::new(ssl, socket)?;
    futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_connect(cx)).await?;
    ensure!(
        !require_h2 || stream.ssl().selected_alpn_protocol() == Some(b"h2"),
        "upstream did not negotiate required HTTP/2"
    );
    Ok(Stream::Tls(Box::new(stream)))
}

#[cfg(unix)]
pub(crate) use socket::SocketSslStream as SslStream;
#[cfg(not(unix))]
pub(crate) type SslStream = tokio_openssl::SslStream<TcpStream>;

#[cfg(unix)]
mod socket {
    use super::clear_errors;
    use anyhow::{Result, ensure};
    use openssl::ssl::{Ssl, SslRef};
    use std::{
        io,
        os::fd::AsRawFd,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
        net::TcpStream,
    };

    const SSL_ERROR_SSL: libc::c_int = 1;
    const SSL_ERROR_WANT_READ: libc::c_int = 2;
    const SSL_ERROR_WANT_WRITE: libc::c_int = 3;
    const SSL_ERROR_SYSCALL: libc::c_int = 5;
    const SSL_ERROR_ZERO_RETURN: libc::c_int = 6;

    unsafe extern "C" {
        fn SSL_set_fd(ssl: *mut libc::c_void, fd: libc::c_int) -> libc::c_int;
        fn SSL_accept(ssl: *mut libc::c_void) -> libc::c_int;
        fn SSL_connect(ssl: *mut libc::c_void) -> libc::c_int;
        fn SSL_shutdown(ssl: *mut libc::c_void) -> libc::c_int;
        fn SSL_read_ex(
            ssl: *mut libc::c_void,
            buf: *mut libc::c_void,
            num: usize,
            readbytes: *mut usize,
        ) -> libc::c_int;
        fn SSL_write_ex(
            ssl: *mut libc::c_void,
            buf: *const libc::c_void,
            num: usize,
            written: *mut usize,
        ) -> libc::c_int;
        fn SSL_get_error(ssl: *mut libc::c_void, ret: libc::c_int) -> libc::c_int;
        fn SSL_has_pending(ssl: *const libc::c_void) -> libc::c_int;
    }

    pub(crate) struct SocketSslStream {
        // Drop `Ssl` before `TcpStream` so OpenSSL frees state while the fd is still open.
        ssl: Ssl,
        tcp: TcpStream,
    }

    #[derive(Copy, Clone)]
    enum Want {
        Read,
        Write,
    }

    enum Step<T> {
        Done(T),
        ZeroReturn,
        Want(Want),
    }

    #[inline]
    fn ssl_ptr(ssl: &SslRef) -> *mut libc::c_void {
        // `SslRef` is a `foreign_types::Opaque` zero-sized wrapper whose address is `*mut SSL`.
        std::ptr::from_ref(ssl).cast_mut().cast()
    }

    #[cold]
    #[inline(never)]
    fn ssl_error(ssl: &SslRef, ret: libc::c_int) -> io::Error {
        let code = unsafe { SSL_get_error(ssl_ptr(ssl), ret) };
        match code {
            SSL_ERROR_SYSCALL => {
                let os = io::Error::last_os_error();
                if os.raw_os_error() == Some(0) {
                    io::ErrorKind::UnexpectedEof.into()
                } else {
                    os
                }
            }
            SSL_ERROR_SSL => io::Error::other(openssl::error::ErrorStack::get()),
            SSL_ERROR_ZERO_RETURN => io::ErrorKind::UnexpectedEof.into(),
            other => io::Error::other(format!("OpenSSL error {other}")),
        }
    }

    #[inline]
    fn classify<T>(
        ssl: &SslRef,
        ret: libc::c_int,
        val: T,
        interest: Interest,
    ) -> io::Result<Step<T>> {
        if ret > 0 {
            return Ok(Step::Done(val));
        }
        let code = unsafe { SSL_get_error(ssl_ptr(ssl), ret) };
        match code {
            SSL_ERROR_ZERO_RETURN => Ok(Step::ZeroReturn),
            SSL_ERROR_WANT_READ => {
                if interest == Interest::READABLE {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                } else {
                    Ok(Step::Want(Want::Read))
                }
            }
            SSL_ERROR_WANT_WRITE => {
                if interest == Interest::WRITABLE {
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                } else {
                    Ok(Step::Want(Want::Write))
                }
            }
            _ => Err(ssl_error(ssl, ret)),
        }
    }

    impl SocketSslStream {
        pub(super) fn new(ssl: Ssl, tcp: TcpStream) -> Result<Self> {
            let rc = unsafe { SSL_set_fd(ssl_ptr(&ssl), tcp.as_raw_fd()) };
            ensure!(rc == 1, "SSL_set_fd failed");
            Ok(Self { ssl, tcp })
        }

        pub fn ssl(&self) -> &SslRef {
            &self.ssl
        }

        pub fn get_ref(&self) -> &TcpStream {
            &self.tcp
        }

        fn drive<T>(
            &self,
            cx: &mut Context<'_>,
            mut wait_write: bool,
            mut op: impl FnMut(&SslRef, Interest) -> io::Result<Step<T>>,
        ) -> Poll<io::Result<Option<T>>> {
            loop {
                let interest = if wait_write {
                    Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                match self.tcp.try_io(interest, || {
                    clear_errors();
                    op(&self.ssl, interest)
                }) {
                    Ok(Step::Done(v)) => return Poll::Ready(Ok(Some(v))),
                    Ok(Step::ZeroReturn) => return Poll::Ready(Ok(None)),
                    Ok(Step::Want(Want::Read)) => match self.tcp.poll_read_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => wait_write = false,
                    },
                    Ok(Step::Want(Want::Write)) => match self.tcp.poll_write_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => wait_write = true,
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let ready = if wait_write {
                            self.tcp.poll_write_ready(cx)
                        } else {
                            self.tcp.poll_read_ready(cx)
                        };
                        match ready {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }

        pub(super) fn poll_accept(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            match self.drive(cx, false, |ssl, interest| {
                let ret = unsafe { SSL_accept(ssl_ptr(ssl)) };
                classify(ssl, ret, (), interest)
            }) {
                Poll::Ready(Ok(Some(()))) => Poll::Ready(Ok(())),
                Poll::Ready(Ok(None)) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }

        pub(super) fn poll_connect(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            match self.drive(cx, true, |ssl, interest| {
                let ret = unsafe { SSL_connect(ssl_ptr(ssl)) };
                classify(ssl, ret, (), interest)
            }) {
                Poll::Ready(Ok(Some(()))) => Poll::Ready(Ok(())),
                Poll::Ready(Ok(None)) => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl AsyncRead for SocketSslStream {
        #[inline]
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let unfilled = unsafe { buf.unfilled_mut() };
            if unfilled.is_empty() {
                return Poll::Ready(Ok(()));
            }
            if self.ssl.pending() > 0 {
                clear_errors();
                let mut nread = 0usize;
                let ret = unsafe {
                    SSL_read_ex(
                        ssl_ptr(&self.ssl),
                        unfilled.as_mut_ptr().cast(),
                        unfilled.len(),
                        &mut nread,
                    )
                };
                if ret > 0 {
                    unsafe { buf.assume_init(nread) };
                    buf.advance(nread);
                    return Poll::Ready(Ok(()));
                }
            }
            // Fast path: attempt a direct read through try_io; on a short TLS record read
            // where OpenSSL has no remaining buffered or decrypted bytes, clear Tokio's
            // userspace READABLE bit (ABA-safe via readiness tick) to avoid a redundant
            // follow-up SSL_read_ex -> read() -> EAGAIN syscall on every keepalive request.
            let mut short_read = 0usize;
            let cap = unfilled.len();
            let mut wait_write = false;
            loop {
                let interest = if wait_write {
                    Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                match self.tcp.try_io(interest, || {
                    clear_errors();
                    let mut nread = 0usize;
                    let ret = unsafe {
                        SSL_read_ex(
                            ssl_ptr(&self.ssl),
                            unfilled.as_mut_ptr().cast(),
                            cap,
                            &mut nread,
                        )
                    };
                    if ret > 0 {
                        if !wait_write
                            && nread < cap
                            && nread < 16384
                            && unsafe { SSL_has_pending(ssl_ptr(&self.ssl)) } == 0
                        {
                            short_read = nread;
                            return Err(io::Error::from(io::ErrorKind::WouldBlock));
                        }
                        return Ok(Step::Done(nread));
                    }
                    classify(&self.ssl, ret, nread, interest)
                }) {
                    Ok(Step::Done(nread)) => {
                        unsafe { buf.assume_init(nread) };
                        buf.advance(nread);
                        return Poll::Ready(Ok(()));
                    }
                    Ok(Step::ZeroReturn) => return Poll::Ready(Ok(())),
                    Ok(Step::Want(Want::Read)) => match self.tcp.poll_read_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => wait_write = false,
                    },
                    Ok(Step::Want(Want::Write)) => match self.tcp.poll_write_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => wait_write = true,
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if short_read > 0 {
                            unsafe { buf.assume_init(short_read) };
                            buf.advance(short_read);
                            return Poll::Ready(Ok(()));
                        }
                        let ready = if wait_write {
                            self.tcp.poll_write_ready(cx)
                        } else {
                            self.tcp.poll_read_ready(cx)
                        };
                        match ready {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }

    impl AsyncWrite for SocketSslStream {
        #[inline]
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            match self.drive(cx, true, |ssl, interest| {
                let mut written = 0usize;
                let ret = unsafe {
                    SSL_write_ex(ssl_ptr(ssl), buf.as_ptr().cast(), buf.len(), &mut written)
                };
                classify(ssl, ret, written, interest)
            }) {
                Poll::Ready(Ok(Some(n))) => Poll::Ready(Ok(n)),
                Poll::Ready(Ok(None)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }

        #[inline]
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.tcp).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.drive(cx, true, |ssl, interest| {
                let ret = unsafe { SSL_shutdown(ssl_ptr(ssl)) };
                if ret >= 0 {
                    Ok(Step::Done(()))
                } else {
                    classify(ssl, ret, (), interest)
                }
            }) {
                Poll::Ready(Ok(_)) => Pin::new(&mut self.tcp).poll_shutdown(cx),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
}

pub(crate) enum Stream {
    Plain(TcpStream),
    Tls(Box<SslStream>),
}

#[inline]
fn disable_release_buffers(builder: &mut openssl::ssl::SslContextBuilder) {
    unsafe extern "C" {
        fn SSL_CTX_ctrl(
            ctx: *mut libc::c_void,
            cmd: libc::c_int,
            larg: libc::c_long,
            parg: *mut libc::c_void,
        ) -> libc::c_long;
    }
    const SSL_CTRL_CLEAR_MODE: libc::c_int = 78;
    // Keep OpenSSL read/write buffers allocated across keepalive requests.
    unsafe {
        SSL_CTX_ctrl(
            builder.as_ptr().cast(),
            SSL_CTRL_CLEAR_MODE,
            openssl::ssl::SslMode::RELEASE_BUFFERS.bits() as libc::c_long,
            std::ptr::null_mut(),
        );
    }
}

#[inline]
fn clear_errors() {
    // OpenSSL <= 3.x consults the thread-local error queue in SSL_get_error.
    // Other tasks can leave crypto errors between polls of the same TLS stream.
    unsafe extern "C" {
        fn ERR_peek_error() -> libc::c_ulong;
        fn ERR_clear_error();
    }
    // Check before clearing to avoid draining or allocating when empty.
    unsafe {
        if ERR_peek_error() != 0 {
            ERR_clear_error();
        }
    }
}
impl Stream {
    pub fn reset_on_drop(&self) {
        let stream = match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => stream.get_ref(),
        };
        // An expired final flush must discard queued bytes rather than let the
        // kernel deliver them after close. No linger policy changes on success.
        #[allow(deprecated)]
        let _ = stream.set_linger(Some(std::time::Duration::ZERO));
    }
    pub fn h2(&self) -> bool {
        matches!(self, Self::Tls(s) if s.ssl().selected_alpn_protocol() == Some(b"h2"))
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
            Self::Tls(s) => {
                #[cfg(not(unix))]
                clear_errors();
                Pin::new(s.as_mut()).poll_read(cx, buf)
            }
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
            Self::Tls(s) => {
                #[cfg(not(unix))]
                clear_errors();
                Pin::new(s.as_mut()).poll_write(cx, buf)
            }
        }
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => {
                #[cfg(not(unix))]
                clear_errors();
                let mut iter = bufs.iter().filter(|b| !b.is_empty());
                let Some(first) = iter.next() else {
                    return Pin::new(s.as_mut()).poll_write(cx, &[]);
                };
                let Some(second) = iter.next() else {
                    return Pin::new(s.as_mut()).poll_write(cx, first);
                };
                // Coalesce multi-buffer writes (e.g. HTTP headers + body) into
                // a single TLS record and SSL_write call up to 16 KiB without zero-init.
                const RECORD_BUF: usize = 16 * 1024;
                if first.len() >= RECORD_BUF {
                    return Pin::new(s.as_mut()).poll_write(cx, first);
                }
                let mut scratch = std::mem::MaybeUninit::<[u8; RECORD_BUF]>::uninit();
                let dst = scratch.as_mut_ptr().cast::<u8>();
                // Safety: `first.len() < RECORD_BUF`, and `filled` never exceeds `RECORD_BUF`.
                let written = unsafe {
                    std::ptr::copy_nonoverlapping(first.as_ptr(), dst, first.len());
                    let mut filled = first.len();
                    for slice in std::iter::once(second).chain(iter) {
                        let take = slice.len().min(RECORD_BUF - filled);
                        if take == 0 {
                            break;
                        }
                        std::ptr::copy_nonoverlapping(slice.as_ptr(), dst.add(filled), take);
                        filled += take;
                        if filled == RECORD_BUF {
                            break;
                        }
                    }
                    std::slice::from_raw_parts(dst, filled)
                };
                Pin::new(s.as_mut()).poll_write(cx, written)
            }
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(_) => true,
        }
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll};

    #[tokio::test]
    async fn unrelated_crypto_error_does_not_close_a_waiting_tls_connection() {
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut certificate = openssl::x509::X509::builder().unwrap();
        certificate.set_version(2).unwrap();
        certificate.set_subject_name(&name).unwrap();
        certificate.set_issuer_name(&name).unwrap();
        certificate.set_pubkey(&key).unwrap();
        certificate
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        certificate
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        certificate
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let certificate = certificate.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, _) = listener.accept().await.unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(openssl::ssl::SslVerifyMode::NONE);
        let connector = connector.build();
        let (server, client) = tokio::join!(
            accept(&acceptor, socket),
            connect(&connector, "localhost", client, false)
        );
        let mut stream = Stream::Tls(Box::new(server.unwrap()));
        let client = client.unwrap();
        let waker = futures::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut buffer = [0; 1];
        let mut read = ReadBuf::new(&mut buffer);
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );

        let errors = openssl::x509::X509::from_pem(b"invalid certificate").unwrap_err();
        errors.put();
        let result = Pin::new(&mut stream).poll_read(&mut cx, &mut read);
        assert!(matches!(result, Poll::Pending), "{result:?}");
        drop(client);
    }

    fn localhost_cert() -> (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
        crate::model::Certificate,
    ) {
        let key =
            openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = openssl::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = openssl::x509::X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = openssl::x509::extension::SubjectAlternativeName::new()
            .dns("localhost")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder
            .sign(&key, openssl::hash::MessageDigest::sha256())
            .unwrap();
        let cert = builder.build();
        let pem = cert.to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();
        let model_cert = crate::model::Certificate::parse(&pem, &key_pem).unwrap();
        (cert, key, model_cert)
    }

    async fn openssl_handshake_pair(
        server_policy: crate::tls_policy::TlsPolicy,
        client_groups: &str,
        client_max_ver: Option<SslVersion>,
    ) -> Result<Option<&'static str>> {
        let (_, _, cert) = localhost_cert();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener_cfg = crate::model::Listener {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: server_policy,
        };
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener_cfg.clone()]);
        snapshot.certificates.push(crate::model::TlsHost {
            listener: addr,
            name: "localhost".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(cert)),
            client_auth: crate::security::mtls::Policy::default(),
        });
        let acceptor = acceptor(&snapshot, &listener_cfg)?;
        let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = sock.local_addr().unwrap();
        let client_tcp = TcpStream::connect(bound).await.unwrap();
        let (server_tcp, _) = sock.accept().await.unwrap();

        let mut conn_builder = SslConnector::builder(SslMethod::tls())?;
        conn_builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        conn_builder.set_groups_list(client_groups)?;
        if let Some(ver) = client_max_ver {
            conn_builder.set_max_proto_version(Some(ver))?;
        }
        let connector = conn_builder.build();
        let (srv, cli) = tokio::join!(
            accept(&acceptor, server_tcp),
            connect(&connector, "localhost", client_tcp, false)
        );
        let srv = srv?;
        let _cli = cli?;
        Ok(crate::tls_policy::openssl_negotiated_group(srv.ssl()))
    }

    #[tokio::test]
    async fn openssl_four_mode_pqc_handshakes_and_upstream_dual_key_share() {
        let caps = crate::tls_policy::CryptoCapabilities::detect();
        if !caps.openssl_pqc_ready() {
            return;
        }
        use crate::tls_policy::{PqcMode, TlsPolicy};

        // 1. Preferred + PQC client -> X25519MLKEM768
        let g1 = openssl_handshake_pair(
            TlsPolicy {
                pqc: PqcMode::Preferred,
                groups: None,
            },
            "X25519MLKEM768:X25519",
            None,
        )
        .await
        .unwrap();
        assert_eq!(g1, Some("X25519MLKEM768"));

        // 2. Preferred + classic X25519 client -> fallback X25519
        let g2 = openssl_handshake_pair(
            TlsPolicy {
                pqc: PqcMode::Preferred,
                groups: None,
            },
            "X25519",
            None,
        )
        .await
        .unwrap();
        assert_eq!(g2, Some("X25519"));

        // 3. Required + classic X25519 client -> rejected, and TLS 1.2 DHE downgrade also rejected
        assert!(
            openssl_handshake_pair(
                TlsPolicy {
                    pqc: PqcMode::Required,
                    groups: None,
                },
                "X25519",
                None,
            )
            .await
            .is_err()
        );
        assert!(
            openssl_handshake_pair(
                TlsPolicy {
                    pqc: PqcMode::Required,
                    groups: None,
                },
                "X25519MLKEM768:X25519",
                Some(SslVersion::TLS1_2),
            )
            .await
            .is_err()
        );

        // 4. Disabled + PQC client -> classical X25519 only
        let g4 = openssl_handshake_pair(
            TlsPolicy {
                pqc: PqcMode::Disabled,
                groups: None,
            },
            "X25519MLKEM768:X25519",
            None,
        )
        .await
        .unwrap();
        assert_eq!(g4, Some("X25519"));

        // 5. Upstream connector dual key_share against both PQC and classical servers
        let (cert, key, _) = localhost_cert();
        let mut transport = Transport::default();
        transport
            .set_ca(String::from_utf8(cert.to_pem().unwrap()).unwrap())
            .unwrap();
        let upstream_conn = connector(&transport).unwrap();
        for (srv_groups, expected_group) in [
            ("X25519MLKEM768:X25519", "X25519MLKEM768"),
            ("X25519", "X25519"),
        ] {
            let sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cli_tcp = TcpStream::connect(sock.local_addr().unwrap())
                .await
                .unwrap();
            let (srv_tcp, _) = sock.accept().await.unwrap();
            let mut srv_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            srv_b.set_certificate(&cert).unwrap();
            srv_b.set_private_key(&key).unwrap();
            srv_b.set_groups_list(srv_groups).unwrap();
            let srv_a = srv_b.build();
            let (srv, cli) = tokio::join!(
                accept(&srv_a, srv_tcp),
                connect(&upstream_conn, "localhost", cli_tcp, false)
            );
            let _ = srv.unwrap();
            let Stream::Tls(cli_tls) = cli.unwrap() else {
                panic!("expected TLS stream");
            };
            assert_eq!(
                crate::tls_policy::openssl_negotiated_group(cli_tls.ssl()),
                Some(expected_group)
            );
        }
    }
}
