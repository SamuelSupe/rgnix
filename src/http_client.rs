//! Internal lightweight HTTP/1.1 + HTTP/2 + TLS client built directly on rgnix's
//! vendored `hyper`, `hyper-util`, `http-body-util`, `rustls`, and `tokio-rustls`.
//!
//! Replaces `reqwest` so rgnix ships a single `hyper` stack, reuses the cached
//! native root CA store from [`crate::tls_policy`], enforces no-redirect by
//! construction, and keeps DNS pinning / SSRF protections explicit.

use bytes::{Buf, Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::Body as _;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ipnet::IpNet;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

pub use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version, header};
pub use url::Url;

/// Redirect policy namespace kept for call-site clarity.
///
/// `crate::http_client` never follows HTTP redirects automatically so callers
/// must explicitly validate redirect targets against SSRF rules.
pub mod redirect {
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Policy;

    impl Policy {
        pub const fn none() -> Self {
            Self
        }
    }
}

/// Error returned by [`ClientBuilder`], [`Client`], [`RequestBuilder`], and [`Response`].
#[derive(Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    url: Option<String>,
    status: Option<StatusCode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ErrorKind {
    Builder,
    Connect,
    Timeout,
    Request,
    Body,
    Status,
}

impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            url: None,
            status: None,
        }
    }

    fn status_err(status: StatusCode, url: &str) -> Self {
        Self {
            kind: ErrorKind::Status,
            message: format!("HTTP status error ({status})"),
            url: Some(url.to_owned()),
            status: Some(status),
        }
    }

    pub fn without_url(mut self) -> Self {
        self.url = None;
        self
    }

    fn from_hyper(err: hyper_util::client::legacy::Error) -> Self {
        let msg = if let Some(src) = std::error::Error::source(&err) {
            format!("{err}: {src}")
        } else {
            err.to_string()
        };
        if has_connect_timeout(&err) {
            return Self::new(ErrorKind::Timeout, msg);
        }
        let kind = if err.is_connect() {
            ErrorKind::Connect
        } else {
            ErrorKind::Request
        };
        Self::new(kind, msg)
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == ErrorKind::Timeout
    }

    pub fn is_connect(&self) -> bool {
        self.kind == ErrorKind::Connect
    }

    pub fn status(&self) -> Option<StatusCode> {
        self.status
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if let Some(url) = &self.url {
            write!(f, " for url ({url})")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

fn has_connect_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.downcast_ref::<ConnectTimeoutError>().is_some()
            || e.downcast_ref::<tokio::time::error::Elapsed>().is_some()
        {
            return true;
        }
        if let Some(io_err) = e.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::TimedOut
        {
            return true;
        }
        cur = e.source();
    }
    false
}

/// X.509 CA certificate parsed from PEM.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
}

impl Certificate {
    /// Parses one or more PEM-encoded X.509 certificates.
    pub fn from_pem_bundle(pem: &[u8]) -> Result<Vec<Self>, Error> {
        let certs = openssl::x509::X509::stack_from_pem(pem)
            .map_err(|e| Error::new(ErrorKind::Builder, format!("invalid PEM bundle: {e}")))?;
        if certs.is_empty() {
            return Err(Error::new(
                ErrorKind::Builder,
                "PEM bundle contains no certificates",
            ));
        }
        certs
            .into_iter()
            .map(|c| {
                c.to_der()
                    .map(|der| Self { der })
                    .map_err(|e| Error::new(ErrorKind::Builder, format!("encode cert DER: {e}")))
            })
            .collect()
    }
}

/// Client mTLS certificate chain and private key parsed from PEM.
#[derive(Clone)]
pub struct Identity {
    cert_chain_der: Vec<Vec<u8>>,
    key_pkcs8_der: Vec<u8>,
}

impl Identity {
    /// Parses a concatenated PEM buffer containing the client certificate chain and private key.
    pub fn from_pem(pem: &[u8]) -> Result<Self, Error> {
        let certs = openssl::x509::X509::stack_from_pem(pem)
            .map_err(|e| Error::new(ErrorKind::Builder, format!("invalid identity PEM: {e}")))?;
        if certs.is_empty() {
            return Err(Error::new(
                ErrorKind::Builder,
                "identity PEM contains no certificates",
            ));
        }
        let mut cert_chain_der = Vec::with_capacity(certs.len());
        for c in certs {
            cert_chain_der
                .push(c.to_der().map_err(|e| {
                    Error::new(ErrorKind::Builder, format!("encode cert DER: {e}"))
                })?);
        }
        let key = openssl::pkey::PKey::private_key_from_pem(pem).map_err(|e| {
            Error::new(ErrorKind::Builder, format!("invalid identity key PEM: {e}"))
        })?;
        let key_pkcs8_der = key.private_key_to_pkcs8().map_err(|e| {
            Error::new(ErrorKind::Builder, format!("encode private key PKCS8: {e}"))
        })?;
        Ok(Self {
            cert_chain_der,
            key_pkcs8_der,
        })
    }
}

/// Trait converting string slices, owned strings, and `url::Url` values into a validated URL.
pub trait IntoUrl {
    fn into_url(self) -> Result<Url, Error>;
}

impl IntoUrl for Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self)
    }
}

impl IntoUrl for &Url {
    fn into_url(self) -> Result<Url, Error> {
        Ok(self.clone())
    }
}

impl IntoUrl for &str {
    fn into_url(self) -> Result<Url, Error> {
        Url::parse(self).map_err(|e| Error::new(ErrorKind::Request, format!("invalid URL: {e}")))
    }
}

impl IntoUrl for String {
    fn into_url(self) -> Result<Url, Error> {
        self.as_str().into_url()
    }
}

impl IntoUrl for &String {
    fn into_url(self) -> Result<Url, Error> {
        self.as_str().into_url()
    }
}

#[derive(Clone, Debug)]
struct ProxyEndpoint {
    host: String,
    port: u16,
    basic_auth: Option<HeaderValue>,
}

#[derive(Clone, Debug)]
enum NoProxyRule {
    Any,
    Cidr(IpNet, Option<u16>),
    Ip(IpAddr, Option<u16>),
    DomainSuffix(String, Option<u16>),
}

#[derive(Clone, Debug, Default)]
struct EnvProxyConfig {
    http_proxy: Option<ProxyEndpoint>,
    https_proxy: Option<ProxyEndpoint>,
    no_proxy: Vec<NoProxyRule>,
}

impl EnvProxyConfig {
    fn from_env() -> Self {
        let env_nonempty = |keys: &[&str]| -> Option<String> {
            for k in keys {
                if let Ok(v) = std::env::var(k) {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_owned());
                    }
                }
            }
            None
        };
        let all = env_nonempty(&["ALL_PROXY", "all_proxy"]).and_then(|s| parse_proxy_endpoint(&s));
        let http_proxy = env_nonempty(&["HTTP_PROXY", "http_proxy"])
            .and_then(|s| parse_proxy_endpoint(&s))
            .or_else(|| all.clone());
        let https_proxy = env_nonempty(&["HTTPS_PROXY", "https_proxy"])
            .and_then(|s| parse_proxy_endpoint(&s))
            .or(all);
        let no_proxy = env_nonempty(&["NO_PROXY", "no_proxy"])
            .map(|s| parse_no_proxy_rules(&s))
            .unwrap_or_default();
        Self {
            http_proxy,
            https_proxy,
            no_proxy,
        }
    }

    fn proxy_for(&self, is_https: bool, host: &str, port: u16) -> Option<&ProxyEndpoint> {
        let candidate = if is_https {
            self.https_proxy.as_ref()
        } else {
            self.http_proxy.as_ref()
        }?;
        if self.matches_no_proxy(host, port) {
            return None;
        }
        Some(candidate)
    }

    fn matches_no_proxy(&self, host: &str, port: u16) -> bool {
        let bare = strip_ipv6_brackets(host)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let parsed_ip = bare.parse::<IpAddr>().ok();
        for rule in &self.no_proxy {
            match rule {
                NoProxyRule::Any => return true,
                NoProxyRule::Cidr(net, rule_port) => {
                    if rule_port.is_none_or(|p| p == port)
                        && parsed_ip.is_some_and(|ip| net.contains(&ip))
                    {
                        return true;
                    }
                }
                NoProxyRule::Ip(ip, rule_port) => {
                    if rule_port.is_none_or(|p| p == port) && parsed_ip == Some(*ip) {
                        return true;
                    }
                }
                NoProxyRule::DomainSuffix(suffix, rule_port) => {
                    if rule_port.is_none_or(|p| p == port)
                        && (bare == *suffix
                            || (bare.len() > suffix.len()
                                && bare.ends_with(suffix.as_str())
                                && bare.as_bytes()[bare.len() - suffix.len() - 1] == b'.'))
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn parse_proxy_endpoint(raw: &str) -> Option<ProxyEndpoint> {
    let normalized = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("http://{raw}")
    };
    let parsed = Url::parse(&normalized).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = strip_ipv6_brackets(parsed.host_str()?).to_owned();
    let port = parsed.port_or_known_default()?;
    let basic_auth = if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = percent_encoding::percent_decode_str(parsed.username()).decode_utf8_lossy();
        let pass = parsed
            .password()
            .map(|p| percent_encoding::percent_decode_str(p).decode_utf8_lossy())
            .unwrap_or_default();
        let b64 = openssl::base64::encode_block(format!("{user}:{pass}").as_bytes());
        let mut hv = HeaderValue::from_str(&format!("Basic {b64}")).ok()?;
        hv.set_sensitive(true);
        Some(hv)
    } else {
        None
    };
    Some(ProxyEndpoint {
        host,
        port,
        basic_auth,
    })
}

fn parse_no_proxy_rules(raw: &str) -> Vec<NoProxyRule> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let token = item.trim();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            out.push(NoProxyRule::Any);
            continue;
        }
        // Split optional :port (handling bracketed IPv6 like [::1]:8080)
        let (host_part, port) = if let Some(rest) = token.strip_prefix('[') {
            if let Some((addr, after)) = rest.split_once(']') {
                let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
                (addr, port)
            } else {
                (token, None)
            }
        } else if token.matches(':').count() == 1 {
            if let Some((h, p)) = token.rsplit_once(':')
                && let Ok(port) = p.parse::<u16>()
            {
                (h, Some(port))
            } else {
                (token, None)
            }
        } else {
            (token, None)
        };
        if let Ok(net) = host_part.parse::<IpNet>() {
            out.push(NoProxyRule::Cidr(net, port));
        } else if let Ok(ip) = host_part.parse::<IpAddr>() {
            out.push(NoProxyRule::Ip(ip, port));
        } else {
            let suffix = host_part
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if !suffix.is_empty() {
                out.push(NoProxyRule::DomainSuffix(suffix, port));
            }
        }
    }
    out
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

#[derive(Debug)]
struct ConnectTimeoutError;

impl fmt::Display for ConnectTimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HTTP connection timed out")
    }
}

impl std::error::Error for ConnectTimeoutError {}

#[derive(Debug)]
enum ConnectError {
    Invalid(String),
    Timeout,
    Io(io::Error),
    Tls(String),
    Proxy(String),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(s) => f.write_str(s),
            Self::Timeout => f.write_str("HTTP connection timed out"),
            Self::Io(e) => write!(f, "TCP connect failed: {e}"),
            Self::Tls(s) => write!(f, "TLS handshake failed: {s}"),
            Self::Proxy(s) => write!(f, "HTTP proxy connect failed: {s}"),
        }
    }
}

impl std::error::Error for ConnectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Timeout => Some(&ConnectTimeoutError),
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

enum TlsMode {
    Disabled,
    Eager(Arc<rustls::ClientConfig>),
    LazyNative {
        alpn: Vec<Vec<u8>>,
        slot: OnceLock<Result<Arc<rustls::ClientConfig>, String>>,
    },
}

impl TlsMode {
    fn get(&self) -> Result<Arc<rustls::ClientConfig>, ConnectError> {
        match self {
            Self::Disabled => Err(ConnectError::Tls(
                "TLS is disabled on this HTTP client".into(),
            )),
            Self::Eager(cfg) => Ok(cfg.clone()),
            Self::LazyNative { alpn, slot } => slot
                .get_or_init(|| {
                    crate::tls_policy::build_http_client_tls_config(true, &[], None, alpn.clone())
                        .map(Arc::new)
                        .map_err(|e| e.to_string())
                })
                .clone()
                .map_err(ConnectError::Tls),
        }
    }
}

#[derive(Clone)]
struct HyperConnector {
    tls: Arc<TlsMode>,
    overrides: Arc<HashMap<String, Vec<SocketAddr>>>,
    connect_timeout: Option<Duration>,
    proxy: Option<Arc<EnvProxyConfig>>,
}

enum MaybeHttpsStreamInner {
    Http(TokioIo<TcpStream>),
    Https(TokioIo<Box<TlsStream<TcpStream>>>),
}

struct MaybeHttpsStream {
    inner: MaybeHttpsStreamInner,
    is_proxied: bool,
    negotiated_h2: bool,
}

impl Connection for MaybeHttpsStream {
    fn connected(&self) -> Connected {
        let mut c = Connected::new();
        if self.is_proxied {
            c = c.proxy(true);
        }
        if self.negotiated_h2 {
            c = c.negotiated_h2();
        }
        c
    }
}

impl hyper::rt::Read for MaybeHttpsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            MaybeHttpsStreamInner::Http(io) => Pin::new(io).poll_read(cx, buf),
            MaybeHttpsStreamInner::Https(io) => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for MaybeHttpsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            MaybeHttpsStreamInner::Http(io) => Pin::new(io).poll_write(cx, buf),
            MaybeHttpsStreamInner::Https(io) => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            MaybeHttpsStreamInner::Http(io) => Pin::new(io).poll_flush(cx),
            MaybeHttpsStreamInner::Https(io) => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().inner {
            MaybeHttpsStreamInner::Http(io) => Pin::new(io).poll_shutdown(cx),
            MaybeHttpsStreamInner::Https(io) => Pin::new(io).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.inner {
            MaybeHttpsStreamInner::Http(io) => io.is_write_vectored(),
            MaybeHttpsStreamInner::Https(io) => io.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().inner {
            MaybeHttpsStreamInner::Http(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            MaybeHttpsStreamInner::Https(io) => Pin::new(io).poll_write_vectored(cx, bufs),
        }
    }
}

async fn connect_tcp_addrs(addrs: &[SocketAddr]) -> Result<TcpStream, ConnectError> {
    let mut last_err: Option<io::Error> = None;
    for &addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    Err(ConnectError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved addresses")
    })))
}

async fn connect_tcp_host(
    host: &str,
    port: u16,
    overrides: &HashMap<String, Vec<SocketAddr>>,
) -> Result<TcpStream, ConnectError> {
    let key = host.to_ascii_lowercase();
    if let Some(pinned) = overrides.get(&key) {
        let resolved: Vec<SocketAddr> = pinned
            .iter()
            .map(|a| {
                if a.port() == 0 {
                    SocketAddr::new(a.ip(), port)
                } else {
                    *a
                }
            })
            .collect();
        return connect_tcp_addrs(&resolved).await;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return connect_tcp_addrs(&[SocketAddr::new(ip, port)]).await;
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(ConnectError::Io)?
        .collect();
    connect_tcp_addrs(&addrs).await
}

async fn establish_connect_tunnel(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    basic_auth: Option<&HeaderValue>,
) -> Result<(), ConnectError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = basic_auth
        && let Ok(auth_str) = auth.to_str()
    {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth_str);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(ConnectError::Io)?;
    stream.flush().await.map_err(ConnectError::Io)?;

    // Read response headers byte-by-byte up to `\r\n\r\n` so we never over-read
    // any tunneled TLS bytes.
    const MAX_PROXY_HDR: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_PROXY_HDR {
        let n = stream.read(&mut byte).await.map_err(ConnectError::Io)?;
        if n == 0 {
            return Err(ConnectError::Proxy(
                "EOF while reading CONNECT response".into(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            let status_line = std::str::from_utf8(&buf)
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            let code = status_line
                .split_ascii_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if (200..300).contains(&code) {
                return Ok(());
            }
            return Err(ConnectError::Proxy(format!(
                "CONNECT tunnel rejected: {status_line}"
            )));
        }
    }
    Err(ConnectError::Proxy(
        "CONNECT response headers exceeded 16 KiB".into(),
    ))
}

impl HyperConnector {
    async fn connect_uri(self, uri: http::Uri) -> Result<MaybeHttpsStream, ConnectError> {
        let is_https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(ConnectError::Invalid(format!(
                    "unsupported URL scheme: {}",
                    other.unwrap_or("<missing>")
                )));
            }
        };
        let raw_host = uri
            .host()
            .ok_or_else(|| ConnectError::Invalid("URI missing host".into()))?;
        let host = strip_ipv6_brackets(raw_host).to_owned();
        let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
        let proxy = self
            .proxy
            .as_deref()
            .and_then(|cfg| cfg.proxy_for(is_https, &host, port))
            .cloned();

        let connect_timeout = self.connect_timeout;
        let connect_fut = async move {
            if let Some(proxy_ep) = proxy {
                let mut tcp =
                    connect_tcp_host(&proxy_ep.host, proxy_ep.port, &HashMap::new()).await?;
                if !is_https {
                    return Ok(MaybeHttpsStream {
                        inner: MaybeHttpsStreamInner::Http(TokioIo::new(tcp)),
                        is_proxied: true,
                        negotiated_h2: false,
                    });
                }
                establish_connect_tunnel(&mut tcp, &host, port, proxy_ep.basic_auth.as_ref())
                    .await?;
                return self.upgrade_tls(tcp, &host).await;
            }
            let tcp = connect_tcp_host(&host, port, &self.overrides).await?;
            if !is_https {
                return Ok(MaybeHttpsStream {
                    inner: MaybeHttpsStreamInner::Http(TokioIo::new(tcp)),
                    is_proxied: false,
                    negotiated_h2: false,
                });
            }
            self.upgrade_tls(tcp, &host).await
        };

        if let Some(timeout) = connect_timeout {
            tokio::time::timeout(timeout, connect_fut)
                .await
                .map_err(|_| ConnectError::Timeout)?
        } else {
            connect_fut.await
        }
    }

    async fn upgrade_tls(
        &self,
        tcp: TcpStream,
        host: &str,
    ) -> Result<MaybeHttpsStream, ConnectError> {
        let tls_cfg = self.tls.get()?;
        let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| ConnectError::Tls(format!("invalid TLS server name: {host}")))?;
        let tls_stream = TlsConnector::from(tls_cfg)
            .connect(server_name, tcp)
            .await
            .map_err(|e| ConnectError::Tls(e.to_string()))?;
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok(MaybeHttpsStream {
            inner: MaybeHttpsStreamInner::Https(TokioIo::new(Box::new(tls_stream))),
            is_proxied: false,
            negotiated_h2,
        })
    }
}

impl tower_service::Service<http::Uri> for HyperConnector {
    type Response = MaybeHttpsStream;
    type Error = ConnectError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(this.connect_uri(uri))
    }
}

/// Builder for [`Client`].
pub struct ClientBuilder {
    connect_timeout: Option<Duration>,
    timeout: Option<Duration>,
    default_headers: HeaderMap,
    user_agent: Option<Result<HeaderValue, Error>>,
    no_proxy: bool,
    pool_max_idle_per_host: Option<usize>,
    pool_idle_timeout: Option<Option<Duration>>,
    tls_built_in_root_certs: bool,
    extra_ca_ders: Vec<Vec<u8>>,
    identity: Option<Identity>,
    preconfigured_tls: Option<rustls::ClientConfig>,
    overrides: HashMap<String, Vec<SocketAddr>>,
    http2_prior_knowledge: bool,
    http2_keep_alive_interval: Option<Duration>,
    http2_keep_alive_timeout: Option<Duration>,
    http2_keep_alive_while_idle: bool,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientBuilder {
    pub fn new() -> Self {
        Self {
            connect_timeout: None,
            timeout: None,
            default_headers: HeaderMap::new(),
            user_agent: None,
            no_proxy: false,
            pool_max_idle_per_host: None,
            pool_idle_timeout: None,
            tls_built_in_root_certs: true,
            extra_ca_ders: Vec::new(),
            identity: None,
            preconfigured_tls: None,
            overrides: HashMap::new(),
            http2_prior_knowledge: false,
            http2_keep_alive_interval: None,
            http2_keep_alive_timeout: None,
            http2_keep_alive_while_idle: false,
        }
    }

    /// Kept for explicit call-site intent; redirects are always disabled.
    pub fn redirect(self, _policy: redirect::Policy) -> Self {
        self
    }

    pub fn no_proxy(mut self) -> Self {
        self.no_proxy = true;
        self
    }

    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub fn user_agent<V>(mut self, value: V) -> Self
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        self.user_agent = Some(value.try_into().map_err(|e| {
            Error::new(
                ErrorKind::Builder,
                format!("invalid user-agent: {}", e.into()),
            )
        }));
        self
    }

    pub fn default_headers(mut self, headers: HeaderMap) -> Self {
        self.default_headers = headers;
        self
    }

    pub fn pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.pool_max_idle_per_host = Some(max);
        self
    }

    pub fn pool_idle_timeout<D: Into<Option<Duration>>>(mut self, val: D) -> Self {
        self.pool_idle_timeout = Some(val.into());
        self
    }

    pub fn tls_built_in_root_certs(mut self, enabled: bool) -> Self {
        self.tls_built_in_root_certs = enabled;
        self
    }

    pub fn add_root_certificate(mut self, cert: Certificate) -> Self {
        self.extra_ca_ders.push(cert.der);
        self
    }

    pub fn identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }

    pub fn use_preconfigured_tls(mut self, tls: rustls::ClientConfig) -> Self {
        self.preconfigured_tls = Some(tls);
        self
    }

    pub fn resolve(self, domain: &str, addr: SocketAddr) -> Self {
        self.resolve_to_addrs(domain, &[addr])
    }

    pub fn resolve_to_addrs(mut self, domain: &str, addrs: &[SocketAddr]) -> Self {
        self.overrides
            .insert(domain.to_ascii_lowercase(), addrs.to_vec());
        self
    }

    pub fn http2_prior_knowledge(mut self) -> Self {
        self.http2_prior_knowledge = true;
        self
    }

    pub fn http2_keep_alive_interval<D: Into<Option<Duration>>>(mut self, interval: D) -> Self {
        self.http2_keep_alive_interval = interval.into();
        self
    }

    pub fn http2_keep_alive_timeout(mut self, timeout: Duration) -> Self {
        self.http2_keep_alive_timeout = Some(timeout);
        self
    }

    pub fn http2_keep_alive_while_idle(mut self, enabled: bool) -> Self {
        self.http2_keep_alive_while_idle = enabled;
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        let mut default_headers = self.default_headers;
        if let Some(ua) = self.user_agent {
            default_headers.insert(header::USER_AGENT, ua?);
        }

        let alpn = if self.http2_prior_knowledge {
            vec![b"h2".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };

        let tls_mode = if let Some(cfg) = self.preconfigured_tls {
            TlsMode::Eager(Arc::new(cfg))
        } else if !self.extra_ca_ders.is_empty() || self.identity.is_some() {
            let id_tuple = self
                .identity
                .as_ref()
                .map(|id| (id.cert_chain_der.clone(), id.key_pkcs8_der.clone()));
            let cfg = crate::tls_policy::build_http_client_tls_config(
                self.tls_built_in_root_certs,
                &self.extra_ca_ders,
                id_tuple.as_ref(),
                alpn,
            )
            .map_err(|e| Error::new(ErrorKind::Builder, format!("build TLS config: {e}")))?;
            TlsMode::Eager(Arc::new(cfg))
        } else if self.tls_built_in_root_certs {
            TlsMode::LazyNative {
                alpn,
                slot: OnceLock::new(),
            }
        } else {
            TlsMode::Disabled
        };

        let proxy = if self.no_proxy {
            None
        } else {
            let cfg = EnvProxyConfig::from_env();
            if cfg.http_proxy.is_some() || cfg.https_proxy.is_some() {
                Some(Arc::new(cfg))
            } else {
                None
            }
        };

        let connector = HyperConnector {
            tls: Arc::new(tls_mode),
            overrides: Arc::new(self.overrides),
            connect_timeout: self.connect_timeout,
            proxy: proxy.clone(),
        };

        let mut hb = hyper_util::client::legacy::Client::builder(TokioExecutor::new());
        hb.timer(TokioTimer::new())
            .pool_timer(TokioTimer::new())
            .pool_idle_timeout(
                self.pool_idle_timeout
                    .unwrap_or(Some(Duration::from_secs(90))),
            )
            .retry_canceled_requests(false);
        if let Some(max_idle) = self.pool_max_idle_per_host {
            hb.pool_max_idle_per_host(max_idle);
        }
        if self.http2_prior_knowledge {
            hb.http2_only(true);
        }
        if let Some(interval) = self.http2_keep_alive_interval {
            hb.http2_keep_alive_interval(interval);
        }
        if let Some(timeout) = self.http2_keep_alive_timeout {
            hb.http2_keep_alive_timeout(timeout);
        }
        if self.http2_keep_alive_while_idle {
            hb.http2_keep_alive_while_idle(true);
        }

        let inner = hb.build(connector);
        Ok(Client {
            inner: Arc::new(ClientInner {
                client: inner,
                default_headers,
                timeout: self.timeout,
                proxy,
            }),
        })
    }
}

struct ClientInner {
    client: hyper_util::client::legacy::Client<HyperConnector, Full<Bytes>>,
    default_headers: HeaderMap,
    timeout: Option<Duration>,
    proxy: Option<Arc<EnvProxyConfig>>,
}

/// Pooled async HTTP/1.1 + HTTP/2 client.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("http_client::Client")
            .field("timeout", &self.inner.timeout)
            .finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self::builder()
            .build()
            .expect("default internal HTTP client must build")
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn head<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub fn put<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    pub fn delete<U: IntoUrl>(&self, url: U) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
        RequestBuilder {
            client: self.clone(),
            method,
            url: url.into_url(),
            headers: HeaderMap::new(),
            header_error: None,
            body: Bytes::new(),
            timeout: self.inner.timeout,
        }
    }
}

/// Outbound HTTP request builder.
pub struct RequestBuilder {
    client: Client,
    method: Method,
    url: Result<Url, Error>,
    headers: HeaderMap,
    header_error: Option<Error>,
    body: Bytes,
    timeout: Option<Duration>,
}

impl RequestBuilder {
    pub fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: Into<http::Error>,
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        if self.header_error.is_none() {
            match (key.try_into(), value.try_into()) {
                (Ok(name), Ok(val)) => {
                    self.headers.append(name, val);
                }
                (Err(e), _) => {
                    self.header_error = Some(Error::new(
                        ErrorKind::Request,
                        format!("invalid header name: {}", e.into()),
                    ));
                }
                (_, Err(e)) => {
                    self.header_error = Some(Error::new(
                        ErrorKind::Request,
                        format!("invalid header value: {}", e.into()),
                    ));
                }
            }
        }
        self
    }

    pub fn headers(mut self, headers: HeaderMap) -> Self {
        let mut last_name: Option<HeaderName> = None;
        for (name, val) in headers {
            if let Some(n) = name {
                last_name = Some(n);
            }
            if let Some(ref n) = last_name {
                self.headers.append(n.clone(), val);
            }
        }
        self
    }

    pub fn bearer_auth<T: fmt::Display>(mut self, token: T) -> Self {
        if self.header_error.is_none() {
            match HeaderValue::from_str(&format!("Bearer {token}")) {
                Ok(mut val) => {
                    val.set_sensitive(true);
                    self.headers.insert(header::AUTHORIZATION, val);
                }
                Err(e) => {
                    self.header_error = Some(Error::new(
                        ErrorKind::Request,
                        format!("invalid bearer token header: {e}"),
                    ));
                }
            }
        }
        self
    }

    pub fn basic_auth<U: fmt::Display, P: fmt::Display>(
        mut self,
        username: U,
        password: Option<P>,
    ) -> Self {
        if self.header_error.is_none() {
            let creds = match password {
                Some(p) => format!("{username}:{p}"),
                None => format!("{username}:"),
            };
            let b64 = openssl::base64::encode_block(creds.as_bytes());
            match HeaderValue::from_str(&format!("Basic {b64}")) {
                Ok(mut val) => {
                    val.set_sensitive(true);
                    self.headers.insert(header::AUTHORIZATION, val);
                }
                Err(e) => {
                    self.header_error = Some(Error::new(
                        ErrorKind::Request,
                        format!("invalid basic auth header: {e}"),
                    ));
                }
            }
        }
        self
    }

    pub fn body<B: Into<Bytes>>(mut self, body: B) -> Self {
        self.body = body.into();
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub async fn send(self) -> Result<Response, Error> {
        if let Some(err) = self.header_error {
            return Err(err);
        }
        let url = self.url?;
        let url_str = url.as_str().split('#').next().unwrap_or(url.as_str());
        let uri: http::Uri = url_str
            .parse()
            .map_err(|e| Error::new(ErrorKind::Request, format!("invalid HTTP URI: {e}")))?;

        let req_builder = http::Request::builder().method(self.method).uri(uri);
        let mut req = req_builder
            .body(Full::new(self.body))
            .map_err(|e| Error::new(ErrorKind::Request, format!("build HTTP request: {e}")))?;

        let mut headers = self.headers;
        // Apply default headers only when the request did not set them explicitly.
        for name in self.client.inner.default_headers.keys() {
            if !headers.contains_key(name) {
                for val in self.client.inner.default_headers.get_all(name) {
                    headers.append(name.clone(), val.clone());
                }
            }
        }
        // Attach Proxy-Authorization for plain-HTTP requests forwarded through an HTTP proxy.
        if url.scheme() == "http"
            && !headers.contains_key(header::PROXY_AUTHORIZATION)
            && let Some(proxy_cfg) = self.client.inner.proxy.as_deref()
            && let Some(host) = url.host_str()
            && let Some(port) = url.port_or_known_default()
            && let Some(proxy_ep) = proxy_cfg.proxy_for(false, host, port)
            && let Some(auth) = &proxy_ep.basic_auth
        {
            headers.insert(header::PROXY_AUTHORIZATION, auth.clone());
        }
        *req.headers_mut() = headers;

        let deadline = self.timeout.map(|d| tokio::time::Instant::now() + d);
        let fut = self.client.inner.client.request(req);
        let resp = if let Some(dl) = deadline {
            tokio::time::timeout_at(dl, fut)
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "HTTP request timed out"))?
                .map_err(Error::from_hyper)?
        } else {
            fut.await.map_err(Error::from_hyper)?
        };
        let (parts, body) = resp.into_parts();
        Ok(Response {
            status: parts.status,
            version: parts.version,
            headers: parts.headers,
            body,
            deadline,
            url: url_str.to_owned(),
        })
    }
}

/// Async HTTP response.
pub struct Response {
    status: StatusCode,
    version: Version,
    headers: HeaderMap,
    body: hyper::body::Incoming,
    deadline: Option<tokio::time::Instant>,
    url: String,
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub fn content_length(&self) -> Option<u64> {
        self.body.size_hint().exact().or_else(|| {
            self.headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
    }

    pub fn error_for_status(self) -> Result<Self, Error> {
        if self.status.is_client_error() || self.status.is_server_error() {
            Err(Error::status_err(self.status, &self.url))
        } else {
            Ok(self)
        }
    }

    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            let next_frame = if let Some(dl) = self.deadline {
                tokio::time::timeout_at(dl, self.body.frame())
                    .await
                    .map_err(|_| Error::new(ErrorKind::Timeout, "HTTP response body timed out"))?
            } else {
                self.body.frame().await
            };
            match next_frame {
                None => return Ok(None),
                Some(Err(e)) => {
                    return Err(Error::new(
                        ErrorKind::Body,
                        format!("read response body: {e}"),
                    ));
                }
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    pub async fn bytes(mut self) -> Result<Bytes, Error> {
        let mut out = BytesMut::new();
        while let Some(chunk) = self.chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }

    pub async fn text(self) -> Result<String, Error> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

/// Blocking HTTP client wrapper backed by a dedicated lightweight `current_thread`
/// Tokio runtime whose `Drop` safely avoids panicking even inside async contexts.
pub mod blocking {
    use super::*;

    struct BlockingRuntime(Option<tokio::runtime::Runtime>);

    impl BlockingRuntime {
        fn new() -> Result<Self, Error> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| {
                    Error::new(ErrorKind::Builder, format!("build blocking runtime: {e}"))
                })?;
            Ok(Self(Some(rt)))
        }

        fn block_on<F: Future>(&self, fut: F) -> F::Output {
            self.0
                .as_ref()
                .expect("blocking runtime alive")
                .block_on(fut)
        }
    }

    impl Drop for BlockingRuntime {
        fn drop(&mut self) {
            if let Some(rt) = self.0.take() {
                if tokio::runtime::Handle::try_current().is_ok() {
                    let _ = std::thread::Builder::new()
                        .name("rgnix-http-drop".into())
                        .spawn(move || drop(rt));
                } else {
                    drop(rt);
                }
            }
        }
    }

    pub struct ClientBuilder {
        inner: super::ClientBuilder,
    }

    impl Default for ClientBuilder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ClientBuilder {
        pub fn new() -> Self {
            Self {
                inner: super::ClientBuilder::new(),
            }
        }

        pub fn redirect(mut self, policy: redirect::Policy) -> Self {
            self.inner = self.inner.redirect(policy);
            self
        }

        pub fn no_proxy(mut self) -> Self {
            self.inner = self.inner.no_proxy();
            self
        }

        pub fn connect_timeout(mut self, timeout: Duration) -> Self {
            self.inner = self.inner.connect_timeout(timeout);
            self
        }

        pub fn timeout(mut self, timeout: Duration) -> Self {
            self.inner = self.inner.timeout(timeout);
            self
        }

        pub fn add_root_certificate(mut self, cert: Certificate) -> Self {
            self.inner = self.inner.add_root_certificate(cert);
            self
        }

        pub fn build(self) -> Result<Client, Error> {
            let rt = Arc::new(BlockingRuntime::new()?);
            let client = self.inner.build()?;
            Ok(Client { inner: client, rt })
        }
    }

    #[derive(Clone)]
    pub struct Client {
        inner: super::Client,
        rt: Arc<BlockingRuntime>,
    }

    impl fmt::Debug for Client {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("http_client::blocking::Client")
                .finish_non_exhaustive()
        }
    }

    impl Client {
        pub fn builder() -> ClientBuilder {
            ClientBuilder::new()
        }

        pub fn get<U: IntoUrl>(&self, url: U) -> RequestBuilder {
            self.request(Method::GET, url)
        }

        pub fn post<U: IntoUrl>(&self, url: U) -> RequestBuilder {
            self.request(Method::POST, url)
        }

        pub fn request<U: IntoUrl>(&self, method: Method, url: U) -> RequestBuilder {
            RequestBuilder {
                inner: self.inner.request(method, url),
                rt: self.rt.clone(),
            }
        }
    }

    pub struct RequestBuilder {
        inner: super::RequestBuilder,
        rt: Arc<BlockingRuntime>,
    }

    impl RequestBuilder {
        pub fn header<K, V>(mut self, key: K, value: V) -> Self
        where
            K: TryInto<HeaderName>,
            K::Error: Into<http::Error>,
            V: TryInto<HeaderValue>,
            V::Error: Into<http::Error>,
        {
            self.inner = self.inner.header(key, value);
            self
        }

        pub fn bearer_auth<T: fmt::Display>(mut self, token: T) -> Self {
            self.inner = self.inner.bearer_auth(token);
            self
        }

        pub fn body<B: Into<Bytes>>(mut self, body: B) -> Self {
            self.inner = self.inner.body(body);
            self
        }

        pub fn timeout(mut self, timeout: Duration) -> Self {
            self.inner = self.inner.timeout(timeout);
            self
        }

        pub fn send(self) -> Result<Response, Error> {
            let resp = self.rt.block_on(self.inner.send())?;
            Ok(Response {
                inner: resp,
                rt: self.rt,
                buf: Bytes::new(),
                eof: false,
            })
        }
    }

    pub struct Response {
        inner: super::Response,
        rt: Arc<BlockingRuntime>,
        buf: Bytes,
        eof: bool,
    }

    impl Response {
        pub fn status(&self) -> StatusCode {
            self.inner.status()
        }

        pub fn headers(&self) -> &HeaderMap {
            self.inner.headers()
        }

        pub fn error_for_status(self) -> Result<Self, Error> {
            let inner = self.inner.error_for_status()?;
            Ok(Self {
                inner,
                rt: self.rt,
                buf: self.buf,
                eof: self.eof,
            })
        }

        pub fn text(self) -> Result<String, Error> {
            let mut prefix = self.buf.to_vec();
            let rest = self.rt.block_on(self.inner.bytes())?;
            prefix.extend_from_slice(&rest);
            Ok(String::from_utf8_lossy(&prefix).into_owned())
        }
    }

    impl io::Read for Response {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            if dst.is_empty() {
                return Ok(0);
            }
            while self.buf.is_empty() {
                if self.eof {
                    return Ok(0);
                }
                match self.rt.block_on(self.inner.chunk()) {
                    Ok(Some(chunk)) => self.buf = chunk,
                    Ok(None) => {
                        self.eof = true;
                        return Ok(0);
                    }
                    Err(err) => {
                        let kind = if err.is_timeout() {
                            io::ErrorKind::TimedOut
                        } else {
                            io::ErrorKind::Other
                        };
                        return Err(io::Error::new(kind, err));
                    }
                }
            }
            let n = dst.len().min(self.buf.len());
            dst[..n].copy_from_slice(&self.buf[..n]);
            self.buf.advance(n);
            Ok(n)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn generate_ca_and_leaf(cn: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use openssl::asn1::Asn1Time;
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
        use openssl::x509::{X509, X509NameBuilder};

        let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name.append_entry_by_text("CN", "test-root-ca").unwrap();
        let ca_name = ca_name.build();
        let mut ca_b = X509::builder().unwrap();
        ca_b.set_version(2).unwrap();
        let s1 = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        ca_b.set_serial_number(&s1).unwrap();
        ca_b.set_subject_name(&ca_name).unwrap();
        ca_b.set_issuer_name(&ca_name).unwrap();
        ca_b.set_pubkey(&ca_key).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        ca_b.set_not_before(&not_before).unwrap();
        ca_b.set_not_after(&not_after).unwrap();
        ca_b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        ca_b.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
        ca_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca_b.build();

        let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut leaf_name = X509NameBuilder::new().unwrap();
        leaf_name.append_entry_by_text("CN", cn).unwrap();
        let leaf_name = leaf_name.build();
        let mut leaf_b = X509::builder().unwrap();
        leaf_b.set_version(2).unwrap();
        let s2 = BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap();
        leaf_b.set_serial_number(&s2).unwrap();
        leaf_b.set_subject_name(&leaf_name).unwrap();
        leaf_b.set_issuer_name(&ca_name).unwrap();
        leaf_b.set_pubkey(&leaf_key).unwrap();
        leaf_b.set_not_before(&not_before).unwrap();
        leaf_b.set_not_after(&not_after).unwrap();
        leaf_b
            .append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        leaf_b
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .key_encipherment()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns(cn)
            .ip("127.0.0.1")
            .build(&leaf_b.x509v3_context(Some(&ca_cert), None))
            .unwrap();
        leaf_b.append_extension(san).unwrap();
        leaf_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let leaf_cert = leaf_b.build();

        (
            ca_cert.to_pem().unwrap(),
            leaf_cert.to_pem().unwrap(),
            leaf_key.private_key_to_pem_pkcs8().unwrap(),
        )
    }

    #[tokio::test]
    async fn http1_resolve_timeout_and_no_redirect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /slow ") {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    } else if req.starts_with("GET /redir ") {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/ok\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await;
                    } else {
                        let has_auth = req
                            .to_ascii_lowercase()
                            .contains("authorization: bearer tok-123");
                        let body = if has_auth { "authed" } else { "anon" };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .resolve("pinned.example", addr)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();

        let resp = client
            .get(format!("http://pinned.example:{}/ok", addr.port()))
            .bearer_auth("tok-123")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.content_length(), Some(6));
        assert_eq!(resp.text().await.unwrap(), "authed");

        // Redirects must never be followed automatically.
        let redir = client
            .get(format!("http://pinned.example:{}/redir", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(redir.status(), StatusCode::FOUND);

        // Per-request timeout surfaces as is_timeout() == true.
        let err = client
            .get(format!("http://pinned.example:{}/slow", addr.port()))
            .timeout(Duration::from_millis(80))
            .send()
            .await
            .err()
            .expect("expected timeout");
        assert!(err.is_timeout(), "expected timeout error, got {err}");
        srv.abort();
    }

    #[tokio::test]
    async fn https_custom_ca_and_resolve_sni() {
        crate::tls_policy::init_crypto_provider();
        let (ca_pem, cert_pem, key_pem) = generate_ca_and_leaf("secure.internal");
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            openssl::x509::X509::stack_from_pem(&cert_pem)
                .unwrap()
                .into_iter()
                .map(|c| rustls::pki_types::CertificateDer::from(c.to_der().unwrap()))
                .collect();
        let key = openssl::pkey::PKey::private_key_from_pem(&key_pem)
            .unwrap()
            .private_key_to_pkcs8()
            .unwrap();
        let mut server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                certs,
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key),
                ),
            )
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(mut tls) = acceptor.accept(tcp).await
            {
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });

        let ca_certs = Certificate::from_pem_bundle(&ca_pem).unwrap();
        let mut builder = Client::builder()
            .no_proxy()
            .tls_built_in_root_certs(false)
            .resolve("secure.internal", addr);
        for c in ca_certs {
            builder = builder.add_root_certificate(c);
        }
        let client = builder.build().unwrap();
        let resp = client
            .get(format!("https://secure.internal:{}/ping", addr.port()))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(resp.text().await.unwrap(), "hello");
        srv.abort();
    }

    #[test]
    fn blocking_client_streams_bounded_read() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            use std::io::Write;
            if let Ok((mut s, _)) = listener.accept() {
                let mut req = [0u8; 1024];
                let _ = s.read(&mut req);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789",
                );
            }
        });

        let client = blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let mut resp = client
            .get(format!("http://{addr}/data"))
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
        let mut limited = Vec::new();
        (&mut resp).take(4).read_to_end(&mut limited).unwrap();
        assert_eq!(limited, b"0123");
        let _ = srv.join();
    }

    #[test]
    fn no_proxy_matching_handles_cidrs_ports_and_suffixes() {
        let cfg = EnvProxyConfig {
            http_proxy: parse_proxy_endpoint("http://user:p%40ss@127.0.0.1:3128"),
            https_proxy: parse_proxy_endpoint("http://127.0.0.1:3128"),
            no_proxy: parse_no_proxy_rules(
                "localhost, .corp.internal, 10.0.0.0/8, exact.test:8443, [::1]",
            ),
        };
        assert!(cfg.proxy_for(false, "localhost", 80).is_none());
        assert!(cfg.proxy_for(true, "api.corp.internal", 443).is_none());
        assert!(cfg.proxy_for(false, "corp.internal", 80).is_none());
        assert!(cfg.proxy_for(false, "notcorp.internal", 80).is_some());
        assert!(cfg.proxy_for(false, "10.2.3.4", 8080).is_none());
        assert!(cfg.proxy_for(true, "exact.test", 8443).is_none());
        assert!(cfg.proxy_for(true, "exact.test", 443).is_some());
        assert!(cfg.proxy_for(false, "[::1]", 80).is_none());
        let ep = cfg.proxy_for(false, "public.example", 80).unwrap();
        assert!(ep.basic_auth.is_some());
    }
}
