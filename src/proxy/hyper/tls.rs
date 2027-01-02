use crate::{certificates::TlsHosts, model::Listener as ListenerConfig, upstream::Transport};
use anyhow::{Result, ensure};
use openssl::ssl::{
    AlpnError, ClientHelloResponse, NameType, SniError, Ssl, SslAcceptor, SslAlert, SslConnector,
    SslMethod, SslRef, SslVersion,
};
use sha2::{Digest, Sha256};
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

/// OpenSSL `<openssl/ssl.h>` ABI constants not exposed by the safe `openssl` crate wrapper.
const OPENSSL_CTRL_MODE: libc::c_int = 33;
const OPENSSL_CTRL_CLEAR_MODE: libc::c_int = 78;
#[cfg(target_os = "linux")]
const OPENSSL_OP_ENABLE_KTLS: u64 = 1 << 3;

fn tls_release_buffers_mode() -> &'static str {
    static MODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    MODE.get_or_init(|| {
        std::env::var("RGNIX_TLS_RELEASE_BUFFERS")
            .unwrap_or_else(|_| "auto".to_owned())
            .trim()
            .to_ascii_lowercase()
    })
    .as_str()
}

fn tls_release_buffers_threshold() -> usize {
    static THRESHOLD: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *THRESHOLD.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_TLS_RELEASE_BUFFERS_THRESHOLD", 512, 1, 1_000_000)
    })
}

#[cfg(target_os = "linux")]
fn tls_ktls_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("RGNIX_TLS_KTLS")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
    })
}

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

fn apply_common_openssl_opts(
    builder: &mut openssl::ssl::SslContextBuilder,
    policy: &crate::tls_policy::TlsPolicy,
    is_client: bool,
) -> Result<()> {
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    policy.apply_openssl(
        builder,
        is_client,
        crate::tls_policy::CryptoCapabilities::detect(),
    )?;
    builder.set_read_ahead(true);
    // Userspace OpenSSL outperforms kernel TLS on small keepalive proxy frames by default;
    // operators can opt into kTLS for large static/streaming workloads via `RGNIX_TLS_KTLS=on`.
    #[cfg(target_os = "linux")]
    if tls_ktls_enabled() {
        builder.set_options(openssl::ssl::SslOptions::from_bits_retain(
            OPENSSL_OP_ENABLE_KTLS,
        ));
    } else {
        builder.clear_options(openssl::ssl::SslOptions::from_bits_retain(
            OPENSSL_OP_ENABLE_KTLS,
        ));
    }
    if tls_release_buffers_mode() == "on" {
        builder.set_mode(openssl::ssl::SslMode::RELEASE_BUFFERS);
    } else {
        disable_release_buffers(builder);
    }
    Ok(())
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

fn acme_alpn_ex_index() -> openssl::ex_data::Index<Ssl, bool> {
    static IDX: std::sync::OnceLock<openssl::ex_data::Index<Ssl, bool>> =
        std::sync::OnceLock::new();
    *IDX.get_or_init(|| Ssl::new_ex_index().expect("allocate OpenSSL ex_data index"))
}

pub(super) fn acceptor(
    certificates: Arc<TlsHosts>,
    listener: &ListenerConfig,
    acme: Option<Arc<crate::acme::AcmeState>>,
) -> Result<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    apply_common_openssl_opts(&mut builder, &listener.tls_policy, false)?;
    let cache_size = tls_session_cache_size();
    let tickets = tls_session_tickets();
    let allow_resumption = cache_size > 0
        && !certificates.hosts.is_empty()
        && certificates
            .hosts
            .iter()
            .all(|host| host.client_auth.mode == crate::security::mtls::Mode::Off);
    if allow_resumption {
        // Each certificate/policy publication owns new ticket keys, an isolated
        // cache, and a fresh per-(generation, matched host, normalized SNI)
        // session_id_context set in ClientHello before ticket/session lookup.
        // This guarantees TLS 1.2 and TLS 1.3 tickets cannot cross-resume
        // between SNI hosts or across certificate rotations; any mTLS host
        // disables resumption completely.
        let mut acceptor_nonce = [0; 32];
        openssl::rand::rand_bytes(&mut acceptor_nonce)?;
        builder.set_session_id_context(&acceptor_nonce)?;
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::SERVER);
        builder.set_session_cache_size(cache_size.min(i32::MAX as usize) as i32);
        if tickets == 0 {
            builder.set_options(openssl::ssl::SslOptions::NO_TICKET);
        }
        builder.set_num_tickets(tickets)?;
        let ch_certs = certificates.clone();
        let ch_acme = acme.clone();
        builder.set_client_hello_callback(move |ssl, alert| {
            let Ok(sni) = client_hello_sni(ssl) else {
                *alert = SslAlert::DECODE_ERROR;
                return Err(openssl::error::ErrorStack::get());
            };
            let sni = sni.unwrap_or("");
            if let Some(ref acme_state) = ch_acme
                && acme_state.has_active_alpn01()
                && client_hello_offers_alpn(ssl, crate::acme::ACME_TLS_ALPN)
                && acme_state
                    .lookup_tls_alpn01(sni)
                    .is_some_and(|c| c.valid_time().is_ok())
            {
                ssl.set_ex_data(acme_alpn_ex_index(), true);
                let sid_ctx: [u8; 32] = rand::random();
                let _ = set_ssl_session_id_context(ssl, &sid_ctx);
                return Ok(ClientHelloResponse::SUCCESS);
            }
            let Some((host_id, host)) = ch_certs.select(sni) else {
                *alert = SslAlert::UNRECOGNIZED_NAME;
                return Err(openssl::error::ErrorStack::get());
            };
            let live_cert = (!host.name.is_empty() && host.name != "_")
                .then(|| {
                    ch_acme
                        .as_ref()
                        .and_then(|a| a.lookup_issued(sni))
                        .filter(|c| c.valid_time().is_ok() && c.matches_name(&host.name))
                })
                .flatten();
            let Some(cert) = live_cert.as_deref().or(host.certificate.as_deref()) else {
                *alert = SslAlert::UNRECOGNIZED_NAME;
                return Err(openssl::error::ErrorStack::get());
            };
            if cert.valid_time().is_err() {
                *alert = SslAlert::UNRECOGNIZED_NAME;
                return Err(openssl::error::ErrorStack::get());
            }
            let normalized = crate::certificates::normalize_sni(sni);
            let mut hasher = Sha256::new();
            hasher.update(acceptor_nonce);
            hasher.update((host_id as u64).to_be_bytes());
            hasher.update((std::ptr::from_ref(cert) as usize as u64).to_be_bytes());
            if let Ok(fp) = cert.leaf.digest(openssl::hash::MessageDigest::sha256()) {
                hasher.update(fp);
            }
            hasher.update([match host.client_auth.mode {
                crate::security::mtls::Mode::Off => 0,
                crate::security::mtls::Mode::Optional => 1,
                crate::security::mtls::Mode::Required => 2,
            }]);
            if let Some(ca) = &host.client_auth.ca_pem {
                hasher.update(ca.as_bytes());
            }
            hasher.update(b"\0");
            hasher.update(normalized.as_bytes());
            let sid_ctx: [u8; 32] = hasher.finalize().into();
            if !set_ssl_session_id_context(ssl, &sid_ctx) {
                // OpenSSL initializes `*alert` to `SSL_AD_INTERNAL_ERROR` before invoking the callback.
                return Err(openssl::error::ErrorStack::get());
            }
            Ok(ClientHelloResponse::SUCCESS)
        });
    } else {
        builder.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::OFF);
        builder.set_options(openssl::ssl::SslOptions::NO_TICKET);
        // NO_TICKET alone still allows stateful TLS 1.3 tickets.
        builder.set_num_tickets(0)?;
        if let Some(ch_acme) = acme.clone() {
            builder.set_client_hello_callback(move |ssl, alert| {
                let Ok(sni) = client_hello_sni(ssl) else {
                    *alert = SslAlert::DECODE_ERROR;
                    return Err(openssl::error::ErrorStack::get());
                };
                if ch_acme.has_active_alpn01()
                    && let Some(sni) = sni
                    && client_hello_offers_alpn(ssl, crate::acme::ACME_TLS_ALPN)
                    && ch_acme
                        .lookup_tls_alpn01(sni)
                        .is_some_and(|c| c.valid_time().is_ok())
                {
                    ssl.set_ex_data(acme_alpn_ex_index(), true);
                }
                Ok(ClientHelloResponse::SUCCESS)
            });
        }
    }
    let sni_acme = acme.clone();
    builder.set_servername_callback(move |ssl, _| {
        install_certificate(ssl, &certificates, sni_acme.as_deref())
            .map_err(|_| SniError::ALERT_FATAL)
    });
    let protocols: &'static [u8] = if listener.http2 {
        b"\x02h2\x08http/1.1"
    } else {
        b"\x08http/1.1"
    };
    builder.set_alpn_select_callback(move |ssl, offered| {
        if ssl.ex_data(acme_alpn_ex_index()) == Some(&true) {
            return openssl::ssl::select_next_proto(b"\x0aacme-tls/1", offered)
                .ok_or(AlpnError::ALERT_FATAL);
        }
        openssl::ssl::select_next_proto(protocols, offered).ok_or(AlpnError::NOACK)
    });
    Ok(builder.build())
}

fn client_hello_offers_alpn(ssl: &SslRef, target: &[u8]) -> bool {
    unsafe extern "C" {
        fn SSL_client_hello_get0_ext(
            ssl: *mut libc::c_void,
            ext_type: libc::c_uint,
            out: *mut *const u8,
            outlen: *mut usize,
        ) -> libc::c_int;
    }
    let (mut ptr, mut len) = (std::ptr::null(), 0usize);
    let raw = std::ptr::from_ref(ssl).cast_mut().cast();
    let ok = unsafe { SSL_client_hello_get0_ext(raw, 16, &mut ptr, &mut len) };
    if ok == 0 || ptr.is_null() || len < 2 {
        return false;
    }
    let ext = unsafe { std::slice::from_raw_parts(ptr, len) };
    if u16::from_be_bytes([ext[0], ext[1]]) as usize + 2 != ext.len() {
        return false;
    }
    let mut s = &ext[2..];
    while let Some((&n, rest)) = s.split_first() {
        let n = n as usize;
        if n == 0 || rest.len() < n {
            return false;
        }
        if &rest[..n] == target {
            return true;
        }
        s = &rest[n..];
    }
    false
}

fn client_hello_sni(ssl: &SslRef) -> std::result::Result<Option<&str>, ()> {
    unsafe extern "C" {
        fn SSL_client_hello_get0_ext(
            ssl: *mut libc::c_void,
            ext_type: libc::c_uint,
            out: *mut *const u8,
            outlen: *mut usize,
        ) -> libc::c_int;
    }
    const TLSEXT_TYPE_SERVER_NAME: libc::c_uint = 0;
    let mut ptr = std::ptr::null();
    let mut len = 0usize;
    let present = unsafe {
        SSL_client_hello_get0_ext(
            std::ptr::from_ref(ssl).cast_mut().cast(),
            TLSEXT_TYPE_SERVER_NAME,
            &mut ptr,
            &mut len,
        )
    };
    if present == 0 {
        return Ok(None);
    }
    if ptr.is_null() {
        return Err(());
    }
    // Safety: OpenSSL guarantees `ptr` points to `len` valid bytes of the
    // ClientHello buffer for the duration of the client hello callback.
    let ext = unsafe { std::slice::from_raw_parts(ptr, len) };
    parse_client_hello_sni_ext(ext)
}

/// Pure RFC 6066 `ServerNameList` parser used in `client_hello_callback` before
/// OpenSSL resolves session tickets/caches. Rejects truncated framing, empty
/// `host_name`, embedded NULs, and duplicate `host_name` entries.
pub(crate) fn parse_client_hello_sni_ext(ext: &[u8]) -> std::result::Result<Option<&str>, ()> {
    if ext.len() < 2 {
        return Err(());
    }
    let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
    if list_len + 2 != ext.len() {
        return Err(());
    }
    let mut pos = 2;
    let mut found: Option<&str> = None;
    while pos < ext.len() {
        if ext.len() - pos < 3 {
            return Err(());
        }
        let name_type = ext[pos];
        let name_len = u16::from_be_bytes([ext[pos + 1], ext[pos + 2]]) as usize;
        pos += 3;
        if ext.len() - pos < name_len {
            return Err(());
        }
        if name_type == 0 {
            // RFC 6066 forbids empty host_name, duplicate name_type=0 entries,
            // and embedded NULs (which would diverge from OpenSSL's C-string API).
            if name_len == 0 || found.is_some() {
                return Err(());
            }
            let raw = &ext[pos..pos + name_len];
            if raw.contains(&0) {
                return Err(());
            }
            let name = std::str::from_utf8(raw).map_err(|_| ())?;
            found = Some(name);
        }
        pos += name_len;
    }
    Ok(found)
}

fn set_ssl_session_id_context(ssl: &mut SslRef, sid_ctx: &[u8; 32]) -> bool {
    unsafe extern "C" {
        fn SSL_set_session_id_context(
            ssl: *mut libc::c_void,
            sid_ctx: *const u8,
            sid_ctx_len: libc::c_uint,
        ) -> libc::c_int;
    }
    unsafe {
        SSL_set_session_id_context(
            std::ptr::from_ref(ssl).cast_mut().cast(),
            sid_ctx.as_ptr(),
            sid_ctx.len() as libc::c_uint,
        ) == 1
    }
}

fn install_certificate(
    ssl: &mut SslRef,
    certificates: &TlsHosts,
    acme: Option<&crate::acme::AcmeState>,
) -> Result<()> {
    let sni = ssl.servername(NameType::HOST_NAME).unwrap_or("");
    if ssl.ex_data(acme_alpn_ex_index()) == Some(&true) {
        let acme_cert = acme
            .and_then(|a| a.lookup_tls_alpn01(sni))
            .ok_or_else(|| anyhow::anyhow!("acme-tls/1 challenge expired"))?;
        acme_cert.valid_time()?;
        ssl.set_certificate(&acme_cert.leaf)?;
        ssl.set_private_key(&acme_cert.key)?;
        return Ok(());
    }
    let (_, host) = certificates
        .select(sni)
        .ok_or_else(|| anyhow::anyhow!("unknown TLS host"))?;
    let live_cert = (!host.name.is_empty() && host.name != "_")
        .then(|| {
            acme.and_then(|a| a.lookup_issued(sni))
                .filter(|c| c.valid_time().is_ok() && c.matches_name(&host.name))
        })
        .flatten();
    let cert = live_cert
        .as_deref()
        .or(host.certificate.as_deref())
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

#[cfg(test)]
pub(super) async fn accept(
    acceptor: &SslAcceptor,
    socket: TcpStream,
    timeout: Duration,
) -> Result<SslStream> {
    accept_with_release_buffers(acceptor, socket, timeout, false).await
}

pub(super) async fn accept_with_release_buffers(
    acceptor: &SslAcceptor,
    socket: TcpStream,
    timeout: Duration,
    release_buffers: bool,
) -> Result<SslStream> {
    let ssl = Ssl::new(acceptor.context())?;
    if release_buffers {
        enable_ssl_release_buffers(&ssl);
    }
    accept_ssl(ssl, socket, timeout).await
}

fn enable_ssl_release_buffers(ssl: &openssl::ssl::SslRef) {
    unsafe extern "C" {
        fn SSL_ctrl(
            ssl: *mut libc::c_void,
            cmd: libc::c_int,
            larg: libc::c_long,
            parg: *mut libc::c_void,
        ) -> libc::c_long;
    }
    unsafe {
        SSL_ctrl(
            std::ptr::from_ref(ssl).cast_mut().cast(),
            OPENSSL_CTRL_MODE,
            openssl::ssl::SslMode::RELEASE_BUFFERS.bits() as libc::c_long,
            std::ptr::null_mut(),
        );
    }
}

pub(super) fn should_release_buffers(active_connections: usize) -> bool {
    match tls_release_buffers_mode() {
        "on" => true,
        "off" => false,
        _ => active_connections >= tls_release_buffers_threshold(),
    }
}

fn tls_backend_mode() -> &'static str {
    static MODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    MODE.get_or_init(|| {
        std::env::var("RGNIX_TLS_BACKEND")
            .unwrap_or_else(|_| "auto".to_owned())
            .trim()
            .to_ascii_lowercase()
    })
    .as_str()
}

#[derive(Clone)]
pub(crate) enum ServerAcceptor {
    OpenSsl(SslAcceptor),
    Rustls(Arc<rustls::ServerConfig>),
}

fn build_rustls_certified_key(
    certificate: &crate::model::Certificate,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<rustls::sign::CertifiedKey>> {
    let chain = std::iter::once(&certificate.leaf)
        .chain(&certificate.chain)
        .map(|cert| cert.to_der().map(rustls::pki_types::CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        certificate.key.private_key_to_pkcs8()?,
    ));
    let signing = provider.key_provider.load_private_key(key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(chain, signing)))
}

struct RustlsCertResolver {
    certificates: Arc<TlsHosts>,
    keys: Vec<Option<Arc<rustls::sign::CertifiedKey>>>,
    acme: Option<Arc<crate::acme::AcmeState>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    acme_cache: std::sync::Mutex<std::collections::HashMap<usize, Arc<rustls::sign::CertifiedKey>>>,
}

impl std::fmt::Debug for RustlsCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustlsCertResolver").finish_non_exhaustive()
    }
}

impl rustls::server::ResolvesServerCert for RustlsCertResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let sni = hello.server_name().unwrap_or("");
        let (index, host) = self.certificates.select(sni)?;
        if !host.name.is_empty()
            && host.name != "_"
            && let Some(acme) = &self.acme
            && let Some(live) = acme.lookup_issued(sni)
            && live.valid_time().is_ok()
            && live.matches_name(&host.name)
        {
            let ptr = Arc::as_ptr(&live) as usize;
            if let Some(cached) = self
                .acme_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&ptr)
            {
                return Some(cached.clone());
            }
            if let Ok(built) = build_rustls_certified_key(&live, &self.provider) {
                let mut map = self.acme_cache.lock().unwrap_or_else(|e| e.into_inner());
                if map.len() >= 128 {
                    map.clear();
                }
                map.insert(ptr, built.clone());
                return Some(built);
            }
        }
        host.certificate.as_ref()?.valid_time().ok()?;
        self.keys[index].clone()
    }
}

fn try_rustls_server_config(
    certificates: Arc<TlsHosts>,
    listener: &ListenerConfig,
    acme: Option<Arc<crate::acme::AcmeState>>,
) -> Result<Option<Arc<rustls::ServerConfig>>> {
    if certificates.hosts.is_empty()
        || listener.tls_policy.ciphers.is_some()
        || certificates
            .hosts
            .iter()
            .any(|h| h.client_auth.mode != crate::security::mtls::Mode::Off)
    {
        return Ok(None);
    }
    let kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = match listener
        .tls_policy
        .effective_groups()
        .into_iter()
        .map(|g| g.rustls_group())
        .collect::<Option<Vec<_>>>()
    {
        Some(groups) if !groups.is_empty() => groups,
        _ => return Ok(None),
    };
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let provider = Arc::new(provider);
    let keys = certificates
        .hosts
        .iter()
        .map(|host| {
            host.certificate
                .as_ref()
                .map(|certificate| build_rustls_certified_key(certificate, &provider))
                .transpose()
        })
        .collect::<Result<Vec<_>>>()?;
    let versions: &[&rustls::SupportedProtocolVersion] = if listener.tls_policy.requires_tls13() {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(RustlsCertResolver {
            certificates: certificates.clone(),
            keys,
            acme,
            provider,
            acme_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }));
    // rustls enforces RFC 6066 / RFC 8446 SNI binding on resumed TLS 1.2 and TLS 1.3 sessions
    // (`resumedata.sni == client_hello.sni`), each certificate publication owns a fresh
    // `ServerSessionMemoryCache` (preventing cross-rotation resumption), mTLS listeners already
    // fall back to OpenSSL with resumption off, and `Listener::start` re-checks active snapshot
    // certificate expiry after handshake. Session cache capacity and ticket count are tunable.
    let cache_size = tls_session_cache_size();
    let tickets = tls_session_tickets();
    if cache_size > 0 {
        tls.session_storage = rustls::server::ServerSessionMemoryCache::new(cache_size);
        tls.send_tls13_tickets = tickets;
    } else {
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
    }
    tls.max_early_data_size = 0;
    tls.alpn_protocols = if listener.http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Some(Arc::new(tls)))
}

pub(super) fn server_acceptor(
    certificates: Arc<TlsHosts>,
    listener: &ListenerConfig,
    acme: Option<Arc<crate::acme::AcmeState>>,
) -> Result<ServerAcceptor> {
    let mode = tls_backend_mode();
    let needs_acme_alpn = acme
        .as_ref()
        .is_some_and(|a| a.uses_tls_alpn01() || a.has_active_alpn01());
    if mode == "rustls" && needs_acme_alpn {
        anyhow::bail!(
            "RGNIX_TLS_BACKEND=rustls is incompatible with ACME tls-alpn-01 listeners; use auto or openssl"
        );
    }
    if mode != "openssl" && !needs_acme_alpn {
        match try_rustls_server_config(certificates.clone(), listener, acme.clone()) {
            Ok(Some(cfg)) => return Ok(ServerAcceptor::Rustls(cfg)),
            Ok(None) if mode == "rustls" => {
                anyhow::bail!(
                    "RGNIX_TLS_BACKEND=rustls cannot serve this listener (mTLS, custom ssl_ciphers, or unsupported PQC group); use auto or openssl"
                );
            }
            Ok(None) => {}
            Err(err) if mode == "rustls" => return Err(err),
            Err(err) => {
                log::debug!(
                    "rustls TCP TLS unavailable for listener, falling back to OpenSSL: {err:#}"
                );
            }
        }
    }
    Ok(ServerAcceptor::OpenSsl(acceptor(
        certificates,
        listener,
        acme,
    )?))
}

pub(super) async fn accept_rustls(
    config: Arc<rustls::ServerConfig>,
    socket: TcpStream,
    timeout: Duration,
) -> Result<RustlsStream> {
    let conn = rustls::ServerConnection::new(config)?;
    let mut stream = RustlsStream::new(conn, socket);
    let handshake = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_accept(cx));
    tokio::time::timeout(timeout, handshake).await??;
    Ok(stream)
}

pub(crate) async fn accept_ssl(
    ssl: Ssl,
    socket: TcpStream,
    timeout: Duration,
) -> Result<SslStream> {
    let mut stream = SslStream::new(ssl, socket)?;
    let handshake = futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_accept(cx));
    tokio::time::timeout(timeout, handshake).await??;
    if stream.ssl().selected_alpn_protocol() == Some(crate::acme::ACME_TLS_ALPN)
        || stream.ssl().ex_data(acme_alpn_ex_index()) == Some(&true)
    {
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        anyhow::bail!("acme-tls/1 validation handshake complete");
    }
    Ok(stream)
}

pub(crate) fn connector(transport: &Transport) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    apply_common_openssl_opts(&mut builder, &transport.tls_policy, true)?;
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

pub(crate) async fn connect(
    connector: &SslConnector,
    name: &str,
    socket: TcpStream,
    require_h2: bool,
) -> Result<Stream> {
    connect_with_sans(connector, name, socket, require_h2, &[]).await
}

pub(crate) async fn connect_with_sans(
    connector: &SslConnector,
    name: &str,
    socket: TcpStream,
    require_h2: bool,
    subject_alt_names: &[crate::upstream::SubjectAltName],
) -> Result<Stream> {
    ensure!(
        !name.is_empty() && !name.contains('\0'),
        "invalid upstream TLS server name"
    );
    let mut cfg = connector.configure()?;
    if !subject_alt_names.is_empty() {
        // Keep full X.509 CA chain verification active (SslVerifyMode::PEER) and SNI = `name`,
        // but validate leaf SANs explicitly against BackendTLSPolicy.spec.validation.subjectAltNames.
        cfg.set_verify_hostname(false);
    }
    let ssl = cfg.into_ssl(name)?;
    let mut stream = SslStream::new(ssl, socket)?;
    futures::future::poll_fn(|cx| Pin::new(&mut stream).poll_connect(cx)).await?;
    if !subject_alt_names.is_empty() {
        let peer = stream
            .ssl()
            .peer_certificate()
            .ok_or_else(|| anyhow::anyhow!("upstream presented no TLS certificate"))?;
        ensure!(
            crate::upstream::SubjectAltName::matches_any_x509(subject_alt_names, &peer),
            "upstream TLS certificate does not match BackendTLSPolicy subjectAltNames"
        );
    }
    ensure!(
        !require_h2 || stream.ssl().selected_alpn_protocol() == Some(b"h2"),
        "upstream did not negotiate required HTTP/2"
    );
    Ok(Stream::Tls(Box::new(stream)))
}

#[cfg(unix)]
pub(crate) use socket::SocketSslStream as SslStream;
#[cfg(not(unix))]
compile_error!("rgnix TLS requires a Unix target");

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
        // Persist the last blocked OpenSSL I/O direction per operation so waking on a
        // cross-direction event (e.g. WANT_WRITE during accept/read, WANT_READ during
        // connect/write) never re-enters `try_io` on the opposite cleared interest and deadlocks.
        handshake_want: Option<Want>,
        read_want: Option<Want>,
        write_want: Option<Want>,
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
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
            Ok(Self {
                ssl,
                tcp,
                handshake_want: None,
                read_want: None,
                write_want: None,
            })
        }

        pub fn ssl(&self) -> &SslRef {
            &self.ssl
        }

        pub fn get_ref(&self) -> &TcpStream {
            &self.tcp
        }

        fn drive_inner<T>(
            ssl: &SslRef,
            tcp: &TcpStream,
            saved_want: &mut Option<Want>,
            cx: &mut Context<'_>,
            default_want: Want,
            mut op: impl FnMut(&SslRef, Interest) -> io::Result<Step<T>>,
        ) -> Poll<io::Result<Option<T>>> {
            let mut wait_write = saved_want.unwrap_or(default_want) == Want::Write;
            loop {
                let interest = if wait_write {
                    Interest::WRITABLE
                } else {
                    Interest::READABLE
                };
                match tcp.try_io(interest, || {
                    clear_errors();
                    op(ssl, interest)
                }) {
                    Ok(Step::Done(v)) => {
                        *saved_want = None;
                        return Poll::Ready(Ok(Some(v)));
                    }
                    Ok(Step::ZeroReturn) => {
                        *saved_want = None;
                        return Poll::Ready(Ok(None));
                    }
                    Ok(Step::Want(Want::Read)) => match tcp.poll_read_ready(cx) {
                        Poll::Pending => {
                            *saved_want = Some(Want::Read);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            *saved_want = None;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => wait_write = false,
                    },
                    Ok(Step::Want(Want::Write)) => match tcp.poll_write_ready(cx) {
                        Poll::Pending => {
                            *saved_want = Some(Want::Write);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => {
                            *saved_want = None;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Ready(Ok(())) => wait_write = true,
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let ready = if wait_write {
                            tcp.poll_write_ready(cx)
                        } else {
                            tcp.poll_read_ready(cx)
                        };
                        match ready {
                            Poll::Pending => {
                                *saved_want =
                                    Some(if wait_write { Want::Write } else { Want::Read });
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(e)) => {
                                *saved_want = None;
                                return Poll::Ready(Err(e));
                            }
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    Err(e) => {
                        *saved_want = None;
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }

        pub(super) fn poll_accept(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match Self::drive_inner(
                &this.ssl,
                &this.tcp,
                &mut this.handshake_want,
                cx,
                Want::Read,
                |ssl, interest| {
                    let ret = unsafe { SSL_accept(ssl_ptr(ssl)) };
                    classify(ssl, ret, (), interest)
                },
            ) {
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
            let this = self.get_mut();
            match Self::drive_inner(
                &this.ssl,
                &this.tcp,
                &mut this.handshake_want,
                cx,
                Want::Write,
                |ssl, interest| {
                    let ret = unsafe { SSL_connect(ssl_ptr(ssl)) };
                    classify(ssl, ret, (), interest)
                },
            ) {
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
            let this = self.get_mut();
            let unfilled = unsafe { buf.unfilled_mut() };
            if unfilled.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let ptr = unfilled.as_mut_ptr().cast();
            let cap = unfilled.len();
            // Drain both already-decrypted bytes and unread `read_ahead` records
            // buffered inside OpenSSL without requiring a fresh kernel readability edge.
            if this.read_want.is_none() && unsafe { SSL_has_pending(ssl_ptr(&this.ssl)) } != 0 {
                clear_errors();
                let mut nread = 0usize;
                let ret = unsafe { SSL_read_ex(ssl_ptr(&this.ssl), ptr, cap, &mut nread) };
                match classify(&this.ssl, ret, nread, Interest::READABLE) {
                    Ok(Step::Done(n)) => {
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Ok(Step::ZeroReturn) => return Poll::Ready(Ok(())),
                    Ok(Step::Want(Want::Write)) => this.read_want = Some(Want::Write),
                    Ok(Step::Want(Want::Read)) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
            match Self::drive_inner(
                &this.ssl,
                &this.tcp,
                &mut this.read_want,
                cx,
                Want::Read,
                |ssl, interest| {
                    let mut nread = 0usize;
                    let ret = unsafe { SSL_read_ex(ssl_ptr(ssl), ptr, cap, &mut nread) };
                    classify(ssl, ret, nread, interest)
                },
            ) {
                Poll::Ready(Ok(Some(nread))) => {
                    unsafe { buf.assume_init(nread) };
                    buf.advance(nread);
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Ok(None)) => Poll::Ready(Ok(())),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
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
            let this = self.get_mut();
            match Self::drive_inner(
                &this.ssl,
                &this.tcp,
                &mut this.write_want,
                cx,
                Want::Write,
                |ssl, interest| {
                    let mut written = 0usize;
                    let ret = unsafe {
                        SSL_write_ex(ssl_ptr(ssl), buf.as_ptr().cast(), buf.len(), &mut written)
                    };
                    classify(ssl, ret, written, interest)
                },
            ) {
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

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match Self::drive_inner(
                &this.ssl,
                &this.tcp,
                &mut this.handshake_want,
                cx,
                Want::Write,
                |ssl, interest| {
                    let ret = unsafe { SSL_shutdown(ssl_ptr(ssl)) };
                    if ret >= 0 {
                        Ok(Step::Done(()))
                    } else {
                        classify(ssl, ret, (), interest)
                    }
                },
            ) {
                Poll::Ready(Ok(_)) => Pin::new(&mut this.tcp).poll_shutdown(cx),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            }
        }
    }
}

#[cfg(unix)]
pub(crate) use rustls_socket::RustlsStream;

#[cfg(unix)]
mod rustls_socket {
    use std::{
        io::{self, BufRead, Write},
        os::fd::{AsRawFd, RawFd},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, Interest, ReadBuf},
        net::TcpStream,
    };

    struct FdIo(RawFd);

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

    pub(crate) struct RustlsStream {
        conn: rustls::ServerConnection,
        tcp: TcpStream,
        eof: bool,
        close_notify_sent: bool,
    }

    impl RustlsStream {
        pub(super) fn new(conn: rustls::ServerConnection, tcp: TcpStream) -> Self {
            Self {
                conn,
                tcp,
                eof: false,
                close_notify_sent: false,
            }
        }

        #[inline]
        pub fn conn(&self) -> &rustls::ServerConnection {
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
                // rustls's Reader::fill_buf() returns Ok(&[]) only when a TLS close_notify
                // alert has been received; unclean TCP EOF returns Err(UnexpectedEof).
                return Ok(ReadDecrypted::CleanEof);
            }
            let take = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..take]);
            reader.consume(take);
            Ok(ReadDecrypted::Progress)
        }

        pub(super) fn poll_accept(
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

    enum ReadDecrypted {
        Progress,
        NeedRead,
        CleanEof,
    }

    impl AsyncRead for RustlsStream {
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
                        // Loop back to read_decrypted_into so rustls emits CleanEof iff
                        // close_notify arrived, or Err(UnexpectedEof) on unclean truncation.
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

    impl AsyncWrite for RustlsStream {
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
    Tls(Box<SslStream>),
    Rustls(Box<RustlsStream>),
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
    // Keep OpenSSL read/write buffers allocated across keepalive requests.
    unsafe {
        SSL_CTX_ctrl(
            builder.as_ptr().cast(),
            OPENSSL_CTRL_CLEAR_MODE,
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
        match self {
            Self::Plain(stream) => {
                // An expired final flush must discard queued bytes rather than let the
                // kernel deliver them after close. No linger policy changes on success.
                #[allow(deprecated)]
                let _ = stream.set_linger(Some(std::time::Duration::ZERO));
            }
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(stream) => stream.set_linger_zero(),
            Self::Tls(stream) => {
                #[allow(deprecated)]
                let _ = stream.get_ref().set_linger(Some(std::time::Duration::ZERO));
            }
            Self::Rustls(stream) => {
                #[allow(deprecated)]
                let _ = stream.get_ref().set_linger(Some(std::time::Duration::ZERO));
            }
        }
    }
    pub fn h2(&self) -> bool {
        match self {
            Self::Tls(s) => s.ssl().selected_alpn_protocol() == Some(b"h2"),
            Self::Rustls(s) => s.conn().alpn_protocol() == Some(b"h2"),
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
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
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
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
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
            Self::Tls(s) => {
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
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            Self::PlainUring(s) => s.is_write_vectored(),
            Self::Tls(_) | Self::Rustls(_) => true,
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
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_flush(cx),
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
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Rustls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::SocketAddr,
        task::{Context, Poll},
    };

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    fn simple_acceptor(
        cert: &openssl::x509::X509,
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        read_ahead: bool,
        groups: Option<&str>,
    ) -> SslAcceptor {
        let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        if read_ahead {
            acc.set_read_ahead(true);
        }
        acc.set_certificate(cert).unwrap();
        acc.set_private_key(key).unwrap();
        if let Some(g) = groups {
            acc.set_groups_list(g).unwrap();
        }
        acc.build()
    }

    fn insecure_connector() -> SslConnector {
        let mut conn = SslConnector::builder(SslMethod::tls()).unwrap();
        conn.set_verify(openssl::ssl::SslVerifyMode::NONE);
        conn.build()
    }

    #[tokio::test]
    async fn unrelated_crypto_error_does_not_close_a_waiting_tls_connection() {
        let (certificate, key, _) = localhost_cert();
        let (socket, client) = tcp_pair().await;
        let acceptor = simple_acceptor(&certificate, &key, false, None);
        let connector = insecure_connector();
        let (server, client) = tokio::join!(
            accept(&acceptor, socket, Duration::from_secs(5)),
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

    #[tokio::test]
    async fn tls_accept_and_read_ahead_handle_multi_record_and_small_socket_buffers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (cert, key, _) = localhost_cert();
        let (server_tcp, client_tcp) = tcp_pair().await;
        // Force small socket buffers to stress WANT_WRITE during handshake and back-to-back records.
        let srv_sock = socket2::SockRef::from(&server_tcp);
        let _ = srv_sock.set_send_buffer_size(4096);
        let cli_sock = socket2::SockRef::from(&client_tcp);
        let _ = cli_sock.set_recv_buffer_size(4096);

        let acceptor = simple_acceptor(&cert, &key, true, None);
        let connector = insecure_connector();
        let (srv, cli) = tokio::join!(
            accept(&acceptor, server_tcp, Duration::from_secs(5)),
            connect(&connector, "localhost", client_tcp, false)
        );
        let mut srv = srv.unwrap();
        let mut cli = cli.unwrap();
        // Write two distinct small TLS records back-to-back so read_ahead buffers the second.
        cli.write_all(b"first-record").await.unwrap();
        cli.write_all(b"second-record").await.unwrap();
        let mut a = [0u8; 12];
        let mut b = [0u8; 13];
        tokio::time::timeout(Duration::from_secs(2), async {
            srv.read_exact(&mut a).await.unwrap();
            srv.read_exact(&mut b).await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(&a, b"first-record");
        assert_eq!(&b, b"second-record");
        // Verify handshake_timeout respects tight header_timeout and caps default 60s at 10s.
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

    fn localhost_cert() -> (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
        crate::model::Certificate,
    ) {
        crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1)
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
        snapshot.reindex();
        let acceptor = acceptor(
            snapshot.tls_names(addr).unwrap().clone(),
            &listener_cfg,
            None,
        )?;
        let (server_tcp, client_tcp) = tcp_pair().await;

        let mut conn_builder = SslConnector::builder(SslMethod::tls())?;
        conn_builder.set_verify(openssl::ssl::SslVerifyMode::NONE);
        conn_builder.set_groups_list(client_groups)?;
        if let Some(ver) = client_max_ver {
            conn_builder.set_max_proto_version(Some(ver))?;
        }
        let connector = conn_builder.build();
        let (srv, cli) = tokio::join!(
            accept(&acceptor, server_tcp, Duration::from_secs(5)),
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
                ..Default::default()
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
                ..Default::default()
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
                    ..Default::default()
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
                    ..Default::default()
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
                ..Default::default()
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
            let (srv_tcp, cli_tcp) = tcp_pair().await;
            let srv_a = simple_acceptor(&cert, &key, false, Some(srv_groups));
            let (srv, cli) = tokio::join!(
                accept(&srv_a, srv_tcp, Duration::from_secs(5)),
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

    #[tokio::test]
    async fn multi_sni_resumption_isolates_hosts_rotations_and_mtls() {
        use openssl::ssl::{SslConnector, SslMethod, SslSession, SslVerifyMode};
        use openssl::x509::X509;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cert_a, _, model_a) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let (cert_b, _, model_b) =
            crate::certificates::test_self_signed("b.example.test", &["b.example.test"], &[], 1);
        let model_a = Arc::new(model_a);
        let model_b = Arc::new(model_b);
        let addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let listener = ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };

        let make_acceptor = |mtls_on_b: bool| {
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
            snap.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: "a.example.test".into(),
                ingress: false,
                default: true,
                certificate: Some(model_a.clone()),
                client_auth: Default::default(),
            });
            snap.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: "b.example.test".into(),
                ingress: false,
                default: false,
                certificate: Some(model_b.clone()),
                client_auth: if mtls_on_b {
                    let mut policy = crate::security::mtls::Policy {
                        mode: crate::security::mtls::Mode::Required,
                        ..Default::default()
                    };
                    policy
                        .set_ca(String::from_utf8(cert_b.to_pem().unwrap()).unwrap())
                        .unwrap();
                    policy
                } else {
                    Default::default()
                },
            });
            snap.reindex();
            acceptor(snap.tls_names(addr).unwrap().clone(), &listener, None).unwrap()
        };

        fn make_client(
            ca_a: &X509,
            ca_b: &X509,
            version: SslVersion,
        ) -> (SslConnector, Arc<std::sync::Mutex<Option<SslSession>>>) {
            let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
            cli_b.set_min_proto_version(Some(version)).unwrap();
            cli_b.set_max_proto_version(Some(version)).unwrap();
            cli_b.set_verify(SslVerifyMode::PEER);
            let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
            store.add_cert(ca_a.clone()).unwrap();
            store.add_cert(ca_b.clone()).unwrap();
            cli_b.set_cert_store(store.build());
            let captured = Arc::new(std::sync::Mutex::new(None::<SslSession>));
            let cap_clone = captured.clone();
            cli_b.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::CLIENT);
            cli_b.set_new_session_callback(move |_, sess| {
                *cap_clone.lock().unwrap() = Some(sess);
            });
            (cli_b.build(), captured)
        }

        async fn handshake(
            srv_acceptor: &SslAcceptor,
            cli_conn: &SslConnector,
            captured: &Arc<std::sync::Mutex<Option<SslSession>>>,
            sni: &str,
            prev: Option<&SslSession>,
        ) -> (bool, Option<SslSession>, Vec<u8>) {
            *captured.lock().unwrap() = None;
            let (srv_tcp, cli_tcp) = tcp_pair().await;

            let mut ssl = cli_conn.configure().unwrap().into_ssl(sni).unwrap();
            if let Some(sess) = prev {
                unsafe { ssl.set_session(sess).unwrap() };
            }
            let mut cli_stream = SslStream::new(ssl, cli_tcp).unwrap();
            let srv_fut = async move {
                let mut srv = accept(srv_acceptor, srv_tcp, Duration::from_secs(5))
                    .await
                    .unwrap();
                srv.write_all(b"ok").await.unwrap();
                let mut eof = [0u8; 8];
                let _ = srv.read(&mut eof).await;
                let _ = srv.shutdown().await;
            };
            let cli_fut = async move {
                futures::future::poll_fn(|cx| Pin::new(&mut cli_stream).poll_connect(cx))
                    .await
                    .unwrap();
                let mut buf = [0u8; 8];
                let _ = cli_stream.read(&mut buf).await.unwrap();
                let reused = cli_stream.ssl().session_reused();
                let peer_der = cli_stream
                    .ssl()
                    .peer_certificate()
                    .unwrap()
                    .to_der()
                    .unwrap();
                let sess = captured
                    .lock()
                    .unwrap()
                    .clone()
                    .or_else(|| cli_stream.ssl().session().map(|s| s.to_owned()));
                let _ = cli_stream.shutdown().await;
                (reused, sess, peer_der)
            };
            let ((), out) = tokio::join!(srv_fut, cli_fut);
            out
        }

        let acc1 = make_acceptor(false);
        for ver in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
            let (cli_conn, captured) = make_client(&cert_a, &cert_b, ver);
            let (r1, s1, der1) =
                handshake(&acc1, &cli_conn, &captured, "a.example.test", None).await;
            assert!(!r1);
            assert_eq!(der1, cert_a.to_der().unwrap());
            let sess_a = s1.expect("multi-SNI listener must issue session/ticket");

            let (r2, _, der2) =
                handshake(&acc1, &cli_conn, &captured, "a.example.test", Some(&sess_a)).await;
            assert!(r2, "same host must resume on multi-SNI listener ({ver:?})");
            assert_eq!(der2, cert_a.to_der().unwrap());

            // Presenting host A's session ticket for host B must NOT cross-resume host A.
            let (r_cross, _, der_cross) =
                handshake(&acc1, &cli_conn, &captured, "b.example.test", Some(&sess_a)).await;
            assert!(
                !r_cross,
                "cross-SNI session ticket must not resume another host ({ver:?})"
            );
            assert_eq!(der_cross, cert_b.to_der().unwrap());

            // New acceptor generation (cert/policy rotation) must invalidate old sessions.
            let acc2 = make_acceptor(false);
            let (r_rot, _, _) =
                handshake(&acc2, &cli_conn, &captured, "a.example.test", Some(&sess_a)).await;
            assert!(
                !r_rot,
                "rotated acceptor must invalidate previous multi-SNI session ({ver:?})"
            );
        }

        // If any host enables mTLS, resumption must stay completely disabled on that listener.
        let acc_mtls = make_acceptor(true);
        let (cli_conn, captured) = make_client(&cert_a, &cert_b, SslVersion::TLS1_3);
        let (r1, s1, _) = handshake(&acc_mtls, &cli_conn, &captured, "a.example.test", None).await;
        assert!(!r1);
        if let Some(sess) = s1 {
            let (r2, _, _) = handshake(
                &acc_mtls,
                &cli_conn,
                &captured,
                "a.example.test",
                Some(&sess),
            )
            .await;
            assert!(!r2, "listener with any mTLS host must disable resumption");
        }
    }

    #[tokio::test]
    async fn acme_tls_alpn01_closes_after_handshake_and_cannot_bypass_mtls() {
        use tokio::io::AsyncReadExt;
        let (cert_a, _, model_a) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let listener = ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut policy = crate::security::mtls::Policy {
            mode: crate::security::mtls::Mode::Required,
            ..Default::default()
        };
        policy
            .set_ca(String::from_utf8(cert_a.to_pem().unwrap()).unwrap())
            .unwrap();
        let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
        snap.certificates.push(crate::model::TlsHost {
            listener: addr,
            name: "a.example.test".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(model_a)),
            client_auth: policy,
        });
        snap.reindex();

        let acme = crate::acme::AcmeState::new();
        let alpn_cert =
            crate::acme::build_tls_alpn01_certificate("a.example.test", "tok.thumb").unwrap();
        let expected_der = alpn_cert.leaf.to_der().unwrap();
        acme.set_tls_alpn01("a.example.test", alpn_cert);

        let srv_acceptor = acceptor(
            snap.tls_names(addr).unwrap().clone(),
            &listener,
            Some(acme.clone()),
        )
        .unwrap();

        // 1. Client offering `acme-tls/1` completes TLS handshake and receives the ALPN-01 cert,
        //    but the server MUST immediately shut down and refuse to return an HTTP stream.
        let (srv_tcp, cli_tcp) = tcp_pair().await;
        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b.set_verify(openssl::ssl::SslVerifyMode::NONE);
        cli_b.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
        let cli_conn = cli_b.build();
        let ssl = cli_conn
            .configure()
            .unwrap()
            .into_ssl("a.example.test")
            .unwrap();
        let mut cli_stream = SslStream::new(ssl, cli_tcp).unwrap();
        let srv_acc = srv_acceptor.clone();
        let srv_fut = async move { accept(&srv_acc, srv_tcp, Duration::from_secs(5)).await };
        let cli_fut = async move {
            futures::future::poll_fn(|cx| Pin::new(&mut cli_stream).poll_connect(cx))
                .await
                .unwrap();
            let alpn = cli_stream
                .ssl()
                .selected_alpn_protocol()
                .map(|b| b.to_vec());
            let der = cli_stream
                .ssl()
                .peer_certificate()
                .unwrap()
                .to_der()
                .unwrap();
            let mut buf = [0u8; 16];
            let read_res = cli_stream.read(&mut buf).await;
            (alpn, der, read_res)
        };
        let (srv_res, (alpn, der, read_res)) = tokio::join!(srv_fut, cli_fut);
        assert_eq!(alpn.as_deref(), Some(crate::acme::ACME_TLS_ALPN));
        assert_eq!(der, expected_der);
        assert!(
            srv_res.is_err(),
            "accept_ssl must reject acme-tls/1 streams after handshake so HTTP/mTLS cannot be bypassed"
        );
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "client must observe clean close/EOF after acme-tls/1 handshake"
        );

        // 2. Normal http/1.1 connection without a client cert MUST still be rejected by mTLS.
        let (srv_tcp2, cli_tcp2) = tcp_pair().await;
        let mut cli_b2 = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b2.set_verify(openssl::ssl::SslVerifyMode::NONE);
        cli_b2.set_alpn_protos(b"\x08http/1.1").unwrap();
        let ssl2 = cli_b2
            .build()
            .configure()
            .unwrap()
            .into_ssl("a.example.test")
            .unwrap();
        let mut cli_stream2 = SslStream::new(ssl2, cli_tcp2).unwrap();
        let srv_fut2 = async move { accept(&srv_acceptor, srv_tcp2, Duration::from_secs(5)).await };
        let cli_fut2 = async move {
            let res =
                futures::future::poll_fn(|cx| Pin::new(&mut cli_stream2).poll_connect(cx)).await;
            if res.is_ok() {
                let mut buf = [0u8; 8];
                let _ = cli_stream2.read(&mut buf).await;
            }
            res
        };
        let (srv_res2, _) = tokio::join!(srv_fut2, cli_fut2);
        assert!(
            srv_res2.is_err(),
            "mTLS listener must still reject normal http/1.1 client without certificate"
        );
    }

    #[tokio::test]
    async fn acme_tls_alpn01_normalizes_sni_fails_closed_expired_and_cert_swap_invalidates_resumption()
     {
        use openssl::ssl::{SslConnector, SslMethod, SslSession, SslVerifyMode};
        use openssl::x509::X509;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cert_a1, _, model_a1) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let (cert_a2, _, model_a2) =
            crate::certificates::test_self_signed("a2.example.test", &["a.example.test"], &[], 2);
        let addr: std::net::SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let listener = ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        };
        let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
        snap.certificates.push(crate::model::TlsHost {
            listener: addr,
            name: "a.example.test".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(model_a1)),
            client_auth: Default::default(),
        });
        snap.reindex();

        let acme = crate::acme::AcmeState::new();
        let srv_acceptor = acceptor(
            snap.tls_names(addr).unwrap().clone(),
            &listener,
            Some(acme.clone()),
        )
        .unwrap();

        // 1. Uppercase + trailing-dot SNI (`A.EXAMPLE.TEST.`) must match active `acme-tls/1`
        //    challenge cert and still close cleanly after TLS handshake.
        let alpn_cert =
            crate::acme::build_tls_alpn01_certificate("a.example.test", "tok.thumb").unwrap();
        let expected_der = alpn_cert.leaf.to_der().unwrap();
        acme.set_tls_alpn01("a.example.test", alpn_cert);

        let (srv_tcp, cli_tcp) = tcp_pair().await;
        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b.set_verify(SslVerifyMode::NONE);
        cli_b.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
        let ssl = cli_b
            .build()
            .configure()
            .unwrap()
            .into_ssl("A.EXAMPLE.TEST.")
            .unwrap();
        let mut cli_stream = SslStream::new(ssl, cli_tcp).unwrap();
        let (srv_res, (alpn, der)) = tokio::join!(
            accept(&srv_acceptor, srv_tcp, Duration::from_secs(5)),
            async move {
                futures::future::poll_fn(|cx| Pin::new(&mut cli_stream).poll_connect(cx))
                    .await
                    .unwrap();
                let alpn = cli_stream
                    .ssl()
                    .selected_alpn_protocol()
                    .map(|b| b.to_vec());
                let der = cli_stream
                    .ssl()
                    .peer_certificate()
                    .unwrap()
                    .to_der()
                    .unwrap();
                let mut buf = [0u8; 8];
                let _ = cli_stream.read(&mut buf).await;
                (alpn, der)
            }
        );
        assert_eq!(alpn.as_deref(), Some(crate::acme::ACME_TLS_ALPN));
        assert_eq!(der, expected_der);
        assert!(
            srv_res.is_err(),
            "acme-tls/1 must terminate after handshake even for uppercase/trailing-dot SNI"
        );

        // 2. Expired `acme-tls/1` challenge cert must fail closed (never served).
        let expired_alpn = {
            let key = crate::acme::generate_p256_key().unwrap();
            let mut name_b = openssl::x509::X509NameBuilder::new().unwrap();
            name_b.append_entry_by_text("CN", "a.example.test").unwrap();
            let name = name_b.build();
            let mut b = openssl::x509::X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            let ser = openssl::bn::BigNum::from_u32(7)
                .unwrap()
                .to_asn1_integer()
                .unwrap();
            b.set_serial_number(&ser).unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(&name).unwrap();
            b.set_pubkey(&key).unwrap();
            let nb = openssl::asn1::Asn1Time::from_unix(1_000).unwrap();
            let na = openssl::asn1::Asn1Time::from_unix(2_000).unwrap();
            b.set_not_before(&nb).unwrap();
            b.set_not_after(&na).unwrap();
            let ctx = b.x509v3_context(None, None);
            let san = openssl::x509::extension::SubjectAlternativeName::new()
                .dns("a.example.test")
                .build(&ctx)
                .unwrap();
            b.append_extension(san).unwrap();
            b.sign(&key, openssl::hash::MessageDigest::sha256())
                .unwrap();
            Arc::new(crate::model::Certificate::from_parts(
                b.build(),
                Vec::new(),
                key,
            ))
        };
        acme.set_tls_alpn01("a.example.test", expired_alpn);
        let (srv_tcp_exp, cli_tcp_exp) = tcp_pair().await;
        let mut cli_exp_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_exp_b.set_verify(SslVerifyMode::NONE);
        cli_exp_b.set_alpn_protos(b"\x0aacme-tls/1").unwrap();
        let ssl_exp = cli_exp_b
            .build()
            .configure()
            .unwrap()
            .into_ssl("a.example.test")
            .unwrap();
        let mut cli_exp = SslStream::new(ssl_exp, cli_tcp_exp).unwrap();
        let (_, cli_exp_res) = tokio::join!(
            accept(&srv_acceptor, srv_tcp_exp, Duration::from_secs(5)),
            async move {
                let res =
                    futures::future::poll_fn(|cx| Pin::new(&mut cli_exp).poll_connect(cx)).await;
                let alpn = res
                    .as_ref()
                    .ok()
                    .and_then(|_| cli_exp.ssl().selected_alpn_protocol().map(|b| b.to_vec()));
                (res.is_ok(), alpn)
            }
        );
        assert_ne!(
            cli_exp_res.1.as_deref(),
            Some(crate::acme::ACME_TLS_ALPN),
            "expired acme-tls/1 challenge cert must never be negotiated"
        );
        acme.clear_tls_alpn01("a.example.test");

        // 3. Live ACME issued cert swap on the SAME SslAcceptor must invalidate prior TLS 1.3
        //    session tickets via `sid_ctx` (no stale cert resumption).
        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        cli_b
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        cli_b.set_verify(SslVerifyMode::PEER);
        let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
        store.add_cert(cert_a1.clone()).unwrap();
        store.add_cert(cert_a2.clone()).unwrap();
        cli_b.set_cert_store(store.build());
        let captured = Arc::new(std::sync::Mutex::new(None::<SslSession>));
        let cap_clone = captured.clone();
        cli_b.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::CLIENT);
        cli_b.set_new_session_callback(move |_, sess| {
            *cap_clone.lock().unwrap() = Some(sess);
        });
        let cli_conn = cli_b.build();

        async fn tls13_hs(
            srv_acceptor: &SslAcceptor,
            cli_conn: &SslConnector,
            captured: &Arc<std::sync::Mutex<Option<SslSession>>>,
            prev: Option<&SslSession>,
        ) -> (bool, Option<SslSession>, Vec<u8>) {
            *captured.lock().unwrap() = None;
            let (srv_tcp, cli_tcp) = tcp_pair().await;
            let mut ssl = cli_conn
                .configure()
                .unwrap()
                .into_ssl("a.example.test")
                .unwrap();
            if let Some(s) = prev {
                unsafe { ssl.set_session(s).unwrap() };
            }
            let mut cli_stream = SslStream::new(ssl, cli_tcp).unwrap();
            let ((), out) = tokio::join!(
                async move {
                    let mut srv = accept(srv_acceptor, srv_tcp, Duration::from_secs(5))
                        .await
                        .unwrap();
                    srv.write_all(b"ok").await.unwrap();
                    let mut eof = [0u8; 8];
                    let _ = srv.read(&mut eof).await;
                    let _ = srv.shutdown().await;
                },
                async move {
                    futures::future::poll_fn(|cx| Pin::new(&mut cli_stream).poll_connect(cx))
                        .await
                        .unwrap();
                    let mut buf = [0u8; 8];
                    let _ = cli_stream.read(&mut buf).await.unwrap();
                    let reused = cli_stream.ssl().session_reused();
                    let der = cli_stream
                        .ssl()
                        .peer_certificate()
                        .unwrap()
                        .to_der()
                        .unwrap();
                    let sess = captured
                        .lock()
                        .unwrap()
                        .clone()
                        .or_else(|| cli_stream.ssl().session().map(|s| s.to_owned()));
                    let _ = cli_stream.shutdown().await;
                    (reused, sess, der)
                }
            );
            out
        }

        let (r1, s1, der1) = tls13_hs(&srv_acceptor, &cli_conn, &captured, None).await;
        assert!(!r1);
        assert_eq!(der1, cert_a1.to_der().unwrap());
        let sess1 = s1.expect("TLS 1.3 session ticket issued");

        let (r2, _, der2) = tls13_hs(&srv_acceptor, &cli_conn, &captured, Some(&sess1)).await;
        assert!(r2, "same live cert must resume before ACME swap");
        assert_eq!(der2, cert_a1.to_der().unwrap());

        acme.set_issued("a.example.test", Arc::new(model_a2));
        let (r3, _, der3) = tls13_hs(&srv_acceptor, &cli_conn, &captured, Some(&sess1)).await;
        assert!(
            !r3,
            "live ACME cert swap must invalidate prior TLS 1.3 session ticket via sid_ctx"
        );
        assert_eq!(der3, cert_a2.to_der().unwrap());

        // 4. Malformed SNI extensions must fail parsing (mapped to DECODE_ERROR).
        assert!(parse_client_hello_sni_ext(&[0]).is_err());
        assert!(parse_client_hello_sni_ext(&[0, 3, 0, 0, 0]).is_err()); // empty host_name
        assert!(parse_client_hello_sni_ext(&[0, 5, 0, 0, 2, b'a', 0]).is_err()); // embedded NUL
        assert!(
            parse_client_hello_sni_ext(&[0, 8, 0, 0, 1, b'a', 0, 0, 1, b'b']).is_err(),
            "duplicate host_name must be rejected"
        );
        let _ = X509::from_der(&der3).unwrap();
    }

    #[tokio::test]
    async fn acme_cert_is_not_substituted_for_unmatched_fallback_or_wildcard_default_host() {
        use tokio::io::AsyncWriteExt;
        let (pub_cert, pub_key, _) = crate::certificates::test_self_signed(
            "public.example.test",
            &["public.example.test"],
            &[],
            7,
        );
        let (adm_cert, adm_key, _) = crate::certificates::test_self_signed(
            "admin.example.test",
            &["admin.example.test"],
            &[],
            7,
        );
        let pub_model = Arc::new(crate::model::Certificate::from_parts(
            pub_cert.clone(),
            vec![],
            pub_key,
        ));
        let adm_model = Arc::new(crate::model::Certificate::from_parts(
            adm_cert.clone(),
            vec![],
            adm_key,
        ));
        let acme = crate::acme::AcmeState::new();
        // Listener A holds an ACME-issued cert for admin.example.test in the process-wide AcmeState.
        acme.set_issued("admin.example.test", adm_model);

        let addr: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
        for default_name in ["public.example.test", "_"] {
            let listener = ListenerConfig {
                address: addr,
                tls: true,
                http2: false,
                proxy_protocol: false,
                proxy_trusted: vec![],
                tls_policy: Default::default(),
            };
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
            snap.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: default_name.into(),
                ingress: false,
                default: true,
                certificate: Some(pub_model.clone()),
                client_auth: crate::security::mtls::Policy::default(),
            });
            snap.reindex();
            let srv_acceptor = acceptor(
                snap.tls_names(addr).unwrap().clone(),
                &listener,
                Some(acme.clone()),
            )
            .unwrap();
            let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
            cli_b.set_verify(openssl::ssl::SslVerifyMode::NONE);
            let cli_conn = cli_b.build();

            let (srv_tcp, cli_tcp) = tcp_pair().await;
            let ssl = cli_conn
                .configure()
                .unwrap()
                .into_ssl("admin.example.test")
                .unwrap();
            let mut cli_stream = SslStream::new(ssl, cli_tcp).unwrap();
            let ((), served_der) = tokio::join!(
                async move {
                    let mut srv = accept(&srv_acceptor, srv_tcp, Duration::from_secs(5))
                        .await
                        .unwrap();
                    let _ = srv.write_all(b"ok").await;
                    let _ = srv.shutdown().await;
                },
                async move {
                    futures::future::poll_fn(|cx| Pin::new(&mut cli_stream).poll_connect(cx))
                        .await
                        .unwrap();
                    let der = cli_stream
                        .ssl()
                        .peer_certificate()
                        .unwrap()
                        .to_der()
                        .unwrap();
                    let _ = cli_stream.shutdown().await;
                    der
                }
            );
            assert_eq!(
                served_der,
                pub_cert.to_der().unwrap(),
                "fallback host {default_name:?} must never substitute admin.example.test ACME cert"
            );
        }
    }

    #[tokio::test]
    async fn rustls_tcp_server_acceptor_negotiates_tls13_pqc_and_coalesces_vectored_writes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (_, _, cert) = localhost_cert();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: crate::tls_policy::TlsPolicy::default(),
        };
        let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
        snap.certificates.push(crate::model::TlsHost {
            listener: addr,
            name: "localhost".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(cert)),
            client_auth: crate::security::mtls::Policy::default(),
        });
        snap.reindex();
        let cfg = try_rustls_server_config(snap.tls_names(addr).unwrap().clone(), &listener, None)
            .unwrap()
            .expect("rustls server config");

        let (srv_tcp, cli_tcp) = tcp_pair().await;
        let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
        cli_b.set_verify(openssl::ssl::SslVerifyMode::NONE);
        if crate::tls_policy::CryptoCapabilities::detect().openssl_pqc_ready() {
            cli_b.set_groups_list("X25519MLKEM768:X25519").unwrap();
        }
        let cli_conn = cli_b.build();
        let ssl = cli_conn.configure().unwrap().into_ssl("localhost").unwrap();
        let mut cli = SslStream::new(ssl, cli_tcp).unwrap();

        let (srv_res, cli_res) = tokio::join!(
            async move {
                let mut srv = accept_rustls(cfg, srv_tcp, Duration::from_secs(5))
                    .await
                    .unwrap();
                let ver = srv.conn().protocol_version();
                let cipher =
                    crate::tls_policy::rustls_cipher_label(srv.conn().negotiated_cipher_suite());
                let group = srv
                    .conn()
                    .negotiated_key_exchange_group()
                    .map(|g| crate::tls_policy::rustls_group_label(g.name()));
                let mut req = [0u8; 16];
                srv.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"GET / HTTP/1.1\r\n");
                let bufs = [
                    std::io::IoSlice::new(b"HTTP/1.1 200 OK\r\n\r\n"),
                    std::io::IoSlice::new(b"hello-rustls-tls"),
                ];
                let n = srv.write_vectored(&bufs).await.unwrap();
                assert_eq!(n, 19 + 16);
                srv.flush().await.unwrap();
                srv.shutdown().await.unwrap();
                (ver, cipher, group)
            },
            async move {
                futures::future::poll_fn(|cx| Pin::new(&mut cli).poll_connect(cx))
                    .await
                    .unwrap();
                cli.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                cli.flush().await.unwrap();
                let mut resp = Vec::new();
                cli.read_to_end(&mut resp).await.unwrap();
                resp
            }
        );
        assert_eq!(srv_res.0, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(srv_res.1, "TLS_AES_256_GCM_SHA384");
        if crate::tls_policy::CryptoCapabilities::detect().openssl_pqc_ready() {
            assert_eq!(srv_res.2, Some("X25519MLKEM768"));
        }
        assert_eq!(cli_res, b"HTTP/1.1 200 OK\r\n\r\nhello-rustls-tls");
    }

    #[tokio::test]
    async fn rustls_multi_sni_resumption_isolates_hosts_and_rotations() {
        use openssl::ssl::{SslConnector, SslMethod, SslSession, SslVerifyMode};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (cert_a, _, model_a) =
            crate::certificates::test_self_signed("a.example.test", &["a.example.test"], &[], 1);
        let (cert_b, _, model_b) =
            crate::certificates::test_self_signed("b.example.test", &["b.example.test"], &[], 1);
        let model_a = Arc::new(model_a);
        let model_b = Arc::new(model_b);
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let listener = ListenerConfig {
            address: addr,
            tls: true,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: crate::tls_policy::TlsPolicy::default(),
        };
        let make_cfg = || {
            let mut snap = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
            snap.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: "a.example.test".into(),
                ingress: false,
                default: true,
                certificate: Some(model_a.clone()),
                client_auth: Default::default(),
            });
            snap.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: "b.example.test".into(),
                ingress: false,
                default: false,
                certificate: Some(model_b.clone()),
                client_auth: Default::default(),
            });
            snap.reindex();
            try_rustls_server_config(snap.tls_names(addr).unwrap().clone(), &listener, None)
                .unwrap()
                .expect("multi-SNI rustls server config")
        };

        async fn handshake(
            cfg: Arc<rustls::ServerConfig>,
            cli_conn: &SslConnector,
            captured: &Arc<std::sync::Mutex<Option<SslSession>>>,
            sni: &str,
            resume_with: Option<&SslSession>,
        ) -> (
            bool,
            Option<rustls::HandshakeKind>,
            Option<SslSession>,
            Vec<u8>,
        ) {
            *captured.lock().unwrap() = None;
            let (srv_tcp, cli_tcp) = tcp_pair().await;
            let mut ssl = cli_conn.configure().unwrap().into_ssl(sni).unwrap();
            if let Some(sess) = resume_with {
                unsafe { ssl.set_session(sess).unwrap() };
            }
            let mut cli = SslStream::new(ssl, cli_tcp).unwrap();
            let (srv_kind, (reused, peer_der)) = tokio::join!(
                async move {
                    let mut srv = accept_rustls(cfg, srv_tcp, Duration::from_secs(5))
                        .await
                        .unwrap();
                    let kind = srv.conn().handshake_kind();
                    let mut buf = [0u8; 4];
                    srv.read_exact(&mut buf).await.unwrap();
                    srv.write_all(b"pong").await.unwrap();
                    srv.flush().await.unwrap();
                    srv.shutdown().await.unwrap();
                    kind
                },
                async move {
                    futures::future::poll_fn(|cx| Pin::new(&mut cli).poll_connect(cx))
                        .await
                        .unwrap();
                    cli.write_all(b"ping").await.unwrap();
                    cli.flush().await.unwrap();
                    let mut resp = Vec::new();
                    cli.read_to_end(&mut resp).await.unwrap();
                    assert_eq!(resp, b"pong");
                    let reused = cli.ssl().session_reused();
                    let peer_der = cli
                        .ssl()
                        .peer_certificate()
                        .map(|c| c.to_der().unwrap())
                        .unwrap_or_default();
                    let _ = cli.shutdown().await;
                    (reused, peer_der)
                }
            );
            let sess = captured.lock().unwrap().take();
            (reused, srv_kind, sess, peer_der)
        }

        let der_a = cert_a.to_der().unwrap();
        let der_b = cert_b.to_der().unwrap();

        for ver in [SslVersion::TLS1_3, SslVersion::TLS1_2] {
            let mut cli_b = SslConnector::builder(SslMethod::tls()).unwrap();
            cli_b.set_min_proto_version(Some(ver)).unwrap();
            cli_b.set_max_proto_version(Some(ver)).unwrap();
            cli_b.set_verify(SslVerifyMode::PEER);
            let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
            store.add_cert(cert_a.clone()).unwrap();
            store.add_cert(cert_b.clone()).unwrap();
            cli_b.set_cert_store(store.build());
            let captured = Arc::new(std::sync::Mutex::new(None::<SslSession>));
            let cap_clone = captured.clone();
            cli_b.set_session_cache_mode(openssl::ssl::SslSessionCacheMode::CLIENT);
            cli_b.set_new_session_callback(move |_, sess| {
                *cap_clone.lock().unwrap() = Some(sess);
            });
            let cli_conn = cli_b.build();

            let cfg1 = make_cfg();
            let (reused0, kind0, sess_a, peer0) =
                handshake(cfg1.clone(), &cli_conn, &captured, "a.example.test", None).await;
            assert!(!reused0);
            assert_eq!(kind0, Some(rustls::HandshakeKind::Full));
            assert_eq!(peer0, der_a);
            let sess_a = sess_a.expect("multi-SNI rustls must issue resumable session");

            // Same SNI on same ServerConfig resumes.
            let (reused_same, kind_same, sess_a2, _) = handshake(
                cfg1.clone(),
                &cli_conn,
                &captured,
                "a.example.test",
                Some(&sess_a),
            )
            .await;
            assert!(
                reused_same && kind_same == Some(rustls::HandshakeKind::Resumed),
                "expected same-SNI resumption for {ver:?}: reused={reused_same}, srv_kind={kind_same:?}"
            );

            // Use a fresh ticket for cross-SNI (TLS 1.3 stateful tickets are single-use in ServerSessionMemoryCache).
            let sess_cross = sess_a2.unwrap_or(sess_a);
            // Cross-SNI presentation must NOT resume and must serve B's certificate.
            let (reused_cross, kind_cross, sess_after_cross, peer_b) = handshake(
                cfg1.clone(),
                &cli_conn,
                &captured,
                "b.example.test",
                Some(&sess_cross),
            )
            .await;
            assert!(
                !reused_cross && kind_cross != Some(rustls::HandshakeKind::Resumed),
                "cross-SNI resumption must be rejected for {ver:?}"
            );
            assert_eq!(peer_b, der_b);

            // Rotated ServerConfig (new publication) must NOT resume prior publication's session.
            let sess_rot = sess_after_cross.unwrap_or(sess_cross);
            let cfg2 = make_cfg();
            let (reused_rot, kind_rot, _, _) = handshake(
                cfg2,
                &cli_conn,
                &captured,
                "b.example.test",
                Some(&sess_rot),
            )
            .await;
            assert!(
                !reused_rot && kind_rot != Some(rustls::HandshakeKind::Resumed),
                "resumption across rotated ServerConfig must be rejected for {ver:?}"
            );
        }
    }
}
