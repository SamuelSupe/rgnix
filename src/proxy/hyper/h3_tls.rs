use crate::{certificates::TlsHosts, security::mtls::Mode};
use anyhow::Result;
use quinn_proto::{
    ConnectionId, Side, TransportError, TransportErrorCode,
    crypto::{
        self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
    },
    transport_parameters::TransportParameters,
};
use rustls::{
    NamedGroup,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    quic::{Connection as QuicConnection, KeyChange, Secrets, ServerConnection, Suite, Version},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{any::Any, io, sync::Arc};

/// Stable HTTP/3 TLS handshake metadata exposed without relying on quinn's
/// unstable `__rustls-post-quantum-test` feature.
pub(super) struct HandshakeData {
    pub server_name: Option<String>,
    pub negotiated_key_exchange_group: Option<NamedGroup>,
    pub negotiated_cipher_suite: Option<rustls::SupportedCipherSuite>,
}

struct ServerCrypto {
    tls: Arc<rustls::ServerConfig>,
    quinn: quinn::crypto::rustls::QuicServerConfig,
    initial: Suite,
}

impl ServerCrypto {
    fn new(tls: rustls::ServerConfig) -> Result<Self> {
        let tls = Arc::new(tls);
        let initial = tls
            .crypto_provider()
            .cipher_suites
            .iter()
            .find_map(|cs| match (cs.suite(), cs.tls13()) {
                (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => suite.quic_suite(),
                _ => None,
            })
            .ok_or_else(|| {
                anyhow::anyhow!("QUIC initial cipher suite TLS13_AES_128_GCM_SHA256 missing")
            })?;
        let quinn = quinn::crypto::rustls::QuicServerConfig::try_from(tls.clone())?;
        Ok(Self {
            tls,
            quinn,
            initial,
        })
    }
}

fn quic_version(version: u32) -> std::result::Result<Version, UnsupportedVersion> {
    match version {
        0xff00_001d..=0xff00_0020 => Ok(Version::V1Draft),
        0x0000_0001 | 0xff00_0021..=0xff00_0022 => Ok(Version::V1),
        _ => Err(UnsupportedVersion),
    }
}

impl crypto::ServerConfig for ServerCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        // Safe: quinn only calls `start_session` for versions accepted by `initial_keys`.
        let version = quic_version(version).expect("validated QUIC version");
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let inner = QuicConnection::Server(
            ServerConnection::new(self.tls.clone(), version, encoded)
                .expect("validated rustls QUIC server configuration"),
        );
        Box::new(ServerSession {
            version,
            got_handshake_data: false,
            next_secrets: None,
            inner,
            suite: self.initial,
        })
    }

    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> std::result::Result<Keys, UnsupportedVersion> {
        let _ = quic_version(version)?;
        self.quinn.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.quinn.retry_tag(version, orig_dst_cid, packet)
    }
}

struct ServerSession {
    version: Version,
    got_handshake_data: bool,
    next_secrets: Option<Secrets>,
    inner: QuicConnection,
    suite: Suite,
}

impl ServerSession {
    fn server_name(&self) -> Option<&str> {
        match &self.inner {
            QuicConnection::Server(session) => session.server_name(),
            QuicConnection::Client(_) => None,
        }
    }
}

fn box_quic_keys(keys: rustls::quic::Keys) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(keys.local.header),
            remote: Box::new(keys.remote.header),
        },
        packet: KeyPair {
            local: Box::new(keys.local.packet),
            remote: Box::new(keys.remote.packet),
        },
    }
}

impl crypto::Session for ServerSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        box_quic_keys(self.suite.keys(
            dst_cid,
            match side {
                Side::Client => rustls::Side::Client,
                Side::Server => rustls::Side::Server,
            },
            self.version,
        ))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            server_name: self.server_name().map(str::to_owned),
            negotiated_key_exchange_group: self
                .inner
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            negotiated_cipher_suite: self.inner.negotiated_cipher_suite(),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_certificates().map(|certs| -> Box<dyn Any> {
            Box::new(
                certs
                    .iter()
                    .map(|cert| cert.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>(),
            )
        })
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((Box::new(keys.header), Box::new(keys.packet)))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> std::result::Result<bool, TransportError> {
        // `quinn_proto::crypto::Session::read_handshake` in 0.11 does not expose packet number space.
        #[allow(deprecated)]
        self.inner.read_hs(buf).map_err(|err| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(alert.into()),
                    frame: None,
                    reason: err.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: format!("TLS error: {err}"),
                }
            }
        })?;
        if !self.got_handshake_data
            && (self.inner.alpn_protocol().is_some()
                || self.server_name().is_some()
                || !self.is_handshaking())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(
        &self,
    ) -> std::result::Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => TransportParameters::read(Side::Server, &mut io::Cursor::new(buf))
                .map(Some)
                .map_err(Into::into),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(box_quic_keys(keys))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(keys.local),
            remote: Box::new(keys.remote),
        })
    }

    fn is_valid_retry(
        &self,
        _orig_dst_cid: &ConnectionId,
        _header: &[u8],
        _payload: &[u8],
    ) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> std::result::Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map_err(|_| ExportKeyingMaterialError)?;
        Ok(())
    }
}

fn build_certified_key(
    certificate: &crate::model::Certificate,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let chain = std::iter::once(&certificate.leaf)
        .chain(&certificate.chain)
        .map(|cert| cert.to_der().map(CertificateDer::from))
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certificate.key.private_key_to_pkcs8()?,
    ));
    let key = provider.key_provider.load_private_key(key)?;
    Ok(Arc::new(CertifiedKey::new(chain, key)))
}

struct Certificates {
    certificates: Arc<TlsHosts>,
    keys: Vec<Option<Arc<CertifiedKey>>>,
    acme: Option<Arc<crate::acme::AcmeState>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    acme_cache: std::sync::Mutex<std::collections::HashMap<usize, Arc<CertifiedKey>>>,
}
impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates").finish_non_exhaustive()
    }
}
impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name().unwrap_or("");
        let (index, host) = self.certificates.select(sni)?;
        // Prefer live ACME-issued certificates (matching TCP TLS resolver behavior) so renewals
        // and newly issued certs take effect immediately on HTTP/3 without waiting for reload.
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
            if let Ok(built) = build_certified_key(&live, &self.provider) {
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

const DEFAULT_QUIC_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(75);
const MIN_QUIC_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const MAX_QUIC_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(86_400);
const MAX_QUIC_KEEP_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(25);

/// Derives the QUIC `max_idle_timeout` for an HTTP/3 listener from the configured
/// route keepalive, proxy read/send, header, and Gateway timeouts on that listener.
pub(super) fn derive_max_idle_timeout(
    snapshot: &crate::model::RuntimeSnapshot,
    listener: std::net::SocketAddr,
    http3_all: bool,
) -> std::time::Duration {
    let mut derived: Option<std::time::Duration> = None;
    for route in snapshot
        .hosts
        .iter()
        .filter(|h| h.listener == listener)
        .flat_map(|h| &h.routes)
        .filter(|r| http3_all || r.settings.http3)
    {
        let s = &route.settings;
        let mut route_max = s
            .keepalive
            .max(s.read_timeout)
            .max(s.send_timeout)
            .max(s.client_header_timeout)
            .max(s.client_body_timeout)
            .max(s.write_timeout);
        if let Some(gw) = &s.gateway {
            if let Some(req) = gw.timeouts.request {
                route_max = route_max.max(req);
            }
            if let Some(backend) = gw.timeouts.backend_request {
                route_max = route_max.max(backend);
            }
        }
        derived = Some(derived.map_or(route_max, |prev| prev.max(route_max)));
    }
    derived
        .unwrap_or(DEFAULT_QUIC_IDLE_TIMEOUT)
        .clamp(MIN_QUIC_IDLE_TIMEOUT, MAX_QUIC_IDLE_TIMEOUT)
}

pub(super) fn keep_alive_interval_for(
    max_idle_timeout: std::time::Duration,
) -> Option<std::time::Duration> {
    if max_idle_timeout < std::time::Duration::from_millis(500) {
        return None;
    }
    Some((max_idle_timeout / 2).min(MAX_QUIC_KEEP_ALIVE_INTERVAL))
}

pub(super) fn config(
    certificates: Arc<TlsHosts>,
    listener: &crate::model::Listener,
    max_idle_timeout: std::time::Duration,
    acme: Option<Arc<crate::acme::AcmeState>>,
) -> Result<quinn::ServerConfig> {
    let provider = listener.tls_policy.rustls_provider()?;
    let keys = certificates
        .hosts
        .iter()
        .map(|host| {
            host.certificate
                .as_ref()
                .map(|certificate| build_certified_key(certificate, &provider))
                .transpose()
        })
        .collect::<Result<_>>()?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let authenticated: Vec<_> = certificates
        .hosts
        .iter()
        .filter(|h| h.client_auth.mode != Mode::Off)
        .collect();
    let has_mtls = !authenticated.is_empty();
    let builder = if has_mtls {
        let mut roots = rustls::RootCertStore::empty();
        for host in authenticated {
            if let Some(pem) = &host.client_auth.ca_pem {
                for cert in openssl::x509::X509::stack_from_pem(pem.as_bytes())? {
                    roots.add(CertificateDer::from(cert.to_der()?))?;
                }
            }
        }
        // QUIC selects its TLS configuration before SNI is decoded. Request a
        // certificate against the listener's CA union; connection setup and routing
        // revalidate the peer against that host's current CA and required/optional policy.
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        );
        builder.with_client_cert_verifier(verifier.allow_unauthenticated().build()?)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder.with_cert_resolver(Arc::new(Certificates {
        certificates,
        keys,
        acme,
        provider,
        acme_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
    }));
    // Match TCP TLS mTLS & resumption policy: disable session tickets/resumption on listeners
    // with any mTLS host (or when RGNIX_TLS_SESSION_CACHE_SIZE=0).
    let cache_size = super::tls::tls_session_cache_size();
    let tickets = super::tls::tls_session_tickets();
    if has_mtls || cache_size == 0 {
        tls.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
    } else {
        tls.session_storage = rustls::server::ServerSessionMemoryCache::new(cache_size);
        tls.send_tls13_tickets = tickets;
    }
    tls.max_early_data_size = 0;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = ServerCrypto::new(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    static H3_LIMITS: std::sync::OnceLock<(u32, u32, u32, u32)> = std::sync::OnceLock::new();
    let &(max_bidi, max_uni, stream_win, conn_win) = H3_LIMITS.get_or_init(|| {
        (
            crate::runtime::env_parse_clamped("RGNIX_H3_MAX_BIDI_STREAMS", 128u32, 1, 65_536),
            crate::runtime::env_parse_clamped("RGNIX_H3_MAX_UNI_STREAMS", 16u32, 1, 65_536),
            crate::runtime::env_parse_clamped(
                "RGNIX_H3_STREAM_WINDOW_BYTES",
                1024 * 1024u32,
                64 * 1024,
                64 * 1024 * 1024,
            ),
            crate::runtime::env_parse_clamped(
                "RGNIX_H3_CONN_WINDOW_BYTES",
                8 * 1024 * 1024u32,
                256 * 1024,
                256 * 1024 * 1024,
            ),
        )
    });
    transport.max_concurrent_bidi_streams(max_bidi.into());
    transport.max_concurrent_uni_streams(max_uni.into());
    transport.stream_receive_window(stream_win.into());
    transport.receive_window(conn_win.into());
    let max_idle_timeout = max_idle_timeout.clamp(MIN_QUIC_IDLE_TIMEOUT, MAX_QUIC_IDLE_TIMEOUT);
    transport.max_idle_timeout(Some(max_idle_timeout.try_into()?));
    if let Some(keep_alive) = keep_alive_interval_for(max_idle_timeout) {
        transport.keep_alive_interval(Some(keep_alive));
    }
    config.transport_config(Arc::new(transport));
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_policy::{KxGroup, PqcMode, TlsPolicy};
    use rustls::NamedGroup;
    use std::net::SocketAddr;

    fn test_cert_and_root() -> (crate::model::Certificate, rustls::RootCertStore) {
        let (cert, _, model_cert) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1);
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(cert.to_der().unwrap()))
            .unwrap();
        (model_cert, roots)
    }

    fn test_tls_snapshot(
        addr: SocketAddr,
        tls_policy: TlsPolicy,
        cert: Option<crate::model::Certificate>,
    ) -> (crate::model::Listener, crate::model::RuntimeSnapshot) {
        let listener = crate::model::Listener {
            address: addr,
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy,
        };
        let mut snapshot = crate::model::RuntimeSnapshot::empty(vec![listener.clone()]);
        if let Some(cert) = cert {
            snapshot.certificates.push(crate::model::TlsHost {
                listener: addr,
                name: "localhost".into(),
                ingress: false,
                default: true,
                certificate: Some(Arc::new(cert)),
                client_auth: crate::security::mtls::Policy::default(),
            });
        }
        snapshot.reindex();
        (listener, snapshot)
    }

    async fn quic_handshake_pair(
        server_policy: TlsPolicy,
        client_policy: TlsPolicy,
    ) -> anyhow::Result<NamedGroup> {
        let (cert, roots) = test_cert_and_root();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (listener, snapshot) = test_tls_snapshot(addr, server_policy, Some(cert));
        let server_cfg = config(
            snapshot.tls_names(addr).unwrap().clone(),
            &listener,
            DEFAULT_QUIC_IDLE_TIMEOUT,
            None,
        )?;
        let server_ep = quinn::Endpoint::server(server_cfg, addr)?;
        let bound = server_ep.local_addr()?;

        let provider = client_policy.rustls_provider()?;
        let mut tls_cli = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cli.alpn_protocols = vec![b"h3".to_vec()];
        let quic_cli = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cli)?;
        let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_cli)));

        let srv_fut = async move {
            let incoming = server_ep
                .accept()
                .await
                .ok_or_else(|| anyhow::anyhow!("missing incoming"))?;
            let conn = incoming.await?;
            let hd = conn
                .handshake_data()
                .and_then(|d| d.downcast::<HandshakeData>().ok())
                .ok_or_else(|| anyhow::anyhow!("missing handshake_data"))?;
            assert_eq!(hd.server_name.as_deref(), Some("localhost"));
            hd.negotiated_key_exchange_group
                .ok_or_else(|| anyhow::anyhow!("missing negotiated key exchange group"))
        };
        let cli_fut = async move {
            let conn = client_ep.connect(bound, "localhost")?.await?;
            let hd = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .ok_or_else(|| anyhow::anyhow!("missing client handshake_data"))?;
            assert_eq!(hd.protocol.as_deref(), Some(b"h3".as_slice()));
            Ok::<_, anyhow::Error>(())
        };
        let (srv_g, ()) = tokio::try_join!(srv_fut, cli_fut)?;
        Ok(srv_g)
    }

    #[tokio::test]
    async fn h3_four_mode_pqc_handshakes() {
        let preferred = TlsPolicy::default();
        let required = TlsPolicy {
            pqc: PqcMode::Required,
            groups: None,
            ..Default::default()
        };
        let disabled = TlsPolicy {
            pqc: PqcMode::Disabled,
            groups: Some(vec![KxGroup::X25519]),
            ..Default::default()
        };

        assert_eq!(
            quic_handshake_pair(preferred.clone(), preferred.clone())
                .await
                .unwrap(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            quic_handshake_pair(preferred.clone(), disabled.clone())
                .await
                .unwrap(),
            NamedGroup::X25519
        );
        assert!(
            quic_handshake_pair(required, disabled.clone())
                .await
                .is_err()
        );
        assert_eq!(
            quic_handshake_pair(disabled, preferred).await.unwrap(),
            NamedGroup::X25519
        );
    }

    #[test]
    fn h3_initial_keys_rejects_unsupported_quic_version_without_panic() {
        let (cert, _) = test_cert_and_root();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let (listener, snapshot) = test_tls_snapshot(addr, TlsPolicy::default(), Some(cert));
        let hosts = snapshot.tls_names(addr).unwrap().clone();
        let provider = listener.tls_policy.rustls_provider().unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Certificates {
                certificates: hosts,
                keys: vec![None],
                acme: None,
                provider,
                acme_cache: Default::default(),
            }));
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = ServerCrypto::new(tls).unwrap();
        let cid = quinn_proto::ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(crypto::ServerConfig::initial_keys(&crypto, 0x0000_0001, &cid).is_ok());
        // QUIC v2 / unknown versions must return UnsupportedVersion rather than reaching start_session.
        assert!(crypto::ServerConfig::initial_keys(&crypto, 0x6b33_43cf, &cid).is_err());
        assert!(crypto::ServerConfig::initial_keys(&crypto, 0xdead_beef, &cid).is_err());
    }

    #[test]
    fn derive_quic_idle_timeout_follows_configured_route_timeouts() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let (_, mut snapshot) = test_tls_snapshot(addr, TlsPolicy::default(), None);
        // No routes -> defaults to 75s.
        assert_eq!(
            derive_max_idle_timeout(&snapshot, addr, true),
            std::time::Duration::from_secs(75)
        );
        assert_eq!(
            keep_alive_interval_for(std::time::Duration::from_secs(300)),
            Some(std::time::Duration::from_secs(25))
        );
        assert_eq!(
            keep_alive_interval_for(std::time::Duration::from_secs(20)),
            Some(std::time::Duration::from_secs(10))
        );

        let s1 = crate::model::Settings {
            http3: true,
            keepalive: std::time::Duration::from_secs(180),
            read_timeout: std::time::Duration::from_secs(300),
            ..Default::default()
        };
        let r1 = Arc::new(crate::model::Route {
            id: "long-sse".into(),
            metrics: Default::default(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher: crate::model::PathMatch::NginxPrefix("/events".into()),
            action: crate::model::Action::Return {
                status: 200,
                text: "ok".into(),
            },
            settings: s1,
            script: None,
            plugin_config: None,
            allowed_backends: Default::default(),
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: addr,
            names: vec!["example.test".into()],
            default: true,
            ingress: false,
            rewrites: vec![],
            routes: vec![r1],
        });
        assert_eq!(
            derive_max_idle_timeout(&snapshot, addr, false),
            std::time::Duration::from_secs(300)
        );
    }
}
