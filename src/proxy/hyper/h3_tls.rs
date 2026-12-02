use crate::{certificates::TlsHosts, security::mtls::Mode};
use anyhow::Result;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::sync::Arc;

struct Certificates {
    certificates: Arc<TlsHosts>,
    keys: Vec<Option<Arc<CertifiedKey>>>,
}
impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates").finish_non_exhaustive()
    }
}
impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let (index, host) = self
            .certificates
            .select(hello.server_name().unwrap_or(""))?;
        host.certificate.as_ref()?.valid_time().ok()?;
        self.keys[index].clone()
    }
}

pub(super) fn config(certificates: Arc<TlsHosts>) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let keys = certificates
        .hosts
        .iter()
        .map(|host| {
            host.certificate
                .as_ref()
                .map(|certificate| -> Result<_> {
                    let chain = std::iter::once(&certificate.leaf)
                        .chain(&certificate.chain)
                        .map(|cert| cert.to_der().map(CertificateDer::from))
                        .collect::<Result<Vec<_>, _>>()?;
                    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        certificate.key.private_key_to_pkcs8()?,
                    ));
                    let key = provider.key_provider.load_private_key(key)?;
                    Ok(Arc::new(CertifiedKey::new(chain, key)))
                })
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
    let builder = if !authenticated.is_empty() {
        let mut roots = rustls::RootCertStore::empty();
        for host in authenticated {
            if let Some(pem) = &host.client_auth.ca_pem {
                for cert in openssl::x509::X509::stack_from_pem(pem.as_bytes())? {
                    roots.add(CertificateDer::from(cert.to_der()?))?;
                }
            }
        }
        // QUIC selects its TLS configuration before SNI is decoded. Request a
        // certificate against the listener's CA union; routing revalidates the
        // peer against that host's current CA and required/optional policy.
        let verifier =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        builder.with_client_cert_verifier(verifier.allow_unauthenticated().build()?)
    } else {
        builder.with_no_client_auth()
    };
    let mut tls = builder.with_cert_resolver(Arc::new(Certificates { certificates, keys }));
    // TLS state is reused only while certificate, SNI and client-CA policy match.
    // Credential changes invalidate previous tickets. Never allow replayable 0-RTT.
    tls.session_storage = rustls::server::ServerSessionMemoryCache::new(512);
    tls.send_tls13_tickets = 2;
    tls.max_early_data_size = 0;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(128u32.into());
    transport.max_concurrent_uni_streams(16u32.into());
    transport.stream_receive_window((1024 * 1024u32).into());
    transport.receive_window((8 * 1024 * 1024u32).into());
    transport.max_idle_timeout(Some(std::time::Duration::from_secs(75).try_into()?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}
