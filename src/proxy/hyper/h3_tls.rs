use crate::{model::RuntimeSnapshot, security::mtls::Mode};
use anyhow::Result;
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

struct Certificates {
    snapshot: RuntimeSnapshot,
    address: SocketAddr,
    keys: HashMap<String, Arc<CertifiedKey>>,
}
impl std::fmt::Debug for Certificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificates").finish_non_exhaustive()
    }
}
impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = self
            .snapshot
            .tls_host(self.address, hello.server_name().unwrap_or(""))?;
        host.certificate.as_ref()?.valid_time().ok()?;
        self.keys.get(&host.name).cloned()
    }
}

pub(super) fn config(
    snapshot: &RuntimeSnapshot,
    listener: &crate::model::Listener,
) -> Result<quinn::ServerConfig> {
    let address = listener.address;
    let provider = listener.tls_policy.rustls_provider()?;
    let mut keys = HashMap::new();
    let hosts: Vec<_> = snapshot
        .certificates
        .iter()
        .filter(|c| c.listener == address)
        .collect();
    for host in &hosts {
        if let Some(certificate) = &host.certificate {
            let mut chain = vec![CertificateDer::from(certificate.leaf.to_der()?)];
            for cert in &certificate.chain {
                chain.push(CertificateDer::from(cert.to_der()?));
            }
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.key.private_key_to_pkcs8()?,
            ));
            let key = provider.key_provider.load_private_key(key)?;
            keys.insert(host.name.clone(), Arc::new(CertifiedKey::new(chain, key)));
        }
    }
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let authenticated: Vec<_> = hosts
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
    let mut certificates = snapshot.clone();
    certificates.hyper = None;
    certificates.hosts.clear();
    certificates.backends.clear();
    certificates
        .certificates
        .retain(|host| host.listener == address);
    let mut tls = builder.with_cert_resolver(Arc::new(Certificates {
        snapshot: certificates,
        address,
        keys,
    }));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls_policy::{KxGroup, PqcMode, TlsPolicy};
    use rustls::NamedGroup;

    fn test_cert_and_root() -> (crate::model::Certificate, rustls::RootCertStore) {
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
        let cert_pem = cert.to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();
        let model_cert = crate::model::Certificate::parse(&cert_pem, &key_pem).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(cert.to_der().unwrap()))
            .unwrap();
        (model_cert, roots)
    }

    async fn quic_handshake_pair(
        server_policy: TlsPolicy,
        client_policy: TlsPolicy,
    ) -> anyhow::Result<NamedGroup> {
        let (cert, roots) = test_cert_and_root();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let listener = crate::model::Listener {
            address: addr,
            tls: true,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: server_policy,
        };
        let mut snapshot = RuntimeSnapshot::empty(vec![listener.clone()]);
        snapshot.certificates.push(crate::model::TlsHost {
            listener: addr,
            name: "localhost".into(),
            ingress: false,
            default: true,
            certificate: Some(Arc::new(cert)),
            client_auth: crate::security::mtls::Policy::default(),
        });
        let server_cfg = config(&snapshot, &listener)?;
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
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .ok_or_else(|| anyhow::anyhow!("missing handshake_data"))?;
            Ok::<_, anyhow::Error>(hd.negotiated_key_exchange_group)
        };
        let cli_fut = async move {
            let conn = client_ep.connect(bound, "localhost")?.await?;
            let hd = conn
                .handshake_data()
                .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .ok_or_else(|| anyhow::anyhow!("missing client handshake_data"))?;
            Ok::<_, anyhow::Error>(hd.negotiated_key_exchange_group)
        };
        let (srv_g, cli_g) = tokio::try_join!(srv_fut, cli_fut)?;
        assert_eq!(srv_g, cli_g);
        Ok(srv_g)
    }

    #[tokio::test]
    async fn h3_four_mode_pqc_handshakes() {
        let preferred = TlsPolicy::default();
        let required = TlsPolicy {
            pqc: PqcMode::Required,
            groups: None,
        };
        let disabled = TlsPolicy {
            pqc: PqcMode::Disabled,
            groups: Some(vec![KxGroup::X25519]),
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
}
