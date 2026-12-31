use crate::model::Certificate;
use crate::runtime::{BackgroundService, ShutdownWatch};
use anyhow::Result;
use arc_swap::ArcSwap;
use async_trait::async_trait;
use openssl::ssl::SslRef;
use prometheus::{IntCounter, IntGauge, Registry};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::Arc, time::Duration};

/// PEM-encoded certificate chain and private key returned by a [`CertificateSource`].
#[derive(Clone, Debug)]
pub struct CertificatePemBundle {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

/// Pluggable TLS certificate/key source for Admin and Admission listeners
/// (e.g., Vault PKI, SPIFFE Workload API, or KMS-backed rotation without local PEM files).
pub trait CertificateSource: Send + Sync {
    fn load(&self) -> Result<CertificatePemBundle>;
}

struct FileCertificateSource {
    kind: &'static str,
    cert: PathBuf,
    key: PathBuf,
}

impl CertificateSource for FileCertificateSource {
    fn load(&self) -> Result<CertificatePemBundle> {
        let cert_pem = crate::controls::read_bounded(&self.cert, 1024 * 1024)
            .map_err(|e| anyhow::anyhow!("{} TLS cert: {e}", self.kind))?;
        let key_pem = crate::controls::read_bounded(&self.key, 1024 * 1024)
            .map_err(|e| anyhow::anyhow!("{} TLS key: {e}", self.kind))?;
        Ok(CertificatePemBundle { cert_pem, key_pem })
    }
}

#[derive(Clone)]
pub(crate) struct ReloadingCertificate {
    kind: &'static str,
    source: Arc<dyn CertificateSource>,
    initial_digest: [u8; 32],
    active: Arc<ArcSwap<Certificate>>,
    expiry: IntGauge,
    valid: IntGauge,
    failures: IntCounter,
}
impl ReloadingCertificate {
    pub fn new(cert: PathBuf, key: PathBuf, registry: &Registry) -> Result<Self> {
        Self::new_for(cert, key, registry, "admission")
    }
    pub fn new_for(
        cert: PathBuf,
        key: PathBuf,
        registry: &Registry,
        kind: &'static str,
    ) -> Result<Self> {
        let source = Arc::new(FileCertificateSource { kind, cert, key });
        Self::from_source(source, registry, kind)
    }
    pub fn from_source(
        source: Arc<dyn CertificateSource>,
        registry: &Registry,
        kind: &'static str,
    ) -> Result<Self> {
        let (digest, active) = Self::read(source.as_ref())?;
        let expiry = IntGauge::new(
            format!("rgnix_{kind}_certificate_expiry_timestamp_seconds"),
            format!("{kind} TLS certificate expiration"),
        )?;
        let valid = IntGauge::new(
            format!("rgnix_{kind}_certificate_valid"),
            format!("{kind} TLS certificate is currently valid"),
        )?;
        let failures = IntCounter::new(
            format!("rgnix_{kind}_certificate_reload_errors_total"),
            format!("Rejected {kind} TLS certificate updates"),
        )?;
        registry.register(Box::new(expiry.clone()))?;
        registry.register(Box::new(valid.clone()))?;
        registry.register(Box::new(failures.clone()))?;
        expiry.set(active.expires_at().unwrap_or(0));
        valid.set(i64::from(active.valid_time().is_ok()));
        Ok(Self {
            kind,
            source,
            initial_digest: digest,
            active: Arc::new(ArcSwap::from_pointee(active)),
            expiry,
            valid,
            failures,
        })
    }
    fn read(source: &dyn CertificateSource) -> Result<([u8; 32], Certificate)> {
        let bundle = source.load()?;
        let mut hash = Sha256::new();
        hash.update(&bundle.cert_pem);
        hash.update(&bundle.key_pem);
        Ok((
            hash.finalize().into(),
            Certificate::parse(&bundle.cert_pem, &bundle.key_pem)?,
        ))
    }
}
impl ReloadingCertificate {
    pub(crate) fn install(&self, ssl: &mut SslRef) -> Result<()> {
        let cert = self.active.load();
        cert.valid_time()?;
        ssl.set_certificate(&cert.leaf)?;
        ssl.set_private_key(&cert.key)?;
        for chain in &cert.chain {
            ssl.add_chain_cert(chain.clone())?;
        }
        Ok(())
    }
}
#[async_trait]
impl BackgroundService for ReloadingCertificate {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let watch_secs =
            crate::runtime::env_parse_clamped("RGNIX_CERT_WATCH_INTERVAL_SECS", 2u64, 1, 300);
        let mut tick = tokio::time::interval(Duration::from_secs(watch_secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut digest = Some(self.initial_digest);
        let mut last_error = String::new();
        loop {
            tokio::select! { _ = shutdown.changed() => break, _ = tick.tick() => {} }
            let source = self.source.clone();
            let read_res =
                tokio::task::spawn_blocking(move || ReloadingCertificate::read(source.as_ref()))
                    .await;
            match read_res {
                Ok(Ok((next, certificate))) => {
                    if digest != Some(next) {
                        self.active.store(Arc::new(certificate));
                        digest = Some(next);
                    }
                    last_error.clear();
                }
                Ok(Err(error)) => {
                    let error = error.to_string();
                    if last_error != error {
                        self.failures.inc();
                        log::error!(
                            "{} TLS update rejected, retaining last valid certificate: {error}",
                            self.kind
                        );
                        last_error = error;
                    }
                }
                Err(error) => {
                    log::error!("{} TLS reload task join error: {error}", self.kind);
                }
            }
            let cert = self.active.load();
            self.expiry.set(cert.expires_at().unwrap_or(0));
            self.valid.set(i64::from(cert.valid_time().is_ok()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ReloadingCertificate;
    use prometheus::Registry;

    #[test]
    fn admission_and_admin_certificates_register_distinct_metrics() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 7);
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let registry = Registry::new();
        let _admission = ReloadingCertificate::new_for(
            cert_path.clone(),
            key_path.clone(),
            &registry,
            "admission",
        )
        .unwrap();
        let _admin =
            ReloadingCertificate::new_for(cert_path, key_path, &registry, "admin").unwrap();
        let names: Vec<_> = registry
            .gather()
            .into_iter()
            .map(|family| family.name().to_string())
            .collect();
        assert!(names.contains(&"rgnix_admission_certificate_valid".to_string()));
        assert!(names.contains(&"rgnix_admin_certificate_valid".to_string()));
    }
}
