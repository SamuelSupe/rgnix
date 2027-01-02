use super::monotonic_ns;
use anyhow::{Context, Result, ensure};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::Serialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);

pub const DEFAULT_MAX_CA_CERTS: usize = 256;
const MAX_CA_CERTS_CEILING: usize = 4096;

fn max_ca_certs() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_MTLS_MAX_CA_CERTS",
            DEFAULT_MAX_CA_CERTS,
            1,
            MAX_CA_CERTS_CEILING,
        )
    })
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub enum Mode {
    #[default]
    Off,
    Optional,
    Required,
}

#[derive(Clone)]
pub struct CaCertEntry {
    pub der: Vec<u8>,
    pub anchor: TrustAnchor<'static>,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

pub struct CaStore {
    pub entries: Vec<CaCertEntry>,
    pub anchors: Vec<TrustAnchor<'static>>,
}

impl CaStore {
    pub fn to_root_cert_store(&self, now_unix: i64) -> rustls::RootCertStore {
        let mut store = rustls::RootCertStore::empty();
        for entry in &self.entries {
            if entry.not_before_unix <= now_unix && entry.not_after_unix > now_unix {
                let _ = store.add(CertificateDer::from(entry.der.clone()));
            }
        }
        // If every CA in the bundle is expired (edge case), still include anchors so
        // `WebPkiClientVerifier::builder_with_provider` succeeds; `verify_client_cert`
        // enforces root validity windows and rejects expired-CA chains fail-closed.
        if store.is_empty() {
            for entry in &self.entries {
                let _ = store.add(CertificateDer::from(entry.der.clone()));
            }
        }
        store
    }
}

#[derive(Clone, Default, Serialize)]
pub struct Policy {
    pub mode: Mode,
    pub ca_pem: Option<String>,
    #[serde(skip)]
    pub store: Option<Arc<CaStore>>,
    #[serde(skip)]
    pub(crate) store_id: u64,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientTls")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) const FAST_STORE_ID_MAX: u64 = (1u64 << 24) - 1;
#[cfg(not(test))]
const FAST_STORE_ID_MAX: u64 = (1u64 << 24) - 1;
#[cfg(test)]
pub(crate) const FAST_UNTIL_MS_MASK: u64 = (1u64 << 40) - 1;
#[cfg(not(test))]
const FAST_UNTIL_MS_MASK: u64 = (1u64 << 40) - 1;

pub struct Peer {
    pub leaf_der: Vec<u8>,
    pub chain_der: Vec<Vec<u8>>,
    pub leaf_not_after_unix: i64,
    verified_fast: AtomicU64,
    verified: std::sync::Mutex<(u64, u64)>,
}

impl Peer {
    pub fn from_ders(leaf_der: Vec<u8>, chain_der: Vec<Vec<u8>>) -> Result<Self> {
        let parsed = crate::crypto::parse_x509_der(&leaf_der)?;
        Ok(Self {
            leaf_der,
            chain_der,
            leaf_not_after_unix: parsed.not_after_unix,
            verified_fast: AtomicU64::new(0),
            verified: std::sync::Mutex::new((0, 0)),
        })
    }

    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        let mut certs = crate::crypto::parse_pem_certificates(pem)?;
        ensure!(!certs.is_empty(), "empty client certificate");
        let leaf = certs.remove(0);
        Self::from_ders(leaf, certs)
    }

    pub fn from_rustls_certs(
        certs: &[CertificateDer<'_>],
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let leaf = certs.first()?.as_ref().to_vec();
        let chain = certs.iter().skip(1).map(|c| c.as_ref().to_vec()).collect();
        let peer = Self::from_ders(leaf, chain).ok()?;
        Some(Arc::new(peer))
    }
}

fn verify_cache_max_secs() -> i64 {
    static MAX_SECS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *MAX_SECS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MTLS_VERIFY_CACHE_MAX_SECS", 60i64, 0, 86_400)
    })
}

fn anchor_matches(a: &TrustAnchor<'_>, b: &TrustAnchor<'_>) -> bool {
    a.subject.as_ref() == b.subject.as_ref()
        && a.subject_public_key_info.as_ref() == b.subject_public_key_info.as_ref()
}

fn verify_peer_against_store(peer: &Peer, store: &CaStore, now_unix: i64) -> (bool, i64) {
    let leaf_der = CertificateDer::from(peer.leaf_der.as_slice());
    let Ok(ee) = webpki::EndEntityCert::try_from(&leaf_der) else {
        return (false, 0);
    };
    let intermediates: Vec<CertificateDer<'_>> = peer
        .chain_der
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();
    let unix_time = UnixTime::since_unix_epoch(Duration::from_secs(now_unix.max(0) as u64));

    // Only trust CAs whose own validity window covers `now_unix` (OpenSSL parity).
    // Fast path avoids allocation when all CAs in the bundle are currently valid.
    let all_valid = store
        .entries
        .iter()
        .all(|e| e.not_before_unix <= now_unix && e.not_after_unix > now_unix);
    let active_owned: Vec<TrustAnchor<'static>>;
    let anchors: &[TrustAnchor<'static>] = if all_valid {
        &store.anchors
    } else {
        active_owned = store
            .entries
            .iter()
            .filter(|e| e.not_before_unix <= now_unix && e.not_after_unix > now_unix)
            .map(|e| e.anchor.clone())
            .collect();
        if active_owned.is_empty() {
            return (false, 0);
        }
        &active_owned
    };

    let Ok(path) = ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        &intermediates,
        unix_time,
        webpki::KeyUsage::client_auth(),
        None,
        None,
    ) else {
        return (false, 0);
    };

    // Bound verification cache TTL strictly by the verified chain (leaf + intermediates +
    // matched root anchor), never by unrelated expired CAs in the trust bundle.
    let mut min_remaining = peer.leaf_not_after_unix.saturating_sub(now_unix);
    for inter in path.intermediate_certificates() {
        if let Ok(parsed) = crate::crypto::parse_x509_der(inter.der().as_ref()) {
            min_remaining = min_remaining.min(parsed.not_after_unix.saturating_sub(now_unix));
        } else {
            min_remaining = 0;
        }
    }
    let matched_anchor = path.anchor();
    if let Some(root_na) = store
        .entries
        .iter()
        .filter(|e| {
            e.not_before_unix <= now_unix
                && e.not_after_unix > now_unix
                && anchor_matches(&e.anchor, matched_anchor)
        })
        .map(|e| e.not_after_unix)
        .max()
    {
        min_remaining = min_remaining.min(root_na.saturating_sub(now_unix));
    } else {
        return (false, 0);
    }

    let ttl = min_remaining.clamp(0, verify_cache_max_secs());
    (true, ttl)
}

struct RgnixClientCertVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    policy: Policy,
}

impl std::fmt::Debug for RgnixClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RgnixClientCertVerifier")
            .field("mode", &self.policy.mode)
            .finish()
    }
}

impl rustls::server::danger::ClientCertVerifier for RgnixClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.policy.mode != Mode::Off
    }

    fn client_auth_mandatory(&self) -> bool {
        self.policy.mode == Mode::Required
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let Some(store) = &self.policy.store else {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        };
        let peer = Peer::from_ders(
            end_entity.as_ref().to_vec(),
            intermediates.iter().map(|c| c.as_ref().to_vec()).collect(),
        )
        .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let now_unix = now.as_secs() as i64;
        let (ok, _) = verify_peer_against_store(&peer, store, now_unix);
        if !ok {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

impl Policy {
    pub fn set_ca(&mut self, pem: String) -> Result<()> {
        let store = build_store(&pem)?;
        self.ca_pem = Some(pem);
        self.store = Some(Arc::new(store));
        self.store_id = NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn rustls_client_verifier(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>> {
        if self.mode == Mode::Off {
            return Ok(None);
        }
        let store = if let Some(cached) = &self.store {
            cached.clone()
        } else {
            let pem = self
                .ca_pem
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("client TLS CA missing"))?;
            Arc::new(build_store(pem)?)
        };
        let now_unix = crate::proxy::hyper::io::coarse_unix_secs();
        let roots = store.to_root_cert_store(now_unix);
        let builder =
            rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
        let inner = if self.mode == Mode::Optional {
            builder.allow_unauthenticated().build()?
        } else {
            builder.build()?
        };
        let mut policy = self.clone();
        policy.store = Some(store);
        Ok(Some(Arc::new(RgnixClientCertVerifier { inner, policy })))
    }

    pub fn authorize(&self, peer: Option<&Peer>) -> bool {
        if self.mode == Mode::Off {
            return true;
        }
        let Some(peer) = peer else {
            return self.mode == Mode::Optional;
        };
        let Some(store) = &self.store else {
            return false;
        };
        // Per-connection verification cache keyed by monotonic store_id and bounded by the
        // verified certificate chain's not_after (leaf + intermediates + verified trust anchor).
        // Lock-free AtomicU64 packs (store_id:24, until_ms:40) for multiplexed H2/H3 streams,
        // with Mutex fallback if store_id or uptime ever exceed bounds.
        let now_ns = monotonic_ns();
        let now_ms = now_ns / 1_000_000;
        if self.store_id != 0 {
            if self.store_id <= FAST_STORE_ID_MAX && now_ms < FAST_UNTIL_MS_MASK {
                let packed = peer.verified_fast.load(Ordering::Acquire);
                let cached_store = packed >> 40;
                let cached_until_ms = packed & FAST_UNTIL_MS_MASK;
                if cached_store == self.store_id && now_ms < cached_until_ms {
                    return true;
                }
            } else {
                let (cached_store, cached_until) =
                    *peer.verified.lock().unwrap_or_else(|e| e.into_inner());
                if cached_store == self.store_id && now_ns < cached_until {
                    return true;
                }
            }
        }
        let now_unix = crate::controls::now_unix_secs();
        let (ok, ttl) = verify_peer_against_store(peer, store, now_unix);
        if ok && self.store_id != 0 && ttl > 1 {
            let delta_ms = ((ttl - 1) as u64).saturating_mul(1_000);
            let until_ms = now_ms.saturating_add(delta_ms);
            if self.store_id <= FAST_STORE_ID_MAX && now_ms < FAST_UNTIL_MS_MASK {
                peer.verified_fast.store(
                    pack_verified_fast(self.store_id, until_ms),
                    Ordering::Release,
                );
            } else {
                let delta_ns = ((ttl - 1) as u64).saturating_mul(1_000_000_000);
                let mut cache = peer.verified.lock().unwrap_or_else(|e| e.into_inner());
                *cache = (self.store_id, now_ns.saturating_add(delta_ns));
            }
        }
        ok
    }
}

pub(crate) fn pack_verified_fast(store_id: u64, until_ms: u64) -> u64 {
    (store_id << 40) | until_ms.min(FAST_UNTIL_MS_MASK)
}

fn build_store(pem: &str) -> Result<CaStore> {
    build_store_with_cap(pem, max_ca_certs())
}

fn build_store_with_cap(pem: &str, max_certs: usize) -> Result<CaStore> {
    let max_certs = max_certs.clamp(1, MAX_CA_CERTS_CEILING);
    let max_pem_bytes = max_certs
        .saturating_mul(8192)
        .clamp(1024 * 1024, 16 * 1024 * 1024);
    ensure!(
        pem.len() <= max_pem_bytes,
        "client CA exceeds {max_pem_bytes} bytes"
    );
    let ders = crate::crypto::parse_pem_certificates(pem.as_bytes())?;
    ensure!(
        !ders.is_empty() && ders.len() <= max_certs,
        "client CA requires 1..={max_certs} certificates"
    );
    let mut entries = Vec::with_capacity(ders.len());
    let mut anchors = Vec::with_capacity(ders.len());
    for der in ders {
        let parsed = crate::crypto::parse_x509_der(&der)?;
        let cert_der = CertificateDer::from(der.as_slice());
        let anchor = webpki::anchor_from_trusted_cert(&cert_der)
            .map_err(|e| anyhow::anyhow!("invalid CA trust anchor: {e:?}"))?
            .to_owned();
        anchors.push(anchor.clone());
        entries.push(CaCertEntry {
            der,
            anchor,
            not_before_unix: parsed.not_before_unix,
            not_after_unix: parsed.not_after_unix,
        });
    }
    Ok(CaStore { entries, anchors })
}

pub(crate) fn parse_ca_bundle_to_root_store(pem: &[u8]) -> Result<rustls::RootCertStore> {
    let ders = crate::crypto::parse_pem_certificates(pem)?;
    ensure!(
        !ders.is_empty(),
        "client CA bundle contains no certificates"
    );
    let mut roots = rustls::RootCertStore::empty();
    for der in ders {
        roots
            .add(CertificateDer::from(der))
            .context("add CA certificate to rustls root store")?;
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CertBuildParams, SigningKey, build_signed_cert_der, encode_cert_pem};

    fn build_test_cert(
        cn: &str,
        serial: u32,
        not_before_unix: i64,
        not_after_unix: i64,
        issuer: Option<(&[u8], &SigningKey)>,
        is_ca: bool,
    ) -> (Vec<u8>, SigningKey) {
        let key = SigningKey::generate_p256().unwrap();
        let der = build_signed_cert_der(
            &CertBuildParams {
                common_name: Some(cn),
                dns_sans: &[],
                ip_sans: &[],
                uri_sans: &[],
                not_before_unix,
                not_after_unix,
                is_ca,
                server_auth: false,
                client_auth: !is_ca,
                acme_identifier_sha256: None,
                serial: Some(serial.to_be_bytes().to_vec()),
            },
            &key,
            issuer.map(|(s, _)| s),
            issuer.map_or(&key, |(_, k)| k),
        )
        .unwrap();
        (der, key)
    }

    fn make_long_lived_cert_pair(days: i64) -> (String, Vec<u8>) {
        let now = crate::controls::now_unix_secs();
        let nb = now - 60;
        let na = now + days * 86_400;
        let (ca_der, ca_key) = build_test_cert("LongLivedTestCA", 1, nb, na, None, true);
        let ca_parsed = crate::crypto::parse_x509_der(&ca_der).unwrap();
        let (leaf_der, _) = build_test_cert(
            "long-lived-client",
            2,
            nb,
            na,
            Some((&ca_parsed.subject_der, &ca_key)),
            false,
        );
        (
            String::from_utf8(encode_cert_pem(&ca_der)).unwrap(),
            leaf_der,
        )
    }

    #[test]
    fn mtls_lockfree_cache_handles_long_lived_certs_and_40bit_boundary() {
        let (ca_pem, leaf_der) = make_long_lived_cert_pair(365 * 50);
        let mut policy = Policy {
            mode: Mode::Required,
            ..Default::default()
        };
        policy.set_ca(ca_pem).unwrap();
        let peer = Peer::from_ders(leaf_der, Vec::new()).unwrap();
        assert_eq!(peer.verified_fast.load(Ordering::Acquire), 0);
        assert!(policy.authorize(Some(&peer)));
        let packed = peer.verified_fast.load(Ordering::Acquire);
        assert_ne!(
            packed, 0,
            "long-lived cert must populate lock-free verified_fast cache"
        );
        assert_eq!(packed >> 40, policy.store_id);
        assert!((packed & FAST_UNTIL_MS_MASK) > 0);
        assert!(policy.authorize(Some(&peer)));

        let near_edge_packed = pack_verified_fast(policy.store_id, FAST_UNTIL_MS_MASK + 60_000);
        assert_eq!(near_edge_packed >> 40, policy.store_id);
        assert_eq!(near_edge_packed & FAST_UNTIL_MS_MASK, FAST_UNTIL_MS_MASK);

        let (other_ca_pem, _) = make_long_lived_cert_pair(365 * 50);
        let mut other_policy = Policy {
            mode: Mode::Required,
            ..Default::default()
        };
        other_policy.set_ca(other_ca_pem).unwrap();
        assert!(!other_policy.authorize(Some(&peer)));
    }

    fn make_expired_ca_pem() -> String {
        let (ca_der, _) = build_test_cert(
            "ExpiredRotatedCA",
            99,
            1_500_000_000,
            1_500_086_400,
            None,
            true,
        );
        String::from_utf8(encode_cert_pem(&ca_der)).unwrap()
    }

    #[test]
    fn mtls_expired_rotated_ca_does_not_disable_cache_and_cap_exceeds_64() {
        let (valid_ca_pem, leaf_der) = make_long_lived_cert_pair(365);
        let expired_ca_pem = make_expired_ca_pem();

        // Combining an expired rotated CA with the active CA in one trust bundle must NOT
        // zero out the verified-chain TTL or disable the lock-free verification cache.
        let combined = format!("{expired_ca_pem}{valid_ca_pem}");
        let mut policy = Policy {
            mode: Mode::Required,
            ..Default::default()
        };
        policy.set_ca(combined).unwrap();
        let peer = Peer::from_ders(leaf_der, Vec::new()).unwrap();
        assert!(policy.authorize(Some(&peer)));
        assert_ne!(
            peer.verified_fast.load(Ordering::Acquire),
            0,
            "unrelated expired CA in trust bundle must not disable mTLS verification cache"
        );

        // Default CA bundle cap is raised to 256 (accepts >64 certs cleanly).
        let mut bundle_70 = String::new();
        for _ in 0..70 {
            bundle_70.push_str(&valid_ca_pem);
        }
        assert!(build_store_with_cap(&bundle_70, DEFAULT_MAX_CA_CERTS).is_ok());
        assert!(build_store_with_cap(&bundle_70, 64).is_err());

        // Verify rustls ClientCertVerifier construction & mandatory mode.
        let provider = crate::tls_policy::TlsPolicy::default()
            .rustls_provider()
            .unwrap();
        let verifier = policy.rustls_client_verifier(provider).unwrap().unwrap();
        assert!(verifier.offer_client_auth());
        assert!(verifier.client_auth_mandatory());
        assert!(policy.authorize(Some(&peer)));
    }
}
