//! Unified Post-Quantum Cryptography (PQC) TLS policy, single-stack `rustls + aws-lc-rs`
//! engine translation, startup capability probing, and telemetry normalization.

use anyhow::{Context, Result, bail, ensure};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    aws_lc_rs,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, TrustAnchor};
use rustls::{NamedGroup, PeerMisbehaved, ProtocolVersion, SupportedCipherSuite};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Once, OnceLock};

// IANA codepoint for SecP384r1MLKEM1024 per draft-ietf-tls-ecdhe-mlkem.
pub const NAMED_GROUP_SECP384R1_MLKEM1024: NamedGroup = NamedGroup::Unknown(0x11ed);

const SECP384R1_LEN: usize = 97;
const MLKEM1024_ENCAP_LEN: usize = 1568;
const MLKEM1024_CIPHERTEXT_LEN: usize = 1568;

#[derive(Debug)]
struct SecP384r1MlKem1024Group;

pub static SECP384R1MLKEM1024: &dyn SupportedKxGroup = &SecP384r1MlKem1024Group;

struct ActiveSecP384r1MlKem1024 {
    classical: Box<dyn ActiveKeyExchange>,
    post_quantum: Box<dyn ActiveKeyExchange>,
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for SecP384r1MlKem1024Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let classical = aws_lc_rs::kx_group::SECP384R1.start()?;
        let post_quantum = aws_lc_rs::kx_group::MLKEM1024.start()?;
        let mut combined_pub_key =
            Vec::with_capacity(classical.pub_key().len() + post_quantum.pub_key().len());
        // draft-ietf-tls-ecdhe-mlkem: NIST-curve hybrids encode classical || post_quantum.
        combined_pub_key.extend_from_slice(classical.pub_key());
        combined_pub_key.extend_from_slice(post_quantum.pub_key());
        Ok(Box::new(ActiveSecP384r1MlKem1024 {
            classical,
            post_quantum,
            combined_pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, rustls::Error> {
        if client_share.len() != SECP384R1_LEN + MLKEM1024_ENCAP_LEN {
            return Err(rustls::Error::PeerMisbehaved(
                PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let (classical_share, pq_share) = client_share.split_at(SECP384R1_LEN);
        let cl = aws_lc_rs::kx_group::SECP384R1.start_and_complete(classical_share)?;
        let pq = aws_lc_rs::kx_group::MLKEM1024.start_and_complete(pq_share)?;
        let mut pub_key = Vec::with_capacity(cl.pub_key.len() + pq.pub_key.len());
        pub_key.extend_from_slice(&cl.pub_key);
        pub_key.extend_from_slice(&pq.pub_key);
        let mut secret =
            Vec::with_capacity(cl.secret.secret_bytes().len() + pq.secret.secret_bytes().len());
        secret.extend_from_slice(cl.secret.secret_bytes());
        secret.extend_from_slice(pq.secret.secret_bytes());
        Ok(CompletedKeyExchange {
            group: NAMED_GROUP_SECP384R1_MLKEM1024,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NAMED_GROUP_SECP384R1_MLKEM1024
    }

    fn fips(&self) -> bool {
        aws_lc_rs::kx_group::SECP384R1.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveSecP384r1MlKem1024 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        if peer_pub_key.len() != SECP384R1_LEN + MLKEM1024_CIPHERTEXT_LEN {
            return Err(rustls::Error::PeerMisbehaved(
                PeerMisbehaved::InvalidKeyShare,
            ));
        }
        let (classical_share, pq_share) = peer_pub_key.split_at(SECP384R1_LEN);
        let cl = self.classical.complete(classical_share)?;
        let pq = self.post_quantum.complete(pq_share)?;
        let mut secret = Vec::with_capacity(cl.secret_bytes().len() + pq.secret_bytes().len());
        secret.extend_from_slice(cl.secret_bytes());
        secret.extend_from_slice(pq.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, rustls::Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn group(&self) -> NamedGroup {
        NAMED_GROUP_SECP384R1_MLKEM1024
    }
}

fn cached_native_roots() -> &'static (rustls::RootCertStore, Arc<HashSet<[u8; 32]>>) {
    static ROOTS: OnceLock<(rustls::RootCertStore, Arc<HashSet<[u8; 32]>>)> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        let mut hashes = HashSet::new();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let hash = crate::crypto::sha256(cert.as_ref());
            if roots.add(cert).is_ok() {
                hashes.insert(hash);
            }
        }
        (roots, Arc::new(hashes))
    })
}

pub(crate) fn build_http_client_tls_config(
    use_native_roots: bool,
    extra_ca_ders: &[Vec<u8>],
    identity: Option<&(Vec<Vec<u8>>, Vec<u8>)>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<rustls::ClientConfig> {
    init_crypto_provider();
    let policy = TlsPolicy::default();
    let provider = policy.rustls_provider()?;

    let (mut roots, mut pinned_hashes) = if use_native_roots {
        let (r, h) = cached_native_roots();
        (r.clone(), (**h).clone())
    } else {
        (rustls::RootCertStore::empty(), HashSet::new())
    };
    for der in extra_ca_ders {
        let hash = crate::crypto::sha256(der);
        roots
            .add(CertificateDer::from(der.clone()))
            .context("add custom CA certificate to HTTP client trust store")?;
        pinned_hashes.insert(hash);
    }

    let verifier =
        build_server_cert_verifier(roots, Arc::new(pinned_hashes), &[], provider.clone())?;
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut config = if let Some((cert_chain_der, key_pkcs8_der)) = identity {
        let chain: Vec<CertificateDer<'static>> = cert_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der.clone()));
        builder.with_client_auth_cert(chain, key_der)?
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = alpn_protocols;
    Ok(config)
}

#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum PqcMode {
    /// Default: prefer hybrid PQC groups and seamlessly fall back to classical ECDHE.
    #[default]
    Preferred,
    /// Strict: allow PQC/hybrid groups only and enforce TLS 1.3 minimum.
    Required,
    /// Classical only: disable PQC groups (compat / emergency rollback).
    Disabled,
}

impl PqcMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "on" | "preferred" => Ok(Self::Preferred),
            "required" => Ok(Self::Required),
            "off" | "disabled" => Ok(Self::Disabled),
            _ => bail!("TLS PQC mode expects on, off, or required"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Required => "required",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KxGroup {
    X25519MLKEM768,
    SecP256r1MLKEM768,
    X25519,
    SecP256r1,
    SecP384r1,
    MLKEM768,
    MLKEM1024,
    SecP384r1MLKEM1024,
}

impl KxGroup {
    pub fn from_ascii_name(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("x25519mlkem768") {
            Some(Self::X25519MLKEM768)
        } else if trimmed.eq_ignore_ascii_case("secp256r1mlkem768") {
            Some(Self::SecP256r1MLKEM768)
        } else if trimmed.eq_ignore_ascii_case("secp384r1mlkem1024") {
            Some(Self::SecP384r1MLKEM1024)
        } else if trimmed.eq_ignore_ascii_case("mlkem768") {
            Some(Self::MLKEM768)
        } else if trimmed.eq_ignore_ascii_case("mlkem1024") {
            Some(Self::MLKEM1024)
        } else if trimmed.eq_ignore_ascii_case("x25519") {
            Some(Self::X25519)
        } else if trimmed.eq_ignore_ascii_case("secp256r1")
            || trimmed.eq_ignore_ascii_case("p-256")
            || trimmed.eq_ignore_ascii_case("prime256v1")
        {
            Some(Self::SecP256r1)
        } else if trimmed.eq_ignore_ascii_case("secp384r1") || trimmed.eq_ignore_ascii_case("p-384")
        {
            Some(Self::SecP384r1)
        } else {
            None
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        Self::from_ascii_name(raw).ok_or_else(|| {
            anyhow::anyhow!(
                "unsupported TLS key exchange group `{}`",
                raw.trim().to_ascii_lowercase()
            )
        })
    }

    pub const fn is_pqc(self) -> bool {
        matches!(
            self,
            Self::X25519MLKEM768
                | Self::SecP256r1MLKEM768
                | Self::SecP384r1MLKEM1024
                | Self::MLKEM768
                | Self::MLKEM1024
        )
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::X25519MLKEM768 => "X25519MLKEM768",
            Self::SecP256r1MLKEM768 => "SecP256r1MLKEM768",
            Self::SecP384r1MLKEM1024 => "SecP384r1MLKEM1024",
            Self::MLKEM768 => "MLKEM768",
            Self::MLKEM1024 => "MLKEM1024",
            Self::X25519 => "X25519",
            Self::SecP256r1 => "secp256r1",
            Self::SecP384r1 => "secp384r1",
        }
    }

    pub const fn rustls_group(self) -> Option<&'static dyn SupportedKxGroup> {
        match self {
            Self::X25519MLKEM768 => Some(aws_lc_rs::kx_group::X25519MLKEM768),
            Self::SecP256r1MLKEM768 => Some(aws_lc_rs::kx_group::SECP256R1MLKEM768),
            Self::SecP384r1MLKEM1024 => Some(SECP384R1MLKEM1024),
            Self::X25519 => Some(aws_lc_rs::kx_group::X25519),
            Self::SecP256r1 => Some(aws_lc_rs::kx_group::SECP256R1),
            Self::SecP384r1 => Some(aws_lc_rs::kx_group::SECP384R1),
            Self::MLKEM768 => Some(aws_lc_rs::kx_group::MLKEM768),
            Self::MLKEM1024 => Some(aws_lc_rs::kx_group::MLKEM1024),
        }
    }
}

/// Resolves a colon-separated IANA/OpenSSL cipher specification onto the AEAD cipher suites
/// provided by `rustls + aws-lc-rs`, failing closed on unknown or legacy weak ciphers.
pub fn resolve_rustls_cipher_suites(spec: &str) -> Result<Vec<SupportedCipherSuite>> {
    use aws_lc_rs::cipher_suite::*;
    let mut out: Vec<SupportedCipherSuite> = Vec::new();
    let mut excluded: Vec<rustls::CipherSuite> = Vec::new();
    let mut saw_positive = false;

    let push_unique = |list: &mut Vec<SupportedCipherSuite>, suite: SupportedCipherSuite| {
        if !list.iter().any(|s| s.suite() == suite.suite()) {
            list.push(suite);
        }
    };

    for raw in spec.split(':').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(neg) = raw.strip_prefix('!') {
            match neg.to_ascii_uppercase().as_str() {
                // Weak/legacy families are already absent from rustls; accept benign exclusions.
                "ANULL" | "ENULL" | "NULL" | "MD5" | "RC4" | "DES" | "3DES" | "SHA" | "SHA1"
                | "CBC" | "EXPORT" | "EXP" | "LOW" | "MEDIUM" | "DSS" | "PSK" | "SRP"
                | "CAMELLIA" | "ARIA" | "SEED" | "IDEA" | "KRB5" | "KDH" | "EDH" | "ADH"
                | "AECDH" | "RSA" | "KRSA" => continue,
                other => {
                    if let Some(suite) = map_single_cipher(other) {
                        excluded.push(suite.suite());
                    } else {
                        bail!("unsupported TLS cipher exclusion `!{neg}`");
                    }
                }
            }
            continue;
        }
        saw_positive = true;
        match raw.to_ascii_uppercase().as_str() {
            "HIGH" | "DEFAULT" | "ALL" | "TLS_AEAD" => {
                for &suite in aws_lc_rs::ALL_CIPHER_SUITES {
                    push_unique(&mut out, suite);
                }
            }
            "ECDHE" | "EECDH" => {
                for suite in [
                    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                ] {
                    push_unique(&mut out, suite);
                }
            }
            other => {
                let suite = map_single_cipher(other)
                    .ok_or_else(|| anyhow::anyhow!("unsupported or insecure TLS cipher `{raw}`"))?;
                push_unique(&mut out, suite);
            }
        }
    }

    ensure!(
        saw_positive,
        "TLS cipher specification must include at least one allowed AEAD cipher suite"
    );
    out.retain(|s| !excluded.contains(&s.suite()));
    ensure!(
        !out.is_empty(),
        "TLS cipher specification left no usable rustls AEAD cipher suites"
    );
    Ok(out)
}

fn map_single_cipher(upper: &str) -> Option<SupportedCipherSuite> {
    use aws_lc_rs::cipher_suite::*;
    match upper {
        "TLS_AES_256_GCM_SHA384" => Some(TLS13_AES_256_GCM_SHA384),
        "TLS_AES_128_GCM_SHA256" => Some(TLS13_AES_128_GCM_SHA256),
        "TLS_CHACHA20_POLY1305_SHA256" => Some(TLS13_CHACHA20_POLY1305_SHA256),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" | "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            Some(TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" | "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            Some(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            Some(TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" | "ECDHE-RSA-AES256-GCM-SHA384" => {
            Some(TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" | "ECDHE-RSA-AES128-GCM-SHA256" => {
            Some(TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-RSA-CHACHA20-POLY1305" => {
            Some(TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMinVersion {
    Tls12,
    Tls13,
}

impl TlsMinVersion {
    pub fn parse_protocols(args: &[String]) -> Result<Self> {
        let mut saw_12 = false;
        let mut saw_13 = false;
        for raw in args {
            let t = raw.trim();
            if t.eq_ignore_ascii_case("TLSv1.2") || t == "1.2" {
                saw_12 = true;
            } else if t.eq_ignore_ascii_case("TLSv1.3") || t == "1.3" {
                saw_13 = true;
            } else {
                bail!("unsupported TLS protocol {raw:?}; only TLSv1.2 and TLSv1.3 are permitted");
            }
        }
        if saw_12 {
            Ok(Self::Tls12)
        } else if saw_13 {
            Ok(Self::Tls13)
        } else {
            bail!("ssl_protocols must include TLSv1.2 or TLSv1.3");
        }
    }
}

static CONTROL_REQUIRE_PQC: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn set_control_require_pqc(required: bool) {
    CONTROL_REQUIRE_PQC.store(required, std::sync::atomic::Ordering::Release);
}

/// Effective TLS policy for control-plane, admin, metrics, and admission HTTPS listeners.
/// Honors `--require-pqc`, `RGNIX_CONTROL_TLS_MIN_VERSION`, and `RGNIX_CONTROL_TLS_CIPHERS`.
pub fn control_tls_policy() -> TlsPolicy {
    let mut pol = TlsPolicy::default();
    if CONTROL_REQUIRE_PQC.load(std::sync::atomic::Ordering::Acquire) {
        pol.pqc = PqcMode::Required;
    }
    if let Ok(raw) = std::env::var("RGNIX_CONTROL_TLS_MIN_VERSION") {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("1.3") || trimmed.eq_ignore_ascii_case("TLSv1.3") {
            pol.min_version = Some(TlsMinVersion::Tls13);
        } else if trimmed.eq_ignore_ascii_case("1.2") || trimmed.eq_ignore_ascii_case("TLSv1.2") {
            pol.min_version = Some(TlsMinVersion::Tls12);
        }
    }
    if let Ok(raw) = std::env::var("RGNIX_CONTROL_TLS_CIPHERS") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed.len() <= 1024 && !trimmed.chars().any(char::is_control) {
            pol.ciphers = Some(trimmed.to_owned());
        }
    }
    pol
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsPolicy {
    pub pqc: PqcMode,
    /// Ordered list of explicit key exchange groups; `None` expands defaults from `pqc`.
    pub groups: Option<Vec<KxGroup>>,
    /// Optional explicit minimum TLS protocol version (`TLSv1.2` or `TLSv1.3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<TlsMinVersion>,
    /// Optional colon-separated TLS 1.2/1.3 cipher suite specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphers: Option<String>,
}

const DEFAULT_PREFERRED_GROUPS: &[KxGroup] = &[
    KxGroup::X25519MLKEM768,
    KxGroup::SecP256r1MLKEM768,
    KxGroup::X25519,
    KxGroup::SecP256r1,
    KxGroup::SecP384r1,
];

const DEFAULT_REQUIRED_GROUPS: &[KxGroup] = &[KxGroup::X25519MLKEM768, KxGroup::SecP256r1MLKEM768];

const DEFAULT_DISABLED_GROUPS: &[KxGroup] =
    &[KxGroup::X25519, KxGroup::SecP256r1, KxGroup::SecP384r1];

impl TlsPolicy {
    pub fn parse_groups_list(raw: &str) -> Result<Option<Vec<KxGroup>>> {
        let trimmed = raw.trim();
        ensure!(!trimmed.is_empty(), "TLS group list cannot be empty");
        if trimmed.eq_ignore_ascii_case("auto") {
            return Ok(None);
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for item in trimmed.split(':') {
            let group = KxGroup::parse(item)?;
            ensure!(out.len() < 16, "TLS group list cannot exceed 16 groups");
            if seen.insert(group) {
                out.push(group);
            }
        }
        ensure!(
            !out.is_empty(),
            "TLS group list must specify at least one group"
        );
        Ok(Some(out))
    }

    pub fn effective_groups(&self) -> Vec<KxGroup> {
        match &self.groups {
            Some(groups) => groups.clone(),
            None => match self.pqc {
                PqcMode::Preferred => DEFAULT_PREFERRED_GROUPS.to_vec(),
                PqcMode::Required => DEFAULT_REQUIRED_GROUPS.to_vec(),
                PqcMode::Disabled => DEFAULT_DISABLED_GROUPS.to_vec(),
            },
        }
    }

    pub fn requires_tls13(&self) -> bool {
        self.min_version == Some(TlsMinVersion::Tls13)
            || self.pqc == PqcMode::Required
            || self.effective_groups().iter().all(|g| g.is_pqc())
    }

    pub fn validate(&self, _for_http3: bool) -> Result<()> {
        let groups = self.effective_groups();
        ensure!(
            !groups.is_empty() && groups.len() <= 16,
            "invalid TLS group count"
        );
        match self.pqc {
            PqcMode::Required => {
                ensure!(
                    groups.iter().all(|g| g.is_pqc()),
                    "PQC required mode cannot include classical key exchange groups"
                );
            }
            PqcMode::Disabled => {
                ensure!(
                    groups.iter().all(|g| !g.is_pqc()),
                    "PQC disabled mode cannot include post-quantum key exchange groups"
                );
            }
            PqcMode::Preferred => {}
        }
        if let Some(ciphers) = &self.ciphers {
            let trimmed = ciphers.trim();
            ensure!(
                !trimmed.is_empty()
                    && trimmed.len() <= 1024
                    && !trimmed.chars().any(char::is_control),
                "invalid TLS cipher specification"
            );
            resolve_rustls_cipher_suites(trimmed)?;
        }
        for g in &groups {
            ensure!(
                g.rustls_group().is_some(),
                "TLS group `{}` unsupported by rustls",
                g.canonical_name()
            );
        }
        Ok(())
    }

    pub fn rustls_kx_groups(&self) -> Result<Vec<&'static dyn SupportedKxGroup>> {
        self.validate(true)?;
        self.effective_groups()
            .into_iter()
            .map(|g| {
                g.rustls_group()
                    .ok_or_else(|| anyhow::anyhow!("{} unsupported by rustls", g.canonical_name()))
            })
            .collect()
    }

    pub fn rustls_client_kx_groups(&self) -> Result<Vec<&'static dyn SupportedKxGroup>> {
        self.rustls_kx_groups()
    }

    pub fn rustls_provider(&self) -> Result<Arc<CryptoProvider>> {
        let kx_groups = self.rustls_kx_groups()?;
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        if let Some(ciphers) = &self.ciphers {
            provider.cipher_suites = resolve_rustls_cipher_suites(ciphers)?;
        }
        Ok(Arc::new(provider))
    }

    pub fn rustls_protocol_versions(&self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
            &[&rustls::version::TLS13, &rustls::version::TLS12];
        if self.requires_tls13() {
            TLS13_ONLY
        } else {
            TLS12_AND_13
        }
    }

    pub fn rustls_client_config(
        &self,
        ca_pem: Option<&str>,
        identity_pem: Option<&(String, String)>,
    ) -> Result<rustls::ClientConfig> {
        self.rustls_client_config_with_sans(ca_pem, identity_pem, &[])
    }

    pub fn rustls_client_config_with_sans(
        &self,
        ca_pem: Option<&str>,
        identity_pem: Option<&(String, String)>,
        subject_alt_names: &[crate::upstream::SubjectAltName],
    ) -> Result<rustls::ClientConfig> {
        let provider = self.rustls_provider()?;
        let versions = self.rustls_protocol_versions();

        let (roots, pinned_hashes) = if let Some(pem) = ca_pem {
            let mut roots = rustls::RootCertStore::empty();
            let mut hashes = HashSet::new();
            for der in crate::crypto::parse_pem_certificates(pem.as_bytes())? {
                let hash = crate::crypto::sha256(&der);
                roots.add(CertificateDer::from(der))?;
                hashes.insert(hash);
            }
            (roots, Arc::new(hashes))
        } else {
            let (r, h) = cached_native_roots();
            (r.clone(), h.clone())
        };

        let verifier =
            build_server_cert_verifier(roots, pinned_hashes, subject_alt_names, provider.clone())?;
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier);

        if let Some((cert_pem, key_pem)) = identity_pem {
            let chain: Vec<CertificateDer<'static>> =
                crate::crypto::parse_pem_certificates(cert_pem.as_bytes())?
                    .into_iter()
                    .map(CertificateDer::from)
                    .collect();
            let key = crate::crypto::SigningKey::from_pem(key_pem.as_bytes())?;
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.pkcs8_der().to_vec()));
            Ok(builder.with_client_auth_cert(chain, key_der)?)
        } else {
            Ok(builder.with_no_client_auth())
        }
    }
}

fn build_server_cert_verifier(
    roots: rustls::RootCertStore,
    pinned_root_hashes: Arc<HashSet<[u8; 32]>>,
    subject_alt_names: &[crate::upstream::SubjectAltName],
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn rustls::client::danger::ServerCertVerifier>> {
    let trust_anchors: Arc<Vec<TrustAnchor<'static>>> = Arc::new(roots.roots.clone());
    let webpki =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("build rustls WebPKI server certificate verifier")?;
    Ok(Arc::new(RgnixServerCertVerifier {
        inner: webpki,
        trust_anchors,
        pinned_root_hashes,
        sans: subject_alt_names.to_vec(),
    }))
}

struct RgnixServerCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    trust_anchors: Arc<Vec<TrustAnchor<'static>>>,
    pinned_root_hashes: Arc<HashSet<[u8; 32]>>,
    sans: Vec<crate::upstream::SubjectAltName>,
}

impl std::fmt::Debug for RgnixServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RgnixServerCertVerifier")
            .field("sans", &self.sans)
            .finish()
    }
}

impl RgnixServerCertVerifier {
    /// Allows explicitly pinned self-signed server certificates that carry `BasicConstraints: CA:TRUE`
    /// (such as default `openssl req -x509` certificates installed via `SSL_CERT_FILE` or
    /// `proxy_ssl_trusted_certificate`), while strictly enforcing exact DER pinning, self-signed
    /// subject==issuer equality, validity window, and server name / SAN matching.
    /// Handshake proof-of-possession is still enforced by `verify_tls12_signature` / `verify_tls13_signature`.
    fn verify_pinned_self_signed(
        &self,
        end_entity: &CertificateDer<'_>,
        server_name: Option<&rustls::pki_types::ServerName<'_>>,
        now: rustls::pki_types::UnixTime,
    ) -> bool {
        let digest = crate::crypto::sha256(end_entity.as_ref());
        if !self.pinned_root_hashes.contains(&digest) {
            return false;
        }
        let Ok(leaf) = crate::crypto::parse_x509_der(end_entity.as_ref()) else {
            return false;
        };
        if leaf.subject_der != leaf.issuer_der {
            return false;
        }
        let Ok(now_secs) = i64::try_from(now.as_secs()) else {
            return false;
        };
        if now_secs < leaf.not_before_unix || now_secs > leaf.not_after_unix {
            return false;
        }
        if let Some(sn) = server_name
            && !crate::crypto::matches_server_name(&leaf, sn)
        {
            return false;
        }
        true
    }
}

impl rustls::client::danger::ServerCertVerifier for RgnixServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.sans.is_empty() {
            return match self.inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(v) => Ok(v),
                Err(_) if self.verify_pinned_self_signed(end_entity, Some(server_name), now) => {
                    Ok(rustls::client::danger::ServerCertVerified::assertion())
                }
                Err(err) => Err(err),
            };
        }

        let leaf = crate::crypto::parse_x509_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !crate::upstream::SubjectAltName::matches_any_parsed(&self.sans, &leaf) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        // If a Hostname SAN matched, run full WebPKI chain + name verification against it.
        for san in &self.sans {
            if let crate::upstream::SubjectAltName::Hostname { hostname } = san
                && san.matches_parsed(&leaf)
                && let Ok(sn) = rustls::pki_types::ServerName::try_from(hostname.as_str())
            {
                return match self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    &sn,
                    ocsp_response,
                    now,
                ) {
                    Ok(v) => Ok(v),
                    Err(_) if self.verify_pinned_self_signed(end_entity, Some(&sn), now) => {
                        Ok(rustls::client::danger::ServerCertVerified::assertion())
                    }
                    Err(err) => Err(err),
                };
            }
        }
        // Matched a URI SAN (e.g. SPIFFE): verify the full X.509 trust chain, expiry,
        // and serverAuth EKU via rustls-webpki directly.
        let ee = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        match ee.verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &self.trust_anchors,
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        ) {
            Ok(_) => Ok(rustls::client::danger::ServerCertVerified::assertion()),
            Err(_) if self.verify_pinned_self_signed(end_entity, None, now) => {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            Err(_) => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            )),
        }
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

#[derive(Clone, Debug, Serialize)]
pub struct CryptoCapabilities {
    pub tls_engine: &'static str,
    pub rustls_provider: &'static str,
    pub rustls_x25519_mlkem768: bool,
    pub rustls_secp256r1_mlkem768: bool,
    pub rustls_secp384r1_mlkem1024: bool,
    pub rustls_mlkem768: bool,
    pub rustls_mlkem1024: bool,
}

impl CryptoCapabilities {
    pub fn detect() -> &'static Self {
        static CAPS: OnceLock<CryptoCapabilities> = OnceLock::new();
        CAPS.get_or_init(Self::probe)
    }

    pub fn probe() -> Self {
        init_crypto_provider();
        let rustls_groups = CryptoProvider::get_default()
            .map(|p| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>())
            .unwrap_or_default();
        Self {
            tls_engine: "rustls",
            rustls_provider: "aws-lc-rs",
            rustls_x25519_mlkem768: rustls_groups.contains(&NamedGroup::X25519MLKEM768),
            rustls_secp256r1_mlkem768: rustls_groups.contains(&NamedGroup::secp256r1MLKEM768),
            rustls_secp384r1_mlkem1024: KxGroup::SecP384r1MLKEM1024.rustls_group().is_some(),
            rustls_mlkem768: KxGroup::MLKEM768.rustls_group().is_some(),
            rustls_mlkem1024: KxGroup::MLKEM1024.rustls_group().is_some(),
        }
    }

    pub const fn supports_group(&self, group: KxGroup) -> bool {
        match group {
            KxGroup::X25519MLKEM768 => self.rustls_x25519_mlkem768,
            KxGroup::SecP256r1MLKEM768 => self.rustls_secp256r1_mlkem768,
            KxGroup::SecP384r1MLKEM1024 => self.rustls_secp384r1_mlkem1024,
            KxGroup::MLKEM768 => self.rustls_mlkem768,
            KxGroup::MLKEM1024 => self.rustls_mlkem1024,
            KxGroup::X25519 | KxGroup::SecP256r1 | KxGroup::SecP384r1 => true,
        }
    }

    pub const fn rustls_pqc_ready(&self) -> bool {
        self.rustls_x25519_mlkem768
    }

    pub fn verify_require_pqc(&self) -> Result<()> {
        ensure!(
            self.rustls_pqc_ready(),
            "--require-pqc rejected startup: rustls CryptoProvider ({}) lacks X25519MLKEM768 support",
            self.rustls_provider
        );
        Ok(())
    }

    pub fn pqc_groups(&self) -> Vec<&'static str> {
        [
            KxGroup::X25519MLKEM768,
            KxGroup::SecP256r1MLKEM768,
            KxGroup::SecP384r1MLKEM1024,
            KxGroup::MLKEM768,
            KxGroup::MLKEM1024,
        ]
        .into_iter()
        .filter(|&g| self.supports_group(g))
        .map(KxGroup::canonical_name)
        .collect()
    }
}

pub fn init_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        if CryptoProvider::get_default().is_none() {
            let provider = TlsPolicy::default()
                .rustls_provider()
                .expect("default rustls aws-lc-rs provider must be valid");
            let owned = Arc::try_unwrap(provider).unwrap_or_else(|arc| (*arc).clone());
            let _ = owned.install_default();
        }
    });
}

/// Normalize any TLS group name to a bounded telemetry label (cardinality <= 9).
pub fn normalize_kx_group_label(raw: &str) -> &'static str {
    KxGroup::from_ascii_name(raw).map_or("other", KxGroup::canonical_name)
}

pub fn is_pqc_group_label(normalized: &str) -> bool {
    KxGroup::from_ascii_name(normalized).is_some_and(KxGroup::is_pqc)
}

pub fn rustls_group_label(group: NamedGroup) -> &'static str {
    match group {
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::secp256r1MLKEM768 => "SecP256r1MLKEM768",
        NAMED_GROUP_SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024",
        NamedGroup::MLKEM768 => "MLKEM768",
        NamedGroup::MLKEM1024 => "MLKEM1024",
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "secp256r1",
        NamedGroup::secp384r1 => "secp384r1",
        _ => "other",
    }
}

pub fn rustls_version_label(version: Option<rustls::ProtocolVersion>) -> &'static str {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "other",
    }
}

pub fn rustls_version_short(version: Option<rustls::ProtocolVersion>) -> &'static str {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_3) => "1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "1.2",
        _ => "other",
    }
}

pub fn rustls_cipher_label(suite: Option<rustls::SupportedCipherSuite>) -> &'static str {
    match suite.map(|s| s.suite()) {
        Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384) => "TLS_AES_256_GCM_SHA384",
        Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256) => "TLS_AES_128_GCM_SHA256",
        Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256) => "TLS_CHACHA20_POLY1305_SHA256",
        Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) => {
            "ECDHE-ECDSA-AES128-GCM-SHA256"
        }
        Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) => {
            "ECDHE-RSA-AES128-GCM-SHA256"
        }
        Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384) => {
            "ECDHE-ECDSA-AES256-GCM-SHA384"
        }
        Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) => {
            "ECDHE-RSA-AES256-GCM-SHA384"
        }
        Some(rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256) => {
            "ECDHE-ECDSA-CHACHA20-POLY1305"
        }
        Some(rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256) => {
            "ECDHE-RSA-CHACHA20-POLY1305"
        }
        Some(_) => "other",
        None => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aliases_and_validates_conflicts() {
        assert_eq!(PqcMode::parse("on").unwrap(), PqcMode::Preferred);
        assert_eq!(PqcMode::parse("required").unwrap(), PqcMode::Required);
        assert_eq!(PqcMode::parse("off").unwrap(), PqcMode::Disabled);

        let parsed = TlsPolicy::parse_groups_list(
            "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:x25519:prime256v1:P-384",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                KxGroup::X25519MLKEM768,
                KxGroup::SecP256r1MLKEM768,
                KxGroup::SecP384r1MLKEM1024,
                KxGroup::X25519,
                KxGroup::SecP256r1,
                KxGroup::SecP384r1,
            ]
        );
        assert!(TlsPolicy::parse_groups_list("auto").unwrap().is_none());

        let conflict_required = TlsPolicy {
            pqc: PqcMode::Required,
            groups: Some(vec![KxGroup::X25519MLKEM768, KxGroup::X25519]),
            ..Default::default()
        };
        assert!(conflict_required.validate(false).is_err());

        let conflict_disabled = TlsPolicy {
            pqc: PqcMode::Disabled,
            groups: Some(vec![KxGroup::X25519MLKEM768]),
            ..Default::default()
        };
        assert!(conflict_disabled.validate(false).is_err());

        // SecP384r1MLKEM1024 is now natively supported across H1/H2/H3 in pure rustls + aws-lc-rs!
        let p384_hybrid = TlsPolicy {
            pqc: PqcMode::Preferred,
            groups: Some(vec![KxGroup::SecP384r1MLKEM1024, KxGroup::X25519]),
            ..Default::default()
        };
        assert!(p384_hybrid.validate(false).is_ok());
        assert!(p384_hybrid.validate(true).is_ok());
    }

    #[test]
    fn secp384r1_mlkem1024_roundtrip_and_cipher_mapper() {
        let client = SECP384R1MLKEM1024.start().unwrap();
        assert_eq!(client.pub_key().len(), SECP384R1_LEN + MLKEM1024_ENCAP_LEN);
        assert_eq!(client.hybrid_component().unwrap().0, NamedGroup::secp384r1);
        let server = SECP384R1MLKEM1024
            .start_and_complete(client.pub_key())
            .unwrap();
        assert_eq!(server.group, NAMED_GROUP_SECP384R1_MLKEM1024);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(
            rustls_group_label(NAMED_GROUP_SECP384R1_MLKEM1024),
            "SecP384r1MLKEM1024"
        );

        let suites = resolve_rustls_cipher_suites(
            "TLS_AES_256_GCM_SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:!aNULL:!MD5",
        )
        .unwrap();
        assert_eq!(suites.len(), 2);
        assert!(resolve_rustls_cipher_suites("RC4-MD5").is_err());
        assert!(resolve_rustls_cipher_suites("!aNULL").is_err());
    }

    #[test]
    fn detects_local_capabilities_and_normalizes_telemetry_labels() {
        let caps = CryptoCapabilities::detect();
        assert_eq!(caps.tls_engine, "rustls");
        assert!(caps.rustls_pqc_ready());
        assert!(caps.rustls_secp256r1_mlkem768);
        assert!(caps.rustls_secp384r1_mlkem1024);
        assert!(caps.verify_require_pqc().is_ok());
        assert_eq!(normalize_kx_group_label("prime256v1"), "secp256r1");
        assert_eq!(normalize_kx_group_label("X25519MLKEM768"), "X25519MLKEM768");
        assert_eq!(normalize_kx_group_label("weird_custom_group"), "other");
        assert!(is_pqc_group_label("X25519MLKEM768"));
        assert!(!is_pqc_group_label("X25519"));
    }

    #[test]
    fn pinned_self_signed_ca_true_server_cert_verification() {
        use rustls::pki_types::{ServerName, UnixTime};
        let now = chrono::Utc::now().timestamp();
        let make_cert = |cn: &str, dns: &[&str], nb: i64, na: i64, is_ca: bool| {
            let key = crate::crypto::SigningKey::generate_p256().unwrap();
            let der = crate::crypto::build_self_signed_cert_der(
                &crate::crypto::CertBuildParams {
                    common_name: Some(cn),
                    dns_sans: dns,
                    ip_sans: &[],
                    uri_sans: &[],
                    not_before_unix: nb,
                    not_after_unix: na,
                    is_ca,
                    server_auth: true,
                    client_auth: false,
                    acme_identifier_sha256: None,
                    serial: None,
                },
                &key,
            )
            .unwrap();
            (key, der)
        };
        let (_k1, ca_self_der) = make_cert(
            "origin.test",
            &["origin.test", "localhost"],
            now - 60,
            now + 3600,
            true,
        );
        let (_k2, untrusted_der) =
            make_cert("origin.test", &["origin.test"], now - 60, now + 3600, true);
        let (_k3, expired_der) =
            make_cert("origin.test", &["origin.test"], now - 7200, now - 60, true);
        let (root_key, root_ca_der) = make_cert("root-ca", &[], now - 60, now + 3600, true);
        let parsed_root = crate::crypto::parse_x509_der(&root_ca_der).unwrap();
        let leaf_key = crate::crypto::SigningKey::generate_p256().unwrap();
        let ca_signed_ca_leaf_der = crate::crypto::build_signed_cert_der(
            &crate::crypto::CertBuildParams {
                common_name: Some("sub-ca.test"),
                dns_sans: &["sub-ca.test"],
                ip_sans: &[],
                uri_sans: &[],
                not_before_unix: now - 60,
                not_after_unix: now + 3600,
                is_ca: true,
                server_auth: true,
                client_auth: false,
                acme_identifier_sha256: None,
                serial: None,
            },
            &leaf_key,
            Some(&parsed_root.subject_der),
            &root_key,
        )
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        let mut hashes = HashSet::new();
        for d in [&ca_self_der, &expired_der, &root_ca_der] {
            roots.add(CertificateDer::from(d.clone())).unwrap();
            hashes.insert(crate::crypto::sha256(d));
        }
        let verifier = build_server_cert_verifier(
            roots,
            Arc::new(hashes),
            &[],
            TlsPolicy::default().rustls_provider().unwrap(),
        )
        .unwrap();
        let ts = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now as u64));

        // 1. Explicitly pinned self-signed CA:TRUE cert with matching DNS SAN succeeds.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(ca_self_der.clone()),
                    &[],
                    &ServerName::try_from("localhost").unwrap(),
                    &[],
                    ts,
                )
                .is_ok()
        );
        // 2. Hostname mismatch is rejected even for pinned self-signed cert.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(ca_self_der.clone()),
                    &[],
                    &ServerName::try_from("wrong.test").unwrap(),
                    &[],
                    ts,
                )
                .is_err()
        );
        // 3. IP literal mismatch when cert has only DNS SANs is rejected.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(ca_self_der),
                    &[],
                    &ServerName::try_from("127.0.0.1").unwrap(),
                    &[],
                    ts,
                )
                .is_err()
        );
        // 4. Untrusted self-signed CA:TRUE cert is rejected.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(untrusted_der),
                    &[],
                    &ServerName::try_from("origin.test").unwrap(),
                    &[],
                    ts,
                )
                .is_err()
        );
        // 5. Expired pinned self-signed CA:TRUE cert is rejected.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(expired_der),
                    &[],
                    &ServerName::try_from("origin.test").unwrap(),
                    &[],
                    ts,
                )
                .is_err()
        );
        // 6. Non-self-signed CA:TRUE leaf signed by a trusted CA is STILL rejected.
        assert!(
            verifier
                .verify_server_cert(
                    &CertificateDer::from(ca_signed_ca_leaf_der),
                    &[],
                    &ServerName::try_from("sub-ca.test").unwrap(),
                    &[],
                    ts,
                )
                .is_err()
        );
    }
}
