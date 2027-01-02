//! Unified Post-Quantum Cryptography (PQC) TLS policy, engine translation,
//! startup capability probing, and telemetry normalization.

use anyhow::{Context, Result, bail, ensure};
use openssl::ssl::{SslContextBuilder, SslMethod, SslRef, SslVersion};
use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Once, OnceLock};

fn cached_native_roots() -> &'static rustls::RootCertStore {
    static ROOTS: OnceLock<rustls::RootCertStore> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        roots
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
    let kx_groups = policy.rustls_client_kx_groups()?;
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let provider = Arc::new(provider);

    let mut roots = if use_native_roots {
        cached_native_roots().clone()
    } else {
        rustls::RootCertStore::empty()
    };
    for der in extra_ca_ders {
        roots
            .add(CertificateDer::from(der.clone()))
            .context("add custom CA certificate to HTTP client trust store")?;
    }

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots);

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
    // Supported by both OpenSSL >= 3.5 and rustls 0.23 aws-lc-rs:
    X25519MLKEM768,
    SecP256r1MLKEM768,
    X25519,
    SecP256r1,
    SecP384r1,
    // Pure PQC (both OpenSSL >= 3.5 and rustls aws-lc-rs, opt-in):
    MLKEM768,
    MLKEM1024,
    // Currently OpenSSL >= 3.5 only (not built into rustls 0.23.45):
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

    pub const fn openssl_name(self) -> &'static str {
        match self {
            Self::X25519MLKEM768 => "X25519MLKEM768",
            Self::SecP256r1MLKEM768 => "SecP256r1MLKEM768",
            Self::SecP384r1MLKEM1024 => "SecP384r1MLKEM1024",
            Self::MLKEM768 => "MLKEM768",
            Self::MLKEM1024 => "MLKEM1024",
            Self::X25519 => "X25519",
            Self::SecP256r1 => "P-256",
            Self::SecP384r1 => "P-384",
        }
    }

    pub const fn rustls_group(self) -> Option<&'static dyn SupportedKxGroup> {
        match self {
            Self::X25519MLKEM768 => Some(aws_lc_rs::kx_group::X25519MLKEM768),
            Self::SecP256r1MLKEM768 => Some(aws_lc_rs::kx_group::SECP256R1MLKEM768),
            Self::X25519 => Some(aws_lc_rs::kx_group::X25519),
            Self::SecP256r1 => Some(aws_lc_rs::kx_group::SECP256R1),
            Self::SecP384r1 => Some(aws_lc_rs::kx_group::SECP384R1),
            Self::MLKEM768 => Some(aws_lc_rs::kx_group::MLKEM768),
            Self::MLKEM1024 => Some(aws_lc_rs::kx_group::MLKEM1024),
            Self::SecP384r1MLKEM1024 => None,
        }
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
    /// Optional OpenSSL cipher string (TLS 1.2 cipher list and/or TLS 1.3 `TLS_*` ciphersuites).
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

    pub fn validate(&self, for_http3: bool) -> Result<()> {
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
        }
        if for_http3 {
            for g in &groups {
                ensure!(
                    g.rustls_group().is_some(),
                    "HTTP/3 listener does not support `{}` in rustls",
                    g.canonical_name()
                );
            }
        }
        Ok(())
    }

    pub fn openssl_groups(&self, is_client: bool, caps: &CryptoCapabilities) -> Result<String> {
        self.validate(false)?;
        let requested = self.effective_groups();
        let mut supported = Vec::with_capacity(requested.len());
        let mut dropped_pqc = false;
        for group in requested {
            if caps.supports_openssl_group(group) {
                supported.push(group);
            } else if group.is_pqc() {
                dropped_pqc = true;
            }
        }
        if dropped_pqc {
            if self.pqc == PqcMode::Required || supported.is_empty() {
                bail!(
                    "OpenSSL ({}) does not support required PQC key exchange groups; upgrade OpenSSL to >= 3.5 LTS",
                    caps.openssl_version
                );
            }
            warn_openssl_pqc_degraded(&caps.openssl_version);
        } else if supported.is_empty() {
            bail!(
                "OpenSSL ({}) supports none of the configured TLS key exchange groups",
                caps.openssl_version
            );
        }

        if !is_client || !caps.openssl_multi_key_share {
            return Ok(supported
                .iter()
                .map(|g| g.openssl_name())
                .collect::<Vec<_>>()
                .join(":"));
        }

        // Send dual key_shares (first PQC group + first classical group) when available
        // so PQC and legacy upstreams both complete in 1-RTT without HelloRetryRequest.
        let mut marked_pqc = false;
        let mut marked_classic = false;
        let mut parts = Vec::with_capacity(supported.len());
        for group in supported {
            let prefix = if group.is_pqc() && !marked_pqc {
                marked_pqc = true;
                "*"
            } else if !group.is_pqc() && !marked_classic {
                marked_classic = true;
                "*"
            } else {
                ""
            };
            parts.push(format!("{prefix}{}", group.openssl_name()));
        }
        Ok(parts.join(":"))
    }

    pub fn apply_openssl(
        &self,
        builder: &mut SslContextBuilder,
        is_client: bool,
        caps: &CryptoCapabilities,
    ) -> Result<()> {
        let groups = self.openssl_groups(is_client, caps)?;
        if self.requires_tls13() {
            builder
                .set_min_proto_version(Some(SslVersion::TLS1_3))
                .context("set minimum TLS 1.3 for TLS policy")?;
        }
        if let Some(raw_ciphers) = &self.ciphers {
            let mut tls12 = Vec::new();
            let mut tls13 = Vec::new();
            for item in raw_ciphers
                .split(':')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if item.starts_with("TLS_") {
                    tls13.push(item);
                } else {
                    tls12.push(item);
                }
            }
            if !tls12.is_empty() {
                let list = tls12.join(":");
                builder
                    .set_cipher_list(&list)
                    .with_context(|| format!("apply OpenSSL TLS 1.2 cipher list `{list}`"))?;
            }
            if !tls13.is_empty() {
                let suites = tls13.join(":");
                builder
                    .set_ciphersuites(&suites)
                    .with_context(|| format!("apply OpenSSL TLS 1.3 ciphersuites `{suites}`"))?;
            }
        }
        builder
            .set_groups_list(&groups)
            .with_context(|| format!("apply OpenSSL TLS groups `{groups}`"))?;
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

    /// Key exchange groups for rustls-backed upstream clients (health probes, mirrors).
    /// In `Preferred` mode, OpenSSL-only groups (such as `SecP384r1MLKEM1024`) degrade
    /// gracefully to the remaining rustls-supported groups instead of silently failing
    /// every probe; `Required` mode and empty intersections still fail closed.
    pub fn rustls_client_kx_groups(&self) -> Result<Vec<&'static dyn SupportedKxGroup>> {
        self.validate(false)?;
        let requested = self.effective_groups();
        let mut supported = Vec::with_capacity(requested.len());
        let mut dropped_pqc = false;
        for g in requested {
            if let Some(rg) = g.rustls_group() {
                supported.push(rg);
            } else if g.is_pqc() {
                dropped_pqc = true;
            }
        }
        if dropped_pqc && (self.pqc == PqcMode::Required || supported.is_empty()) {
            bail!("configured PQC TLS key exchange group is unsupported by rustls client");
        }
        ensure!(
            !supported.is_empty(),
            "none of the configured TLS key exchange groups are supported by rustls client"
        );
        Ok(supported)
    }

    pub fn rustls_provider(&self) -> Result<Arc<CryptoProvider>> {
        let kx_groups = self.rustls_kx_groups()?;
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        Ok(Arc::new(provider))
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
        let kx_groups = self.rustls_client_kx_groups()?;
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = kx_groups;
        let provider = Arc::new(provider);
        let versions: &[&rustls::SupportedProtocolVersion] = if self.requires_tls13() {
            &[&rustls::version::TLS13]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };

        let roots = if let Some(pem) = ca_pem {
            let mut roots = rustls::RootCertStore::empty();
            for cert in openssl::x509::X509::stack_from_pem(pem.as_bytes())? {
                roots.add(CertificateDer::from(cert.to_der()?))?;
            }
            roots
        } else {
            cached_native_roots().clone()
        };

        let builder = if subject_alt_names.is_empty() {
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)?
                .with_root_certificates(roots)
        } else {
            let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider.clone(),
            )
            .build()
            .context("build rustls WebPKI verifier for subjectAltNames")?;
            let mut store_builder = openssl::x509::store::X509StoreBuilder::new()?;
            let mut verify_param = openssl::x509::verify::X509VerifyParam::new()?;
            verify_param.set_purpose(openssl::x509::X509PurposeId::SSL_SERVER)?;
            store_builder.set_param(&verify_param)?;
            if let Some(pem) = ca_pem {
                for cert in openssl::x509::X509::stack_from_pem(pem.as_bytes())? {
                    store_builder.add_cert(cert)?;
                }
            } else {
                store_builder.set_default_paths()?;
            }
            let verifier = Arc::new(SanServerCertVerifier {
                inner: webpki,
                openssl_store: store_builder.build(),
                sans: subject_alt_names.to_vec(),
            });
            rustls::ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
        };

        if let Some((cert_pem, key_pem)) = identity_pem {
            let certs = openssl::x509::X509::stack_from_pem(cert_pem.as_bytes())?;
            let chain: Vec<CertificateDer<'static>> = certs
                .into_iter()
                .map(|c| c.to_der().map(CertificateDer::from))
                .collect::<Result<_, _>>()?;
            let key = openssl::pkey::PKey::private_key_from_pem(key_pem.as_bytes())?;
            let pkcs8 = key.private_key_to_pkcs8()?;
            let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8));
            Ok(builder.with_client_auth_cert(chain, key_der)?)
        } else {
            Ok(builder.with_no_client_auth())
        }
    }
}

struct SanServerCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    openssl_store: openssl::x509::store::X509Store,
    sans: Vec<crate::upstream::SubjectAltName>,
}

impl std::fmt::Debug for SanServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SanServerCertVerifier")
            .field("sans", &self.sans)
            .finish()
    }
}

impl rustls::client::danger::ServerCertVerifier for SanServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let leaf = openssl::x509::X509::from_der(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !crate::upstream::SubjectAltName::matches_any_x509(&self.sans, &leaf) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        // If a Hostname SAN matched, run full WebPKI chain + name verification against it.
        for san in &self.sans {
            if let crate::upstream::SubjectAltName::Hostname { hostname } = san
                && san.matches_x509(&leaf)
                && let Ok(sn) = rustls::pki_types::ServerName::try_from(hostname.as_str())
            {
                return self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    &sn,
                    ocsp_response,
                    now,
                );
            }
        }
        // Matched a URI SAN (e.g. SPIFFE): verify the full X.509 trust chain, expiry,
        // and SSL server purpose via OpenSSL's X509StoreContext.
        let mut chain = openssl::stack::Stack::new()
            .map_err(|_| rustls::Error::General("allocate cert chain".into()))?;
        for inter in intermediates {
            let x = openssl::x509::X509::from_der(inter.as_ref()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
            })?;
            chain
                .push(x)
                .map_err(|_| rustls::Error::General("push intermediate".into()))?;
        }
        let mut ctx = openssl::x509::X509StoreContext::new()
            .map_err(|_| rustls::Error::General("create X509StoreContext".into()))?;
        let ok = ctx
            .init(&self.openssl_store, &leaf, &chain, |c| c.verify_cert())
            .map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer)
            })?;
        if !ok {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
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
    pub openssl_version: String,
    pub openssl_x25519_mlkem768: bool,
    pub openssl_secp256r1_mlkem768: bool,
    pub openssl_secp384r1_mlkem1024: bool,
    pub openssl_mlkem768: bool,
    pub openssl_mlkem1024: bool,
    pub openssl_multi_key_share: bool,
    pub rustls_provider: &'static str,
    pub rustls_x25519_mlkem768: bool,
    pub rustls_secp256r1_mlkem768: bool,
}

impl CryptoCapabilities {
    pub fn detect() -> &'static Self {
        static CAPS: OnceLock<CryptoCapabilities> = OnceLock::new();
        CAPS.get_or_init(Self::probe)
    }

    pub fn probe() -> Self {
        init_crypto_provider();
        let probe_group = |name: &str| -> bool {
            SslContextBuilder::new(SslMethod::tls())
                .map(|mut b| b.set_groups_list(name).is_ok())
                .unwrap_or(false)
        };
        let rustls_groups = CryptoProvider::get_default()
            .map(|p| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>())
            .unwrap_or_default();
        Self {
            openssl_version: openssl::version::version().to_owned(),
            openssl_x25519_mlkem768: probe_group("X25519MLKEM768"),
            openssl_secp256r1_mlkem768: probe_group("SecP256r1MLKEM768"),
            openssl_secp384r1_mlkem1024: probe_group("SecP384r1MLKEM1024"),
            openssl_mlkem768: probe_group("MLKEM768"),
            openssl_mlkem1024: probe_group("MLKEM1024"),
            openssl_multi_key_share: probe_group("*X25519MLKEM768:*X25519"),
            rustls_provider: "aws-lc-rs",
            rustls_x25519_mlkem768: rustls_groups.contains(&NamedGroup::X25519MLKEM768),
            rustls_secp256r1_mlkem768: rustls_groups.contains(&NamedGroup::secp256r1MLKEM768),
        }
    }

    pub const fn supports_openssl_group(&self, group: KxGroup) -> bool {
        match group {
            KxGroup::X25519MLKEM768 => self.openssl_x25519_mlkem768,
            KxGroup::SecP256r1MLKEM768 => self.openssl_secp256r1_mlkem768,
            KxGroup::SecP384r1MLKEM1024 => self.openssl_secp384r1_mlkem1024,
            KxGroup::MLKEM768 => self.openssl_mlkem768,
            KxGroup::MLKEM1024 => self.openssl_mlkem1024,
            KxGroup::X25519 | KxGroup::SecP256r1 | KxGroup::SecP384r1 => true,
        }
    }

    pub const fn openssl_pqc_ready(&self) -> bool {
        self.openssl_x25519_mlkem768
    }

    pub const fn rustls_pqc_ready(&self) -> bool {
        self.rustls_x25519_mlkem768
    }

    pub fn verify_require_pqc(&self) -> Result<()> {
        ensure!(
            self.openssl_pqc_ready(),
            "--require-pqc rejected startup: OpenSSL ({}) lacks X25519MLKEM768 support; upgrade OpenSSL to >= 3.5 LTS or use the Debian Trixie image",
            self.openssl_version
        );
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
        .filter(|&g| self.supports_openssl_group(g))
        .map(KxGroup::canonical_name)
        .collect()
    }
}

fn warn_openssl_pqc_degraded(version: &str) {
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        log::warn!(
            "OpenSSL ({version}) lacks ML-KEM support; H1/H2/Admission TLS downgraded to classical ECDHE while HTTP/3 and Rust clients retain PQC (set --require-pqc or upgrade to OpenSSL >= 3.5 LTS)"
        );
    });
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

/// Normalize any OpenSSL or rustls group name to a bounded telemetry label (cardinality <= 9).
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

pub fn openssl_version_label(ssl: &SslRef) -> &'static str {
    match ssl.version2() {
        Some(SslVersion::TLS1_3) => "TLSv1.3",
        Some(SslVersion::TLS1_2) => "TLSv1.2",
        Some(SslVersion::TLS1_1) => "TLSv1.1",
        Some(SslVersion::TLS1) => "TLSv1",
        _ => "other",
    }
}

pub fn openssl_version_short(ssl: &SslRef) -> &'static str {
    match ssl.version2() {
        Some(SslVersion::TLS1_3) => "1.3",
        Some(SslVersion::TLS1_2) => "1.2",
        _ => "other",
    }
}

pub fn openssl_cipher_label(ssl: &SslRef) -> &'static str {
    let Some(cipher) = ssl.current_cipher() else {
        return "-";
    };
    match cipher.name() {
        "TLS_AES_256_GCM_SHA384" => "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256" => "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256" => "TLS_CHACHA20_POLY1305_SHA256",
        "ECDHE-ECDSA-AES128-GCM-SHA256" => "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256" => "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384" => "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384" => "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305" => "ECDHE-ECDSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305" => "ECDHE-RSA-CHACHA20-POLY1305",
        _ => "other",
    }
}

/// Zero-allocation lookup of the negotiated OpenSSL key exchange group name.
/// Resolves `SSL_get0_group_name` dynamically via `dlsym` so binaries remain
/// link-compatible with OpenSSL 3.0 hosts while running at full speed on >= 3.2/3.5.
pub fn openssl_negotiated_group(ssl: &SslRef) -> Option<&'static str> {
    #[cfg(unix)]
    {
        type FnPtr = unsafe extern "C" fn(*const libc::c_void) -> *const libc::c_char;
        static SYM: OnceLock<Option<FnPtr>> = OnceLock::new();
        let func = *SYM.get_or_init(|| unsafe {
            let ptr = libc::dlsym(libc::RTLD_DEFAULT, c"SSL_get0_group_name".as_ptr());
            if ptr.is_null() {
                None
            } else {
                Some(std::mem::transmute::<*mut libc::c_void, FnPtr>(ptr))
            }
        });
        let func = func?;
        let ssl_ptr: *const libc::c_void = std::ptr::from_ref(ssl).cast();
        let name_ptr = unsafe { func(ssl_ptr) };
        if name_ptr.is_null() {
            return None;
        }
        let raw = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
            .to_str()
            .ok()?;
        Some(normalize_kx_group_label(raw))
    }
    #[cfg(not(unix))]
    {
        let _ = ssl;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_openssl_caps() -> CryptoCapabilities {
        CryptoCapabilities {
            openssl_version: "OpenSSL 3.0.15".into(),
            openssl_x25519_mlkem768: false,
            openssl_secp256r1_mlkem768: false,
            openssl_secp384r1_mlkem1024: false,
            openssl_mlkem768: false,
            openssl_mlkem1024: false,
            openssl_multi_key_share: false,
            rustls_provider: "aws-lc-rs",
            rustls_x25519_mlkem768: true,
            rustls_secp256r1_mlkem768: true,
        }
    }

    fn full_caps() -> CryptoCapabilities {
        CryptoCapabilities {
            openssl_version: "OpenSSL 3.5.3".into(),
            openssl_x25519_mlkem768: true,
            openssl_secp256r1_mlkem768: true,
            openssl_secp384r1_mlkem1024: true,
            openssl_mlkem768: true,
            openssl_mlkem1024: true,
            openssl_multi_key_share: true,
            rustls_provider: "aws-lc-rs",
            rustls_x25519_mlkem768: true,
            rustls_secp256r1_mlkem768: true,
        }
    }

    #[test]
    fn parses_aliases_and_validates_conflicts() {
        assert_eq!(PqcMode::parse("on").unwrap(), PqcMode::Preferred);
        assert_eq!(PqcMode::parse("required").unwrap(), PqcMode::Required);
        assert_eq!(PqcMode::parse("off").unwrap(), PqcMode::Disabled);

        let parsed = TlsPolicy::parse_groups_list(
            "X25519MLKEM768:SecP256r1MLKEM768:x25519:prime256v1:P-384",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                KxGroup::X25519MLKEM768,
                KxGroup::SecP256r1MLKEM768,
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

        let h3_unsupported = TlsPolicy {
            pqc: PqcMode::Preferred,
            groups: Some(vec![KxGroup::SecP384r1MLKEM1024, KxGroup::X25519]),
            ..Default::default()
        };
        assert!(h3_unsupported.validate(false).is_ok());
        assert!(h3_unsupported.validate(true).is_err());
    }

    #[test]
    fn formats_server_client_dual_key_share_and_handles_old_openssl() {
        let caps = full_caps();
        let pref = TlsPolicy::default();
        assert_eq!(
            pref.openssl_groups(false, &caps).unwrap(),
            "X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256:P-384"
        );
        assert_eq!(
            pref.openssl_groups(true, &caps).unwrap(),
            "*X25519MLKEM768:SecP256r1MLKEM768:*X25519:P-256:P-384"
        );
        assert!(!pref.requires_tls13());

        let req = TlsPolicy {
            pqc: PqcMode::Required,
            groups: None,
            ..Default::default()
        };
        assert!(req.requires_tls13());
        assert_eq!(
            req.openssl_groups(true, &caps).unwrap(),
            "*X25519MLKEM768:SecP256r1MLKEM768"
        );

        let all_pqc_explicit = TlsPolicy {
            pqc: PqcMode::Preferred,
            groups: Some(vec![KxGroup::X25519MLKEM768]),
            ..Default::default()
        };
        assert!(all_pqc_explicit.requires_tls13());

        let old = old_openssl_caps();
        assert_eq!(
            pref.openssl_groups(true, &old).unwrap(),
            "X25519:P-256:P-384"
        );
        assert!(req.openssl_groups(false, &old).is_err());
        assert!(old.verify_require_pqc().is_err());
        assert!(caps.verify_require_pqc().is_ok());
    }

    #[test]
    fn detects_local_capabilities_and_normalizes_telemetry_labels() {
        let caps = CryptoCapabilities::detect();
        assert!(caps.rustls_pqc_ready());
        assert!(caps.rustls_secp256r1_mlkem768);
        assert_eq!(normalize_kx_group_label("prime256v1"), "secp256r1");
        assert_eq!(normalize_kx_group_label("X25519MLKEM768"), "X25519MLKEM768");
        assert_eq!(normalize_kx_group_label("weird_custom_group"), "other");
        assert!(is_pqc_group_label("X25519MLKEM768"));
        assert!(!is_pqc_group_label("X25519"));
    }
}
