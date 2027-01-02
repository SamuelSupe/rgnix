//! Standalone built-in ACME v2 (RFC 8555) certificate manager (HTTP-01, TLS-ALPN-01, DNS-01).
use crate::http_client::Client as Http;
use crate::{
    certificates::normalize_sni as nsni, controls::now_unix_secs, model::Certificate,
    script::artifact::is_forbidden_redirect_ip as bad_ip,
};
use anyhow::{Context, Result, bail, ensure};
use openssl::x509::{self, extension::SubjectAlternativeName as San};
use openssl::{
    asn1::Asn1Time, bn::*, ec::*, ecdsa::EcdsaSig, hash::MessageDigest, nid::Nid, rsa::Rsa,
};
use openssl::{pkey::*, sign::Signer, stack::Stack};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, atomic::AtomicUsize, atomic::Ordering::*};
use std::{collections::*, net::IpAddr, path::*, process::Stdio, time::*};

pub const LETS_ENCRYPT_PROD: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";
pub const HTTP01_PREFIX: &str = "/.well-known/acme-challenge/";
const MAX_BODY: usize = 256 * 1024;
const P256: Nid = Nid::X9_62_PRIME256V1;
type Cert = Arc<Certificate>;
type Key = PKey<Private>;
type Resp = (Option<String>, Option<u64>, Vec<u8>);
type H01 = (Option<Box<str>>, String);
macro_rules! run { ($($e:expr;)+) => {{ $($e?;)+ }}; }
macro_rules! fns {
    ($($(#[$a:meta])* $v:vis fn $f:ident($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => {
        $($(#[$a])* $v fn $f($($p)*) $(-> $r)? { $e })*
    };
}
macro_rules! afns {
    ($($(#[$a:meta])* $v:vis async fn $f:ident($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => {
        $($(#[$a])* $v async fn $f($($p)*) $(-> $r)? { $e })*
    };
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChallengeType {
    #[default]
    Http01,
    TlsAlpn01,
    Dns01,
}
impl ChallengeType {
    fns! {
        pub fn parse(raw: &str) -> Result<Self> => match raw.trim().to_ascii_lowercase().as_str() {
            "http-01" | "http01" => Ok(Self::Http01),
            "tls-alpn-01" | "tlsalpn01" | "alpn" => Ok(Self::TlsAlpn01),
            "dns-01" | "dns01" => Ok(Self::Dns01),
            o => bail!("unsupported ACME challenge `{o}`"),
        };
        pub fn acme_type(self) -> &'static str => ["http-01", "tls-alpn-01", "dns-01"][self as usize];
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CertKeyType {
    #[default]
    EcdsaP256,
    EcdsaP384,
    Rsa2048,
    Rsa4096,
}
impl CertKeyType {
    fns! {
        pub fn parse(raw: &str) -> Result<Self> => match raw.trim().to_ascii_lowercase().as_str() {
            "ecdsa-p256" | "p256" | "ec256" => Ok(Self::EcdsaP256),
            "ecdsa-p384" | "p384" | "ec384" => Ok(Self::EcdsaP384),
            "rsa-2048" | "rsa2048" => Ok(Self::Rsa2048),
            "rsa-4096" | "rsa4096" => Ok(Self::Rsa4096),
            o => bail!("unsupported ACME key type `{o}` (expected ecdsa-p256, ecdsa-p384, rsa-2048, or rsa-4096)"),
        };
        pub(crate) fn digest(self) -> MessageDigest => match self {
            Self::EcdsaP384 => MessageDigest::sha384(),
            Self::EcdsaP256 | Self::Rsa2048 | Self::Rsa4096 => MessageDigest::sha256(),
        };
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeConfig {
    pub directory: String,
    pub email: Option<String>,
    pub storage_dir: PathBuf,
    pub challenge: ChallengeType,
    #[serde(default)]
    pub key_type: CertKeyType,
    pub domains: BTreeSet<String>,
    pub dns_command: Option<PathBuf>,
    pub dns_webhook: Option<String>,
    pub ca_pem: Option<String>,
    pub check_interval_secs: u64,
    #[serde(default)]
    pub renew_before_secs: Option<u64>,
    #[serde(default)]
    pub poll_timeout_secs: Option<u64>,
    #[serde(default)]
    pub dns_propagation_delay_secs: Option<u64>,
    #[serde(default)]
    pub dns_command_timeout_secs: Option<u64>,
    /// RFC 8555 §7.3.4 External Account Binding Key Identifier (for enterprise/commercial ACME CAs).
    #[serde(default)]
    pub eab_kid: Option<String>,
    /// RFC 8555 §7.3.4 External Account Binding base64url-encoded HMAC key.
    #[serde(default)]
    pub eab_hmac_key: Option<String>,
    /// Optional HTTP header name used to authenticate DNS-01 webhook requests (default `Authorization`).
    #[serde(default)]
    pub dns_webhook_header: Option<String>,
    /// Optional authentication token sent in `dns_webhook_header` for DNS-01 webhooks.
    #[serde(default)]
    pub dns_webhook_token: Option<String>,
}
impl Default for AcmeConfig {
    fns! {
        fn default() -> Self => Self {
            directory: LETS_ENCRYPT_PROD.into(), email: None,
            storage_dir: std::env::var_os("RGNIX_ACME_STORAGE_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/var/lib/rgnix/acme")),
            challenge: ChallengeType::Http01, key_type: CertKeyType::EcdsaP256, domains: BTreeSet::new(),
            dns_command: None, dns_webhook: None, ca_pem: None, check_interval_secs: 3600,
            renew_before_secs: None, poll_timeout_secs: None,
            dns_propagation_delay_secs: None, dns_command_timeout_secs: None,
            eab_kid: None, eab_hmac_key: None,
            dns_webhook_header: None, dns_webhook_token: None,
        };
    }
}
impl AcmeConfig {
    fns! {
        pub fn validate(&self) -> Result<()> => {
            let em = |e: &str| !e.trim().is_empty() && e.contains('@') && e.len() <= 254 && !e.bytes().any(|c| c < 0x21 || c == 0x7f);
            let dns = self.challenge == ChallengeType::Dns01;
            run! {
                http_url(&self.directory);
                ok(!self.storage_dir.as_os_str().is_empty(), "empty storage");
                ok(self.email.as_deref().is_none_or(em), "bad email");
                self.dns_webhook.as_deref().map(http_url).transpose();
                ok(!dns || self.dns_command.is_some() || self.dns_webhook.is_some(), "dns-01 hook");
            }
            match (&self.eab_kid, &self.eab_hmac_key) {
                (Some(kid), Some(hmac)) => {
                    ensure!(
                        !kid.is_empty()
                            && kid.len() <= 256
                            && kid.bytes().all(|b| b.is_ascii_graphic()),
                        "invalid ACME EAB kid"
                    );
                    let decoded = decode_base64url_bytes(hmac)?;
                    ensure!(
                        (16..=512).contains(&decoded.len()),
                        "ACME EAB HMAC key must decode to 16..=512 bytes"
                    );
                }
                (None, None) => {}
                _ => bail!("ACME EAB requires both eab_kid and eab_hmac_key"),
            }
            if let Some(hdr) = &self.dns_webhook_header {
                http::header::HeaderName::from_bytes(hdr.as_bytes())
                    .context("invalid ACME DNS webhook header name")?;
            }
            if let Some(tok) = &self.dns_webhook_token {
                ensure!(
                    !tok.is_empty()
                        && tok.len() <= 4096
                        && !tok.bytes().any(|b| b < 0x20 || b == 0x7f),
                    "invalid ACME DNS webhook token"
                );
            }
            for d in &self.domains {
                run! { validate_acme_domain(d); ok(!d.starts_with("*.") || dns, "wildcard needs dns-01"); }
            }
            Ok(())
        };
    }
}

/// Pluggable persistence backend for ACME account keys and issued leaf certificates.
pub trait AcmeStorage: Send + Sync {
    /// Loads the persisted EC P-256 account private key PEM, or creates and persists a new one.
    fn load_or_create_account_key(&self) -> Result<Vec<u8>>;
    /// Loads a cached `(fullchain_pem, privkey_pem)` pair for `domain`, if present.
    fn load_certificate(&self, domain: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>>;
    /// Atomically persists `(fullchain_pem, privkey_pem)` for `domain`.
    fn save_certificate(
        &self,
        domain: &str,
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
    ) -> Result<()>;
}

/// Default filesystem-backed [`AcmeStorage`] storing `0o600` private keys under a directory.
#[derive(Clone, Debug)]
pub struct FileAcmeStorage(pub PathBuf);

impl AcmeStorage for FileAcmeStorage {
    fn load_or_create_account_key(&self) -> Result<Vec<u8>> {
        let p = self.0.join("account.pem");
        if p.exists() {
            return crate::controls::read_bounded(&p, 64 * 1024);
        }
        let k = generate_p256_key()?;
        let pem = k.private_key_to_pem_pkcs8()?;
        write_priv(&p, &pem)?;
        Ok(pem)
    }

    fn load_certificate(&self, domain: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let dp = self.0.join("certs").join(domain_dir_name(domain)?);
        let fullchain = dp.join("fullchain.pem");
        let privkey = dp.join("privkey.pem");
        if !fullchain.exists() || !privkey.exists() {
            return Ok(None);
        }
        let cp = crate::controls::read_bounded(&fullchain, MAX_BODY)?;
        let kp = crate::controls::read_bounded(&privkey, 64 * 1024)?;
        Ok(Some((cp, kp)))
    }

    fn save_certificate(
        &self,
        domain: &str,
        fullchain_pem: &[u8],
        privkey_pem: &[u8],
    ) -> Result<()> {
        let dp = self.0.join("certs").join(domain_dir_name(domain)?);
        write_priv(&dp.join("fullchain.pem"), fullchain_pem)?;
        write_priv(&dp.join("privkey.pem"), privkey_pem)?;
        Ok(())
    }
}

pub(crate) fn decode_base64url_bytes(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    ensure!(!s.is_empty(), "empty base64url input");
    let (mut out, mut buf, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0u8);
    for b in s.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => bail!("invalid base64url byte"),
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

pub(crate) fn build_eab_jws(
    eab_kid: &str,
    eab_hmac_key: &str,
    new_account_url: &str,
    account_key: &Key,
) -> Result<Value> {
    let raw_key = decode_base64url_bytes(eab_hmac_key)?;
    let hmac_pkey = PKey::hmac(&raw_key)?;
    let protected = json!({
        "alg": "HS256",
        "kid": eab_kid,
        "url": new_account_url,
    });
    let payload_jwk = jwk_p256(account_key)?;
    let pb = base64url(&serde_json::to_vec(&protected)?);
    let db = base64url(payload_jwk.as_bytes());
    let mut signer = Signer::new(MessageDigest::sha256(), &hmac_pkey)?;
    signer.update(format!("{pb}.{db}").as_bytes())?;
    let sig = base64url(&signer.sign_to_vec()?);
    Ok(json!({
        "protected": pb,
        "payload": db,
        "signature": sig,
    }))
}

fn acme_allowed_hosts() -> &'static [String] {
    static HOSTS: OnceLock<Vec<String>> = OnceLock::new();
    HOSTS.get_or_init(|| {
        std::env::var("RGNIX_ACME_ALLOW_HOSTS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    })
}

fn acme_allowed_cidrs() -> &'static [ipnet::IpNet] {
    static CIDRS: OnceLock<Vec<ipnet::IpNet>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        std::env::var("RGNIX_ACME_ALLOW_CIDRS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .filter_map(|s| s.trim().parse::<ipnet::IpNet>().ok())
                    .collect()
            })
            .unwrap_or_default()
    })
}

fn host_matches_acme_allowlist(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    acme_allowed_hosts().iter().any(|pat| {
        if let Some(suffix) = pat.strip_prefix("*.") {
            h.ends_with(suffix)
                && h.len() > suffix.len()
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
        } else {
            h == *pat
        }
    })
}

fn ip_allowed_by_acme_allowlist(ip: IpAddr) -> bool {
    if is_imds_or_link_local(ip) {
        return false;
    }
    let canon = crate::identity::canonical_ip(ip);
    acme_allowed_cidrs().iter().any(|net| net.contains(&canon))
}

fn acme_renew_before_env() -> Option<u64> {
    static SECS: OnceLock<Option<u64>> = OnceLock::new();
    *SECS.get_or_init(|| {
        crate::runtime::env_parse_opt_clamped::<u64>(
            "RGNIX_ACME_RENEW_BEFORE_SECS",
            60,
            180 * 86_400,
        )
    })
}
fns! {
    fn ok(c: bool, m: &'static str) -> Result<()> => c.then_some(()).context(m);
    pub(crate) fn validate_acme_domain(d: &str) -> Result<()> => { let b = d.strip_prefix("*.").unwrap_or(d); ok(d.is_ascii() && b.contains('.') && crate::cors::is_dns_host(b), "bad domain") };
    pub(crate) fn validate_acme_token(t: &str) -> Result<()> => ok((1..=256).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "bad token");
    pub(crate) fn domain_dir_name(d: &str) -> Result<String> => { validate_acme_domain(d)?; let l = d.to_ascii_lowercase(); Ok(l.strip_prefix("*.").map_or_else(|| l.clone(), |r| format!("_wildcard_.{r}"))) };
    fn http_url(raw: &str) -> Result<url::Url> => { let u = url::Url::parse(raw)?; let cl = u.username().is_empty() && u.password().is_none() && u.fragment().is_none(); ok(matches!(u.scheme(), "https" | "http") && u.host().is_some() && cl, "bad URL")?; Ok(u) };
    pub(crate) fn base64url(d: &[u8]) -> String => openssl::base64::encode_block(d).trim_end_matches('=').replace('+', "-").replace('/', "_");
    pub(crate) fn generate_p256_key() -> Result<Key> => { let g = EcGroup::from_curve_name(P256)?; Ok(PKey::from_ec_key(EcKey::generate(&g)?)?) };
    pub(crate) fn generate_cert_key(kt: CertKeyType) -> Result<Key> => match kt {
        CertKeyType::EcdsaP256 => generate_p256_key(),
        CertKeyType::EcdsaP384 => { let g = EcGroup::from_curve_name(Nid::SECP384R1)?; Ok(PKey::from_ec_key(EcKey::generate(&g)?)?) }
        CertKeyType::Rsa2048 => Ok(PKey::from_rsa(Rsa::generate(2048)?)?),
        CertKeyType::Rsa4096 => Ok(PKey::from_rsa(Rsa::generate(4096)?)?),
    };
    pub(crate) fn key_authorization(tok: &str, k: &Key) -> Result<String> => { validate_acme_token(tok)?; Ok(format!("{tok}.{}", base64url(&Sha256::digest(jwk_p256(k)?.as_bytes())))) };
    pub(crate) fn dns01_txt_value(ka: &str) -> String => base64url(&Sha256::digest(ka.as_bytes()));
    fn cn(d: &str) -> Result<x509::X509Name> => {
        let mut n = x509::X509NameBuilder::new()?;
        // RFC 5280 ub-common-name is 64 chars; omit CN for longer domains and rely on DNS SAN.
        if d.len() <= 64 {
            n.append_entry_by_text("CN", d)?;
        }
        Ok(n.build())
    };
    pub(crate) fn build_tls_alpn01_certificate(d: &str, ka: &str) -> Result<Cert> => self_signed(d, 3600, Some(Sha256::digest(ka.as_bytes()).into()), CertKeyType::EcdsaP256);
    pub fn build_bootstrap_certificate(d: &str) -> Result<Cert> => self_signed(d, 86_400, None, CertKeyType::EcdsaP256);
    pub fn build_bootstrap_certificate_with_key_type(d: &str, kt: CertKeyType) -> Result<Cert> => self_signed(d, 86_400, None, kt);
    pub(crate) fn cert_needs_renewal_at_with_window(nb: i64, na: i64, now: i64, renew_before: Option<u64>) -> bool => {
        let l = na.saturating_sub(nb);
        let explicit = renew_before.or_else(acme_renew_before_env);
        let target = explicit.unwrap_or(30 * 86_400) as i64;
        // Default 30-day target caps at 1/3 lifetime for short-lived certs; explicit operator
        // `renew_before` overrides are respected up to 2/3 of certificate lifetime.
        let cap = if explicit.is_some() { (l * 2) / 3 } else { l / 3 };
        l <= 0 || now < nb || now >= na || na.saturating_sub(now) < target.min(cap).max(60.min(l / 2))
    };
    pub(crate) fn validate_acme_url(dir: &url::Url, target: &str) -> Result<url::Url> => {
        let u = http_url(target)?;
        ok(dir.scheme() != "https" || u.scheme() == "https", "downgrade")?;
        let same = u.host_str().zip(dir.host_str()).is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)) && u.port_or_known_default() == dir.port_or_known_default();
        let bad = !same && match u.host() {
            Some(url::Host::Ipv4(v)) => bad_ip(v.into()) && !ip_allowed_by_acme_allowlist(v.into()),
            Some(url::Host::Ipv6(v)) => bad_ip(v.into()) && !ip_allowed_by_acme_allowlist(v.into()),
            Some(url::Host::Domain(d)) => {
                let l = d.trim_end_matches('.').to_ascii_lowercase();
                let is_metadata = ["metadata", "metadata.goog", "metadata.google.internal", "instance-data"].contains(&l.as_str());
                if is_metadata {
                    true
                } else if host_matches_acme_allowlist(&l) {
                    false
                } else {
                    l == "localhost"
                        || l.ends_with(".localhost")
                        || l.ends_with(".internal")
                        || l.parse::<IpAddr>().is_ok_and(|ip| bad_ip(ip) && !ip_allowed_by_acme_allowlist(ip))
                }
            }
            None => true,
        };
        ok(!bad, "ACME SSRF blocked")?;
        Ok(u)
    };
    fn jwk_p256(key: &Key) -> Result<String> => {
        let ec = key.ec_key().context("need EC P-256")?;
        run! { ok(ec.group().curve_name() == Some(P256), "not P-256"); ec.check_key().context("invalid P-256 key"); }
        let (mut c, mut x, mut y) = (BigNumContext::new()?, BigNum::new()?, BigNum::new()?);
        ec.public_key().affine_coordinates_gfp(ec.group(), &mut x, &mut y, &mut c)?;
        Ok(format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, base64url(&x.to_vec_padded(32)?), base64url(&y.to_vec_padded(32)?)))
    };
    pub(crate) fn ecdsa_der_to_jws_rs(der: &[u8]) -> Result<[u8; 64]> => {
        let (s, ck, mut out) = (EcdsaSig::from_der(der)?, |c: &BigNumRef| !c.is_negative() && c.num_bits() > 0 && c.num_bytes() <= 32, [0u8; 64]);
        ok(ck(s.r()) && ck(s.s()), "bad ES256 sig")?;
        out[..32].copy_from_slice(&s.r().to_vec_padded(32)?);
        out[32..].copy_from_slice(&s.s().to_vec_padded(32)?);
        Ok(out)
    };
    fn self_signed(d: &str, ttl: i64, dig: Option<[u8; 32]>, kt: CertKeyType) -> Result<Cert> => {
        validate_acme_domain(d)?;
        let (k, mut b, nm, t, mut sr) = (generate_cert_key(kt)?, x509::X509Builder::new()?, cn(d)?, now_unix_secs(), rand::random::<[u8; 16]>());
        (sr[0], sr[15]) = (sr[0] & 0x7f, sr[15] | 1);
        let (ser, nb, na) = (BigNum::from_slice(&sr)?.to_asn1_integer()?, Asn1Time::from_unix(t - 60)?, Asn1Time::from_unix(t + ttl)?);
        let san = San::new().dns(d).build(&b.x509v3_context(None, None))?;
        run! { b.set_version(2); b.set_serial_number(&ser); b.set_subject_name(&nm); b.set_issuer_name(&nm); b.set_pubkey(&k); b.set_not_before(&nb); b.set_not_after(&na); b.append_extension(san); }
        if let Some(dg) = dig {
            let (ctx, v) = (b.x509v3_context(None, None), format!("critical,DER:0420{}", dg.iter().map(|x| format!("{x:02X}")).collect::<String>()));
            #[allow(deprecated)]
            b.append_extension(x509::X509Extension::new(None, Some(&ctx), "1.3.6.1.5.5.7.1.31", &v)?)?;
        }
        b.sign(&k, kt.digest())?;
        Ok(Arc::new(Certificate::parse(&b.build().to_pem()?, &k.private_key_to_pem_pkcs8()?)?))
    };
    fn write_priv(path: &Path, bytes: &[u8]) -> Result<()> => {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
            #[cfg(unix)]
            let _ = std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o700));
        }
        crate::controls::write_atomic(path, bytes, Some(0o600), true)
    };
    pub fn load_or_create_account_key(dir: &Path) -> Result<Key> => {
        let p = dir.join("account.pem");
        if p.exists() { let k = PKey::private_key_from_pem(&crate::controls::read_bounded(&p, 64 * 1024)?)?; return jwk_p256(&k).map(|_| k); }
        let k = generate_p256_key()?;
        write_priv(&p, &k.private_key_to_pem_pkcs8()?)?;
        Ok(k)
    };
    pub fn load_cached_certificate(dir: &Path, d: &str) -> Option<Cert> => {
        let dp = dir.join("certs").join(domain_dir_name(d).ok()?);
        let (cp, kp) = (crate::controls::read_bounded(&dp.join("fullchain.pem"), MAX_BODY).ok()?, crate::controls::read_bounded(&dp.join("privkey.pem"), 64 * 1024).ok()?);
        Certificate::parse(&cp, &kp).ok().filter(|c| c.matches_name(d)).map(Arc::new)
    };
}
#[repr(align(128))]
struct FastMap<V>(AtomicUsize, RwLock<HashMap<String, V>>);
impl<V> Default for FastMap<V> {
    fns! { fn default() -> Self => Self(0.into(), RwLock::default()); }
}
impl<V> FastMap<V> {
    fns! {
        #[inline] fn rd(&self) -> Option<RwLockReadGuard<'_, HashMap<String, V>>> => (self.0.load(Acquire) != 0).then(|| self.1.read().unwrap_or_else(|e| e.into_inner()));
        fn set(&self, k: String, v: Option<V>) => { let mut m = self.1.write().unwrap_or_else(|e| e.into_inner()); let _ = match v { Some(x) => m.insert(k, x), None => m.remove(&k) }; self.0.store(m.len(), Release); };
    }
}
/// Runtime ACME store with lock-serialized `AtomicUsize` fast-skip counters.
#[derive(Default)]
pub struct AcmeState(
    FastMap<H01>,
    FastMap<Cert>,
    FastMap<Cert>,
    AtomicUsize,
    std::sync::atomic::AtomicBool,
);
impl AcmeState {
    fns! {
        pub fn new() -> Arc<Self> => Arc::new(Self::default());
        pub(crate) fn set_uses_tls_alpn01(&self, enabled: bool) => self.4.store(enabled, Release);
        pub fn uses_tls_alpn01(&self) -> bool => self.4.load(Acquire);
        pub(crate) fn record_retry_after(&self, secs: u64) => {
            let clamped = secs.min(86_400) as usize;
            let _ = self.3.fetch_max(clamped, Release);
        };
        pub(crate) fn take_retry_after_secs(&self) -> u64 => self.3.swap(0, Acquire) as u64;
        pub fn has_active_http01(&self) -> bool => self.0.0.load(Acquire) != 0;
        pub fn has_active_alpn01(&self) -> bool => self.1.0.load(Acquire) != 0;
        pub fn set_http01(&self, tok: String, ka: String) => self.set_http01_for_domain(tok, None, ka);
        pub fn set_http01_for_domain(&self, tok: String, dom: Option<&str>, ka: String) => { let d = dom.map(|x| nsni(x).into()); let _ = validate_acme_token(&tok).map(|()| self.0.set(tok, Some((d, ka)))); };
        pub fn clear_http01(&self, tok: &str) => self.0.set(tok.into(), None);
        #[inline] pub fn lookup_http01(&self, tok: &str) -> Option<String> => self.lookup_http01_for_host(tok, None);
        #[inline] pub fn lookup_http01_for_host(&self, tok: &str, host: Option<&str>) -> Option<String> => { let (m, _) = (self.0.rd()?, validate_acme_token(tok).ok()?); let (dom, ka) = m.get(tok)?; (!dom.as_deref().zip(host).is_some_and(|(e, g)| nsni(g) != e)).then(|| ka.clone()) };
        pub fn set_tls_alpn01(&self, d: &str, c: Cert) => self.1.set(nsni(d).into(), Some(c));
        pub fn clear_tls_alpn01(&self, d: &str) => self.1.set(nsni(d).into(), None);
        #[inline] pub fn lookup_tls_alpn01(&self, sni: &str) -> Option<Cert> => self.1.rd()?.get(nsni(sni).as_ref()).cloned();
        pub fn set_issued(&self, d: &str, c: Cert) => self.2.set(nsni(d).into(), Some(c));
        pub fn lookup_issued(&self, sni: &str) -> Option<Cert> => { let (m, k) = (self.2.rd()?, nsni(sni)); let wc = || k.split_once('.').filter(|(l, _)| !l.is_empty()).and_then(|(_, s)| m.get(&format!("*.{s}"))); m.get(k.as_ref()).or_else(wc).cloned() };
        pub fn list_issued_domains(&self) -> Vec<String> => self.2.rd().map_or(Vec::new(), |m| m.keys().cloned().collect());
        pub(crate) fn hydrate_hosts(&self, hosts: &mut [crate::model::TlsHost]) -> bool => {
            let mut ch = false;
            for h in hosts {
                let valid = |c: &Cert| c.valid_time().is_ok() && c.matches_name(&h.name) && h.certificate.as_ref().is_none_or(|o| !Arc::ptr_eq(o, c));
                if let Some(c) = self.lookup_issued(&h.name).filter(valid) { (h.certificate, ch) = (Some(c), true); }
            }
            ch
        };
    }
}
pub struct AcmeClient(
    AcmeConfig,
    url::Url,
    Http,
    Key,
    Arc<AcmeState>,
    Arc<dyn AcmeStorage>,
);
afns! {
    async fn read_body(mut r: crate::http_client::Response) -> Result<Vec<u8>> => {
        ok(r.content_length().is_none_or(|n| n <= MAX_BODY as u64), "ACME body > max")?;
        let mut out = Vec::new();
        while let Some(c) = r.chunk().await? { ok(out.len().saturating_add(c.len()) <= MAX_BODY, "body")?; out.extend_from_slice(&c); }
        Ok(out)
    };
}
fn parse_retry_after_secs(raw: Option<&str>) -> Option<u64> {
    let s = raw?.trim();
    if let Ok(secs) = s.parse::<u64>() {
        return Some(secs);
    }
    httpdate::parse_http_date(s).ok().map(|t| {
        t.duration_since(std::time::SystemTime::now())
            .unwrap_or_default()
            .as_secs()
    })
}

fn acme_max_retry_after_secs() -> u64 {
    static VAL: OnceLock<u64> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_MAX_RETRY_AFTER_SECS", 60u64, 5, 3600)
    })
}

fn acme_http_connect_timeout() -> Duration {
    static VAL: OnceLock<Duration> = OnceLock::new();
    *VAL.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_ACME_HTTP_CONNECT_TIMEOUT_SECS",
            10u64,
            1,
            120,
        ))
    })
}

fn acme_http_timeout() -> Duration {
    static VAL: OnceLock<Duration> = OnceLock::new();
    *VAL.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_ACME_HTTP_TIMEOUT_SECS",
            30u64,
            2,
            300,
        ))
    })
}

fn acme_no_proxy() -> bool {
    static VAL: OnceLock<bool> = OnceLock::new();
    *VAL.get_or_init(|| {
        std::env::var("RGNIX_ACME_NO_PROXY")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"))
    })
}

fn acme_max_bad_nonce_retries() -> u32 {
    static VAL: OnceLock<u32> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_MAX_BAD_NONCE_RETRIES", 2u32, 1, 5)
    })
}

fn acme_poll_timeout_env() -> u64 {
    static VAL: OnceLock<u64> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_POLL_TIMEOUT_SECS", 60u64, 5, 1800)
    })
}

fn acme_dns_cmd_timeout_env() -> u64 {
    static VAL: OnceLock<u64> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_DNS_COMMAND_TIMEOUT_SECS", 30u64, 5, 600)
    })
}

fn acme_dns_webhook_timeout_secs() -> u64 {
    static VAL: OnceLock<u64> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_DNS_WEBHOOK_TIMEOUT_SECS", 10u64, 1, 120)
    })
}

fn acme_dns_webhook_retries() -> u32 {
    static VAL: OnceLock<u32> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_DNS_WEBHOOK_RETRIES", 2u32, 1, 5)
    })
}

fn acme_dns_prop_delay_env() -> u64 {
    static VAL: OnceLock<u64> = OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_ACME_DNS_PROPAGATION_DELAY_SECS", 0u64, 0, 600)
    })
}

fn is_imds_or_link_local(ip: IpAddr) -> bool {
    match crate::identity::canonical_ip(ip) {
        IpAddr::V4(v) => {
            v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
                || v.octets() == [100, 100, 100, 200]
                || v.octets()[0] == 0
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xffc0) == 0xfe80
                || v == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn build_acme_http_client(
    ca_pem: Option<&str>,
    pin: Option<(&str, &[std::net::SocketAddr])>,
) -> Result<Http> {
    crate::tls_policy::init_crypto_provider();
    let mut b = Http::builder()
        .user_agent(concat!("rgnix/", env!("CARGO_PKG_VERSION")))
        .redirect(crate::http_client::redirect::Policy::none())
        .connect_timeout(acme_http_connect_timeout())
        .timeout(acme_http_timeout());
    if acme_no_proxy() {
        b = b.no_proxy();
    }
    if let Some(ca) = ca_pem {
        for cert in crate::http_client::Certificate::from_pem_bundle(ca.as_bytes())? {
            b = b.add_root_certificate(cert);
        }
    }
    if let Some((host, addrs)) = pin {
        b = b.resolve_to_addrs(host, addrs);
    }
    Ok(b.build()?)
}

impl AcmeClient {
    async fn client_for_url(&self, raw: &str, block_private: bool) -> Result<Http> {
        let u = http_url(raw)?;
        let same = u
            .host_str()
            .zip(self.1.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
            && u.port_or_known_default() == self.1.port_or_known_default();
        if same && block_private {
            return Ok(self.2.clone());
        }
        let check_ip = |ip: IpAddr| {
            if is_imds_or_link_local(ip) {
                true
            } else if block_private {
                bad_ip(ip) && !ip_allowed_by_acme_allowlist(ip)
            } else {
                false
            }
        };
        let port = u.port_or_known_default().context("ACME URL missing port")?;
        match u.host() {
            Some(url::Host::Ipv4(v)) => {
                ensure!(!check_ip(v.into()), "ACME SSRF blocked");
                Ok(self.2.clone())
            }
            Some(url::Host::Ipv6(v)) => {
                ensure!(!check_ip(v.into()), "ACME SSRF blocked");
                Ok(self.2.clone())
            }
            Some(url::Host::Domain(host)) => {
                let l = host.trim_end_matches('.').to_ascii_lowercase();
                let allowlisted_host = host_matches_acme_allowlist(&l);
                ensure!(
                    ![
                        "metadata",
                        "metadata.goog",
                        "metadata.google.internal",
                        "instance-data"
                    ]
                    .contains(&l.as_str()),
                    "ACME SSRF blocked"
                );
                if block_private && !allowlisted_host {
                    ensure!(
                        l != "localhost" && !l.ends_with(".localhost") && !l.ends_with(".internal"),
                        "ACME SSRF blocked"
                    );
                }
                let addrs: Vec<std::net::SocketAddr> =
                    tokio::net::lookup_host((host, port)).await?.collect();
                ensure!(!addrs.is_empty(), "ACME host resolved to no addresses");
                ensure!(
                    addrs.iter().all(|a| {
                        let ip = a.ip();
                        if allowlisted_host {
                            !is_imds_or_link_local(ip)
                        } else {
                            !check_ip(ip)
                        }
                    }),
                    "ACME SSRF blocked: resolved to forbidden IP"
                );
                build_acme_http_client(self.0.ca_pem.as_deref(), Some((host, &addrs)))
            }
            None => bail!("ACME URL missing host"),
        }
    }
}

struct Sess<'a>(&'a AcmeClient, String, Option<String>, String);
impl Sess<'_> {
    fns! { fn u(&self, v: &Value, k: &str) -> Result<String> => self.0.url(v[k].as_str().context("acme json")?); }
    afns! {
        async fn req(&mut self, u: &str, p: Option<&Value>) -> Result<Resp> => {
            let (hdr, safe) = (|r: &crate::http_client::Response, k| r.headers().get(k)?.to_str().ok().map(str::to_owned), self.0.url(u)?);
            let http = self.0.client_for_url(&safe, true).await?;
            let max_nonce_retries = acme_max_bad_nonce_retries();
            for i in 0..max_nonce_retries {
                if self.3.is_empty() {
                    let nonce_http = self.0.client_for_url(&self.1, true).await?;
                    self.3 = hdr(&nonce_http.head(&self.1).send().await?, "replay-nonce").context("nonce")?;
                }
                ok(self.3.len() <= 512, "bad nonce")?;
                let mut prot = json!({"alg": "ES256", "nonce": &self.3, "url": &safe});
                match &self.2 { Some(kid) => prot["kid"] = json!(kid), None => prot["jwk"] = serde_json::from_str(&jwk_p256(&self.0.3)?)? }
                let (pb, db) = (base64url(&serde_json::to_vec(&prot)?), p.map(|v| serde_json::to_vec(v).map(|b| base64url(&b))).transpose()?.unwrap_or_default());
                let mut sg = Signer::new(MessageDigest::sha256(), &self.0.3)?;
                sg.update(format!("{pb}.{db}").as_bytes())?;
                let j = json!({"protected": pb, "payload": db, "signature": base64url(&ecdsa_der_to_jws_rs(&sg.sign_to_vec()?)?)});
                let r = http.post(&safe).header("content-type", "application/jose+json").body(serde_json::to_vec(&j)?).send().await?;
                self.3 = hdr(&r, "replay-nonce").unwrap_or_default();
                let (st, loc, ra, body) = (r.status(), hdr(&r, "location"), parse_retry_after_secs(hdr(&r, "retry-after").as_deref()), read_body(r).await?);
                if st.as_u16() == 400 && i + 1 < max_nonce_retries && String::from_utf8_lossy(&body).contains("badNonce") { continue; }
                if matches!(st.as_u16(), 429 | 503)
                    && let Some(secs) = ra
                {
                    self.0.4.record_retry_after(secs);
                    bail!("ACME HTTP {st} (retry_after={secs}s): {}", String::from_utf8_lossy(&body[..body.len().min(256)]));
                }
                ensure!(st.is_success(), "ACME HTTP {st}: {}", String::from_utf8_lossy(&body[..body.len().min(256)]));
                return Ok((loc, ra, body));
            }
            bail!("ACME badNonce")
        };
        async fn json(&mut self, u: &str, p: Option<&Value>) -> Result<(Option<String>, Value)> => { let (l, _, b) = self.req(u, p).await?; Ok((l, serde_json::from_slice(&b)?)) };
        async fn poll(&mut self, u: &str, pred: impl Fn(&Value) -> bool) -> Result<Value> => {
            let poll_secs = self.0.0.poll_timeout_secs.unwrap_or_else(acme_poll_timeout_env);
            let max_ra_ms = acme_max_retry_after_secs().saturating_mul(1000);
            let (dl, mut ms) = (Instant::now() + Duration::from_secs(poll_secs), 100u64);
            loop {
                let (_, ra, b) = self.req(u, None).await?;
                let v: Value = serde_json::from_slice(&b)?;
                ensure!(v["status"] != "invalid", "ACME invalid: {}", v);
                if pred(&v) { return Ok(v); }
                ok(Instant::now() < dl, "ACME timeout")?;
                let w = ra.map_or(ms, |s| s.saturating_mul(1000).clamp(100, max_ra_ms));
                tokio::time::sleep(Duration::from_millis(w).min(dl.saturating_duration_since(Instant::now()))).await;
                ms = (ms * 2).min(5_000);
            }
        };
    }
}
impl AcmeClient {
    fns! {
        fn url(&self, t: &str) -> Result<String> => Ok(validate_acme_url(&self.1, t)?.into());
        pub fn new(config: AcmeConfig, state: Arc<AcmeState>) -> Result<Self> => {
            let storage = Arc::new(FileAcmeStorage(config.storage_dir.clone()));
            Self::new_with_storage(config, state, storage)
        };
        pub fn new_with_storage(config: AcmeConfig, state: Arc<AcmeState>, storage: Arc<dyn AcmeStorage>) -> Result<Self> => {
            config.validate()?;
            if config.challenge == ChallengeType::TlsAlpn01 {
                state.set_uses_tls_alpn01(true);
            }
            let dir = url::Url::parse(&config.directory)?;
            let client = build_acme_http_client(config.ca_pem.as_deref(), None)?;
            let key_pem = storage.load_or_create_account_key()?;
            let key = PKey::private_key_from_pem(&key_pem)?;
            jwk_p256(&key)?;
            Ok(Self(config, dir, client, key, state, storage))
        };
        fn load_cached(&self, d: &str) -> Option<Cert> => {
            let (cp, kp) = self.5.load_certificate(d).ok()??;
            Certificate::parse(&cp, &kp).ok().filter(|c| c.matches_name(d)).map(Arc::new)
        };
    }
    afns! {
        pub(crate) async fn dns_hook(&self, action: &str, d: &str, txt: &str) -> Result<()> => {
            run! { ok(matches!(action, "present" | "cleanup"), "bad action"); validate_acme_domain(d); validate_acme_token(txt); }
            let (rec, sec) = (format!("_acme-challenge.{}", d.trim_start_matches("*.")), Duration::from_secs);
            if let Some(cmd) = &self.0.dns_command {
                let cmd_secs = self.0.dns_command_timeout_secs.unwrap_or_else(acme_dns_cmd_timeout_env);
                let (mut c, n) = (tokio::process::Command::new(cmd), Stdio::null);
                // Strip internal rgnix control/secret env vars before invoking external DNS-01 hooks.
                for (k, _) in std::env::vars_os() {
                    if k.to_string_lossy().starts_with("RGNIX_") {
                        c.env_remove(k);
                    }
                }
                c.args([action, "--", d, txt]).kill_on_drop(true).stdin(n()).stdout(n()).stderr(Stdio::piped());
                c.envs([("RGNIX_ACME_ACTION", action), ("RGNIX_ACME_DOMAIN", d), ("RGNIX_ACME_RECORD_NAME", &rec), ("RGNIX_ACME_VALUE", txt)]);
                let out = tokio::time::timeout(sec(cmd_secs), c.output()).await??;
                if !out.status.success() {
                    let stderr_snip = String::from_utf8_lossy(&out.stderr[..out.stderr.len().min(512)]);
                    let trimmed = stderr_snip.trim();
                    if trimmed.is_empty() {
                        bail!("DNS hook failed with status {}", out.status);
                    }
                    bail!("DNS hook failed ({}): {trimmed}", out.status);
                }
            }
            if let Some(wh) = &self.0.dns_webhook {
                let wh_secs = acme_dns_webhook_timeout_secs();
                let wh_retries = acme_dns_webhook_retries();
                let wh_client = self.client_for_url(wh, false).await?;
                let body = serde_json::to_vec(&json!({"action": action, "domain": d, "record_name": rec, "value": txt}))?;
                for i in 0..wh_retries {
                    let mut req = wh_client
                        .post(wh)
                        .timeout(sec(wh_secs))
                        .header("content-type", "application/json")
                        .body(body.clone());
                    if let Some(token) = &self.0.dns_webhook_token {
                        let hdr = self.0.dns_webhook_header.as_deref().unwrap_or("authorization");
                        let val = if hdr.eq_ignore_ascii_case("authorization") && !token.contains(' ') {
                            format!("Bearer {token}")
                        } else {
                            token.clone()
                        };
                        req = req.header(hdr, val);
                    }
                    match req.send().await {
                        Ok(r) if r.status().is_success() => return Ok(()),
                        Ok(r) if i + 1 < wh_retries && r.status().is_server_error() => {}
                        Ok(r) => bail!("DNS webhook HTTP {}", r.status().as_u16()),
                        Err(e) if i + 1 < wh_retries && (e.is_timeout() || e.is_connect()) => {}
                        Err(e) => bail!("DNS webhook request failed: {}", e.without_url()),
                    }
                    tokio::time::sleep(Duration::from_millis(200u64 << i.min(4))).await;
                }
            }
            Ok(())
        };
        pub async fn obtain_certificate(&self, d: &str) -> Result<Cert> => {
            use ChallengeType::*;
            validate_acme_domain(d)?;
            let ((cfg, st), dr) = ((&self.0, &self.4), self.2.get(&self.0.directory).send().await?);
            ensure!(dr.status().is_success(), "ACME directory HTTP {}", dr.status().as_u16());
            let dir: Value = serde_json::from_slice(&read_body(dr).await?)?;
            let mut s = Sess(self, self.url(dir["newNonce"].as_str().context("newNonce")?)?, None, String::new());
            let new_acct_url = s.u(&dir, "newAccount")?;
            let mut acct = json!({"termsOfServiceAgreed": true});
            if let Some(e) = &cfg.email { acct["contact"] = json!([format!("mailto:{e}")]); }
            if let (Some(kid), Some(hmac)) = (&cfg.eab_kid, &cfg.eab_hmac_key) {
                acct["externalAccountBinding"] = build_eab_jws(kid, hmac, &new_acct_url, &self.3)?;
            }
            let (loc, _) = s.json(&new_acct_url, Some(&acct)).await?;
            s.2 = Some(self.url(&loc.context("Location")?)?);
            let (ou, ord) = s.json(&s.u(&dir, "newOrder")?, Some(&json!({"identifiers": [{"type": "dns", "value": d}]}))).await?;
            let (fin_u, kind, azs) = (s.u(&ord, "finalize")?, cfg.challenge, ord["authorizations"].as_array().context("authzs")?);
            ok(!azs.is_empty() && azs.len() <= 32, "bad authzs")?;
            for av in azs {
                let au = self.url(av.as_str().context("authz")?)?;
                let (_, az) = s.json(&au, None).await?;
                if az["status"] == "valid" { continue; }
                let ch = az["challenges"].as_array().context("challenges")?.iter().find(|c| c["type"] == kind.acme_type()).context("ch")?;
                let (tok, cu) = (ch["token"].as_str().context("token")?, s.u(ch, "url")?);
                let ka = key_authorization(tok, &self.3)?;
                let txt = (kind == Dns01).then(|| dns01_txt_value(&ka));
                let t = txt.as_deref().unwrap_or("");
                match kind {
                    Http01 => st.set_http01_for_domain(tok.into(), Some(d), ka),
                    TlsAlpn01 => st.set_tls_alpn01(d, build_tls_alpn01_certificate(d, &ka)?),
                    Dns01 => {
                        self.dns_hook("present", d, t).await?;
                        let delay_secs = cfg.dns_propagation_delay_secs.unwrap_or_else(acme_dns_prop_delay_env);
                        if delay_secs > 0 {
                            tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                        }
                    }
                }
                let r = async { s.json(&cu, Some(&json!({}))).await?; s.poll(&au, |v| v["status"] == "valid").await }.await;
                match kind {
                    Http01 => st.clear_http01(tok),
                    TlsAlpn01 => st.clear_tls_alpn01(d),
                    Dns01 => if let Err(e) = self.dns_hook("cleanup", d, t).await { log::warn!("ACME DNS cleanup {d}: {e:#}"); },
                }
                r?;
            }
            let (dk, nm, mut req, mut ex) = (generate_cert_key(cfg.key_type)?, cn(d)?, x509::X509ReqBuilder::new()?, Stack::new()?);
            let san = San::new().dns(d).build(&req.x509v3_context(None))?;
            run! { req.set_subject_name(&nm); req.set_pubkey(&dk); ex.push(san); req.add_extensions(&ex); req.sign(&dk, cfg.key_type.digest()); }
            let (_, mut fin) = s.json(&fin_u, Some(&json!({"csr": base64url(&req.build().to_der()?)}))).await?;
            if let Some(u) = ou.filter(|_| fin["certificate"].as_str().is_none()) { fin = s.poll(&u, |v| v["certificate"].as_str().is_some()).await?; }
            let (cp, kp) = (s.req(&s.u(&fin, "certificate")?, None).await?.2, dk.private_key_to_pem_pkcs8()?);
            let cert = Arc::new(Certificate::parse(&cp, &kp)?);
            run! { cert.valid_time(); cert.validate_name(d); self.5.save_certificate(d, &cp, &kp); }
            st.set_issued(d, cert.clone());
            Ok(cert)
        };
        pub async fn sync_domain(&self, d: &str) -> Result<bool> => {
            let ts = |t: &openssl::asn1::Asn1TimeRef| Asn1Time::from_unix(0).and_then(|e| e.diff(t)).ok().map(|d| i64::from(d.days) * 86_400 + i64::from(d.secs));
            let fresh = |c: &Cert| c.valid_time().is_ok() && ts(c.leaf.not_before()).zip(ts(c.leaf.not_after())).is_some_and(|(a, b)| !cert_needs_renewal_at_with_window(a, b, now_unix_secs(), self.0.renew_before_secs));
            match self.load_cached(d).filter(fresh) {
                Some(c) => {
                    self.4.set_issued(d, c);
                    Ok(false)
                }
                None => {
                    self.obtain_certificate(d).await?;
                    Ok(true)
                }
            }
        };
        pub async fn sync_all(&self) -> Vec<(String, Result<Cert>)> => {
            let ts = |t: &openssl::asn1::Asn1TimeRef| Asn1Time::from_unix(0).and_then(|e| e.diff(t)).ok().map(|d| i64::from(d.days) * 86_400 + i64::from(d.secs));
            let fresh = |c: &Cert| c.valid_time().is_ok() && ts(c.leaf.not_before()).zip(ts(c.leaf.not_after())).is_some_and(|(a, b)| !cert_needs_renewal_at_with_window(a, b, now_unix_secs(), self.0.renew_before_secs));
            let mut out = Vec::new();
            for d in &self.0.domains {
                match self.load_cached(d).filter(fresh) {
                    Some(c) => self.4.set_issued(d, c),
                    None => out.push((d.clone(), self.obtain_certificate(d).await)),
                }
            }
            out
        };
    }
}
pub(crate) struct AcmeService {
    pub shared: Arc<crate::runtime::Shared>,
    pub config: AcmeConfig,
    pub storage: Option<Arc<dyn AcmeStorage>>,
}
#[cfg(test)]
pub(crate) fn cert_needs_renewal_at(nb: i64, na: i64, now: i64) -> bool {
    cert_needs_renewal_at_with_window(nb, na, now, None)
}

#[async_trait::async_trait]
impl crate::runtime::BackgroundService for AcmeService {
    async fn start(&self, mut shutdown: crate::runtime::ShutdownWatch) {
        let Some(st) = self.shared.acme.clone() else {
            return;
        };
        let cli = match &self.storage {
            Some(storage) => {
                AcmeClient::new_with_storage(self.config.clone(), st.clone(), storage.clone())
            }
            None => AcmeClient::new(self.config.clone(), st.clone()),
        };
        let cli = match cli {
            Ok(c) => c,
            Err(e) => return log::error!("ACME init: {e:#}"),
        };
        let dur = Duration::from_secs(self.config.check_interval_secs.max(30));
        let mut fail_backoff = Duration::from_secs(5);
        // Yield briefly on startup so HTTP/TLS listeners finish binding before the first HTTP-01/ALPN-01 challenge.
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        loop {
            let mut any_err = false;
            for d in &self.config.domains {
                if *shutdown.borrow() {
                    return;
                }
                match cli.sync_domain(d).await {
                    Ok(obtained) => {
                        if obtained {
                            log::info!("ACME cert ready: {d}");
                            let (sh, s2) = (self.shared.clone(), st.clone());
                            let _ = tokio::task::spawn_blocking(move || {
                                sh.refresh_acme_certificates(&s2)
                            })
                            .await;
                        }
                    }
                    Err(e) => {
                        log::error!("ACME {d}: {e:#}");
                        any_err = true;
                    }
                }
            }
            // Always run a refresh pass after syncing all domains so certificates loaded from a
            // shared storage_dir (e.g. renewed by another replica) hydrate RuntimeSnapshot/HTTP3.
            // `hydrate_hosts` short-circuits via `Arc::ptr_eq` when no certificate changed.
            let (sh, s2) = (self.shared.clone(), st.clone());
            let _ = tokio::task::spawn_blocking(move || sh.refresh_acme_certificates(&s2)).await;
            let retry_after = Duration::from_secs(st.take_retry_after_secs());
            let wait = if any_err {
                let w = fail_backoff.min(dur).max(retry_after);
                fail_backoff = (fail_backoff * 2).min(Duration::from_secs(300));
                w
            } else {
                fail_backoff = Duration::from_secs(5);
                dur
            };
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }
}

#[cfg(test)]
fn sign_csr_for_test(csr_der: &[u8]) -> Result<Vec<u8>> {
    let req = x509::X509Req::from_der(csr_der)?;
    let (pubkey, ca_key) = (req.public_key()?, generate_p256_key()?);
    let mut b = x509::X509Builder::new()?;
    b.set_version(2)?;
    let serial = BigNum::from_u32(42)?.to_asn1_integer()?;
    b.set_serial_number(&serial)?;
    b.set_subject_name(req.subject_name())?;
    b.set_issuer_name(req.subject_name())?;
    b.set_pubkey(&pubkey)?;
    let now = now_unix_secs();
    let (nb, na) = (
        Asn1Time::from_unix(now - 60)?,
        Asn1Time::from_unix(now + 90 * 86_400)?,
    );
    b.set_not_before(&nb)?;
    b.set_not_after(&na)?;
    for ext in req.extensions()? {
        b.append_extension(ext)?;
    }
    b.sign(&ca_key, MessageDigest::sha256())?;
    Ok(b.build().to_pem()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, service::service_fn};
    use std::sync::Mutex;

    #[test]
    fn tls_alpn01_cert_contains_san_and_acme_identifier_extension() {
        let key = generate_p256_key().unwrap();
        let ka = key_authorization("tok-123", &key).unwrap();
        let cert = build_tls_alpn01_certificate("app.example.test", &ka).unwrap();
        assert!(cert.valid_time().is_ok());
        assert!(cert.matches_name("app.example.test"));
        assert!(!cert.matches_name("other.example.test"));
        assert_eq!(dns01_txt_value(&ka).len(), 43);
    }

    #[tokio::test]
    async fn full_rfc8555_http01_and_tls_alpn01_issuance_against_mock_acme_server() {
        #[derive(Default)]
        struct MockState {
            expected_token: String,
            issued_pem: Vec<u8>,
            challenged: bool,
        }
        let mock = Arc::new(Mutex::new(MockState {
            expected_token: "test-token-abc123".into(),
            ..Default::default()
        }));
        let acme_state = AcmeState::new();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (mock_srv, state_srv, base_srv) = (mock.clone(), acme_state.clone(), base.clone());
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (mock, st, base) = (mock_srv.clone(), state_srv.clone(), base_srv.clone());
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let (mock, st, base) = (mock.clone(), st.clone(), base.clone());
                        async move {
                            let path = req.uri().path().to_owned();
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let json_resp = |status: u16, val: Value, loc: Option<String>| {
                                let mut b = Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .header("replay-nonce", "nonce-12345");
                                if let Some(l) = loc {
                                    b = b.header("location", l);
                                }
                                b.body(Full::new(bytes::Bytes::from(
                                    serde_json::to_vec(&val).unwrap(),
                                )))
                                .unwrap()
                            };
                            let resp = match path.as_str() {
                                "/directory" => json_resp(
                                    200,
                                    json!({"newNonce": format!("{base}/nonce"), "newAccount": format!("{base}/account"), "newOrder": format!("{base}/order")}),
                                    None,
                                ),
                                "/nonce" => Response::builder()
                                    .status(204)
                                    .header("replay-nonce", "nonce-12345")
                                    .body(Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                                "/account" => json_resp(
                                    201,
                                    json!({"status": "valid"}),
                                    Some(format!("{base}/acct/1")),
                                ),
                                "/order" => json_resp(
                                    201,
                                    json!({"status": "pending", "authorizations": [format!("{base}/authz/1")], "finalize": format!("{base}/finalize/1")}),
                                    Some(format!("{base}/order/1")),
                                ),
                                "/authz/1" => {
                                    let g = mock.lock().unwrap();
                                    let status = if g.challenged { "valid" } else { "pending" };
                                    json_resp(
                                        200,
                                        json!({
                                            "status": status, "identifier": {"type": "dns", "value": "edge.example.test"},
                                            "challenges": [
                                                {"type": "http-01", "url": format!("{base}/chal/http01"), "token": g.expected_token, "status": status},
                                                {"type": "tls-alpn-01", "url": format!("{base}/chal/alpn01"), "token": g.expected_token, "status": status}
                                            ]
                                        }),
                                        None,
                                    )
                                }
                                "/chal/http01" => {
                                    let mut g = mock.lock().unwrap();
                                    assert!(st.lookup_http01(&g.expected_token).is_some());
                                    g.challenged = true;
                                    json_resp(200, json!({"status": "valid"}), None)
                                }
                                "/chal/alpn01" => {
                                    let mut g = mock.lock().unwrap();
                                    assert!(st.lookup_tls_alpn01("edge.example.test").is_some());
                                    g.challenged = true;
                                    json_resp(200, json!({"status": "valid"}), None)
                                }
                                "/finalize/1" => {
                                    let jws: Value = serde_json::from_slice(&body_bytes).unwrap();
                                    let payload: Value = serde_json::from_slice(
                                        &decode_base64url(jws["payload"].as_str().unwrap())
                                            .unwrap(),
                                    )
                                    .unwrap();
                                    let csr_der =
                                        decode_base64url(payload["csr"].as_str().unwrap()).unwrap();
                                    mock.lock().unwrap().issued_pem =
                                        sign_csr_for_test(&csr_der).unwrap();
                                    json_resp(
                                        200,
                                        json!({"status": "valid", "certificate": format!("{base}/cert/1")}),
                                        None,
                                    )
                                }
                                "/cert/1" => Response::builder()
                                    .status(200)
                                    .header("content-type", "application/pem-certificate-chain")
                                    .header("replay-nonce", "nonce-99999")
                                    .body(Full::new(bytes::Bytes::from(
                                        mock.lock().unwrap().issued_pem.clone(),
                                    )))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(404)
                                    .body(Full::new(bytes::Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, hyper::Error>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        for challenge in [ChallengeType::Http01, ChallengeType::TlsAlpn01] {
            mock.lock().unwrap().challenged = false;
            let storage = dir.path().join(challenge.acme_type());
            let mut domains = BTreeSet::new();
            domains.insert("edge.example.test".into());
            let cfg = AcmeConfig {
                directory: format!("{base}/directory"),
                email: Some("ops@example.test".into()),
                storage_dir: storage.clone(),
                challenge,
                key_type: CertKeyType::EcdsaP256,
                domains,
                dns_command: None,
                dns_webhook: None,
                ca_pem: None,
                check_interval_secs: 3600,
                ..Default::default()
            };
            let client = AcmeClient::new(cfg, acme_state.clone()).unwrap();
            let cert = client
                .obtain_certificate("edge.example.test")
                .await
                .unwrap();
            assert!(cert.matches_name("edge.example.test"));
            assert!(cert.valid_time().is_ok());
            assert!(load_cached_certificate(&storage, "edge.example.test").is_some());
            assert!(acme_state.lookup_http01("test-token-abc123").is_none());
            assert!(acme_state.lookup_tls_alpn01("edge.example.test").is_none());
        }
        server_task.abort();
    }

    fn decode_base64url(s: &str) -> Result<Vec<u8>> {
        let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u8);
        for b in s.bytes() {
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                b'=' => continue,
                _ => bail!("invalid base64url byte"),
            };
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xff) as u8);
            }
        }
        Ok(out)
    }

    #[test]
    fn acme_leaf_cert_supports_ecdsa_p384_and_rsa_2048() {
        assert_eq!(
            CertKeyType::parse("ecdsa-p256").unwrap(),
            CertKeyType::EcdsaP256
        );
        assert_eq!(CertKeyType::parse("p384").unwrap(), CertKeyType::EcdsaP384);
        assert_eq!(
            CertKeyType::parse("rsa-2048").unwrap(),
            CertKeyType::Rsa2048
        );
        assert_eq!(
            CertKeyType::parse("rsa-4096").unwrap(),
            CertKeyType::Rsa4096
        );
        assert!(CertKeyType::parse("ed25519").is_err());

        let c384 =
            build_bootstrap_certificate_with_key_type("p384.example.test", CertKeyType::EcdsaP384)
                .unwrap();
        assert_eq!(
            c384.key.ec_key().unwrap().group().curve_name(),
            Some(Nid::SECP384R1)
        );
        assert!(c384.matches_name("p384.example.test"));

        let crsa =
            build_bootstrap_certificate_with_key_type("rsa.example.test", CertKeyType::Rsa2048)
                .unwrap();
        assert_eq!(crsa.key.rsa().unwrap().size() * 8, 2048);
        assert!(crsa.matches_name("rsa.example.test"));
    }

    #[test]
    fn acme_renewal_window_retry_after_and_new_directives() {
        let now = 1_700_000_000i64;
        // 90-day cert with 20 days remaining: needs renewal under 30d default, NOT under 10d custom window.
        let nb = now - 70 * 86_400;
        let na = now + 20 * 86_400;
        assert!(cert_needs_renewal_at_with_window(nb, na, now, None));
        assert!(!cert_needs_renewal_at_with_window(
            nb,
            na,
            now,
            Some(10 * 86_400)
        ));

        let st = AcmeState::new();
        assert_eq!(st.take_retry_after_secs(), 0);
        st.record_retry_after(120);
        assert_eq!(st.take_retry_after_secs(), 120);
        assert_eq!(st.take_retry_after_secs(), 0);

        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("acme-ca.pem");
        let bootstrap = build_bootstrap_certificate("ca.acme.test").unwrap();
        std::fs::write(&ca_path, bootstrap.leaf.to_pem().unwrap()).unwrap();
        let conf_path = dir.path().join("rgnix.conf");
        std::fs::write(
            &conf_path,
            format!(
                r#"
events {{}}
http {{
    rgnix_acme_directory https://acme.internal/dir;
    rgnix_acme_email ops@example.test;
    rgnix_acme_storage {};
    rgnix_acme_ca_certificate {};
    rgnix_acme_check_interval 15m;
    rgnix_acme_renew_before 14d;
    rgnix_acme_poll_timeout 180s;
    rgnix_acme_dns_propagation_delay 20s;
    rgnix_acme_dns_command_timeout 90s;
    server {{
        listen 127.0.0.1:18443 ssl;
        server_name app.example.test;
        rgnix_acme on;
        location / {{ return 200 ok; }}
    }}
}}
"#,
                dir.path().join("acme-store").display(),
                ca_path.display()
            ),
        )
        .unwrap();
        let compiler = crate::script::Compiler::new().unwrap();
        let snap = crate::config::load(&conf_path, &compiler, 1).unwrap();
        let acme = snap.acme.as_ref().expect("ACME config parsed");
        assert!(acme.ca_pem.is_some());
        assert_eq!(acme.check_interval_secs, 900);
        assert_eq!(acme.renew_before_secs, Some(14 * 86_400));
        assert_eq!(acme.poll_timeout_secs, Some(180));
        assert_eq!(acme.dns_propagation_delay_secs, Some(20));
        assert_eq!(acme.dns_command_timeout_secs, Some(90));
    }

    #[test]
    fn acme_eab_jws_validation_and_custom_storage_trait() {
        let key = generate_p256_key().unwrap();
        let raw_hmac = [0x42u8; 32];
        let hmac_b64 = base64url(&raw_hmac);
        let jws =
            build_eab_jws("kid-corp-01", &hmac_b64, "https://acme.corp/new-acct", &key).unwrap();
        let prot: Value =
            serde_json::from_slice(&decode_base64url(jws["protected"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(prot["alg"], "HS256");
        assert_eq!(prot["kid"], "kid-corp-01");
        assert_eq!(prot["url"], "https://acme.corp/new-acct");
        assert!(!jws["signature"].as_str().unwrap().is_empty());

        let half_cfg = AcmeConfig {
            eab_kid: Some("only-kid".into()),
            ..Default::default()
        };
        assert!(half_cfg.validate().is_err());

        let valid_cfg = AcmeConfig {
            eab_kid: Some("kid-corp-01".into()),
            eab_hmac_key: Some(hmac_b64),
            dns_webhook_header: Some("X-Api-Key".into()),
            dns_webhook_token: Some("secret-token".into()),
            ..Default::default()
        };
        assert!(valid_cfg.validate().is_ok());

        struct MemoryAcmeStorage(Mutex<Option<Vec<u8>>>);
        impl AcmeStorage for MemoryAcmeStorage {
            fn load_or_create_account_key(&self) -> Result<Vec<u8>> {
                let mut g = self.0.lock().unwrap();
                if let Some(pem) = g.as_ref() {
                    return Ok(pem.clone());
                }
                let pem = generate_p256_key()?.private_key_to_pem_pkcs8()?;
                *g = Some(pem.clone());
                Ok(pem)
            }
            fn load_certificate(&self, _domain: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
                Ok(None)
            }
            fn save_certificate(
                &self,
                _domain: &str,
                _fullchain_pem: &[u8],
                _privkey_pem: &[u8],
            ) -> Result<()> {
                Ok(())
            }
        }
        let mem = Arc::new(MemoryAcmeStorage(Mutex::new(None)));
        let _cli = AcmeClient::new_with_storage(valid_cfg, AcmeState::new(), mem.clone()).unwrap();
        assert!(mem.0.lock().unwrap().is_some());
    }

    #[test]
    fn acme_long_domain_omits_cn_and_explicit_renew_before_honors_two_thirds_lifetime() {
        let long_domain = format!("{}.{}.example.test", "a".repeat(30), "b".repeat(30));
        assert!(long_domain.len() > 64);
        let cert = build_bootstrap_certificate(&long_domain).unwrap();
        assert!(cert.matches_name(&long_domain));
        // Subject CN must be omitted for >64-char domains per RFC 5280.
        assert!(
            cert.leaf
                .subject_name()
                .entries_by_nid(Nid::COMMONNAME)
                .next()
                .is_none(),
            "bootstrap cert for >64-char domain must omit CN and rely on SAN"
        );

        // 90-day cert with 50 days remaining: explicit renew_before of 55d (<= 2/3 * 90 = 60d)
        // must trigger renewal instead of being clamped to 45d (1/2 lifetime).
        let now = 1_700_000_000i64;
        let nb = now - 40 * 86_400;
        let na = now + 50 * 86_400;
        assert!(cert_needs_renewal_at_with_window(
            nb,
            na,
            now,
            Some(55 * 86_400)
        ));
        // Clamped at 2/3 lifetime (60d): 65 days remaining does NOT renew even if renew_before is 80d.
        let nb_fresh = now - 25 * 86_400;
        let na_fresh = now + 65 * 86_400;
        assert!(!cert_needs_renewal_at_with_window(
            nb_fresh,
            na_fresh,
            now,
            Some(80 * 86_400)
        ));
    }
}
