use crate::model::{Certificate, TlsHost};
use anyhow::{Result, ensure};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, hash_map::RandomState},
    hash::{BuildHasher, Hasher},
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Copy)]
pub(crate) struct FastBuildHasher {
    seed: u64,
}

impl Default for FastBuildHasher {
    fn default() -> Self {
        Self {
            seed: RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15u64),
        }
    }
}

pub(crate) struct FastHasher(u64);

impl FastHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    #[inline]
    fn mix(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(Self::K);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut h = self.0;
        h ^= h >> 33;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 33;
        h
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        self.mix(bytes.len() as u64);
        while bytes.len() >= 8 {
            let (chunk, rest) = bytes.split_at(8);
            self.mix(u64::from_ne_bytes(chunk.try_into().unwrap()));
            bytes = rest;
        }
        if bytes.len() >= 4 {
            let (chunk, rest) = bytes.split_at(4);
            self.mix(u64::from(u32::from_ne_bytes(chunk.try_into().unwrap())));
            bytes = rest;
        }
        if bytes.len() >= 2 {
            let (chunk, rest) = bytes.split_at(2);
            self.mix(u64::from(u16::from_ne_bytes(chunk.try_into().unwrap())));
            bytes = rest;
        }
        if let Some(&last) = bytes.first() {
            self.mix(u64::from(last));
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(self.seed)
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;

#[derive(Clone, Default)]
pub(crate) struct TlsIndex {
    listeners: Vec<(SocketAddr, Arc<TlsHosts>)>,
    len: usize,
}

impl TlsIndex {
    pub fn build(hosts: &[TlsHost]) -> Self {
        let mut listeners: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for host in hosts {
            listeners
                .entry(host.listener)
                .or_default()
                .push(host.clone());
        }
        let hasher = FastBuildHasher::default();
        Self {
            listeners: listeners
                .into_iter()
                .map(|(address, hosts)| (address, Arc::new(TlsHosts::new(hosts, hasher))))
                .collect(),
            len: hosts.len(),
        }
    }

    #[inline]
    pub fn listener(&self, address: SocketAddr) -> Option<&Arc<TlsHosts>> {
        self.listeners
            .iter()
            .find(|(addr, _)| *addr == address)
            .map(|(_, hosts)| hosts)
    }

    #[inline]
    pub fn matches_len(&self, len: usize) -> bool {
        self.len == len
    }
}

pub(crate) fn normalize_sni(name: &str) -> Cow<'_, str> {
    let name = name.trim_end_matches('.');
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

pub(crate) fn tls_rank(pattern: &str, name: &str, ingress: bool) -> Option<usize> {
    let pattern = normalize_sni(pattern);
    if name.starts_with("*.") && pattern.starts_with("*.") {
        return None;
    }
    crate::model::host_rank(&pattern, name, ingress)
}

#[derive(Default)]
pub(crate) struct TlsHosts {
    pub hosts: Vec<TlsHost>,
    exact: FastMap<String, usize>,
    wildcard: FastMap<String, Wildcard>,
    fallback: Option<usize>,
}

struct Wildcard {
    first: usize,
    multi_label: Option<usize>,
}

impl TlsHosts {
    fn new(hosts: Vec<TlsHost>, hasher: FastBuildHasher) -> Self {
        let mut index = Self {
            exact: HashMap::with_capacity_and_hasher(hosts.len(), hasher),
            wildcard: HashMap::with_hasher(hasher),
            fallback: None,
            hosts,
        };
        for (id, host) in index.hosts.iter().enumerate() {
            let pattern = normalize_sni(&host.name);
            if let Some(suffix) = pattern.strip_prefix("*.") {
                let entry = index.wildcard.entry(suffix.into()).or_insert(Wildcard {
                    first: id,
                    multi_label: None,
                });
                if !host.ingress {
                    entry.multi_label.get_or_insert(id);
                }
            } else {
                index.exact.entry(pattern.into_owned()).or_insert(id);
            }
            if host.default || (host.ingress && host.name.is_empty()) {
                index.fallback.get_or_insert(id);
            }
        }
        index
    }

    pub fn select(&self, name: &str) -> Option<(usize, &TlsHost)> {
        let name = normalize_sni(name);
        if let [host] = self.hosts.as_slice() {
            return (host.default || tls_rank(&host.name, &name, host.ingress).is_some())
                .then_some((0, host));
        }
        let id = if name.starts_with("*.") {
            self.fallback
        } else {
            self.exact
                .get(name.as_ref())
                .copied()
                .or_else(|| {
                    if self.wildcard.is_empty() {
                        return None;
                    }
                    name.match_indices('.')
                        .enumerate()
                        .filter(|(_, (dot, _))| *dot > 0)
                        .find_map(|(label, (dot, _))| {
                            let entry = self.wildcard.get(&name[dot + 1..])?;
                            if label == 0 {
                                Some(entry.first)
                            } else {
                                entry.multi_label
                            }
                        })
                })
                .or(self.fallback)
        }?;
        Some((id, &self.hosts[id]))
    }
}

impl Certificate {
    pub fn parse(cert: &[u8], key: &[u8]) -> Result<Self> {
        let mut chain_der = crate::crypto::parse_pem_certificates(cert)?;
        ensure!(!chain_der.is_empty(), "empty certificate chain");
        let leaf_der = chain_der.remove(0);
        let parsed = crate::crypto::parse_x509_der(&leaf_der)?;
        let signing_key = crate::crypto::SigningKey::from_pem(key)?;
        ensure!(
            parsed.spki_der == signing_key.spki_der(),
            "certificate and private key do not match"
        );
        let not_before_unix = Some(parsed.not_before_unix);
        let not_after_unix = Some(parsed.not_after_unix);
        let cert = Self {
            leaf_der,
            chain_der,
            key_pkcs8_der: signing_key.pkcs8_der().to_vec(),
            parsed,
            not_before_unix,
            not_after_unix,
        };
        cert.valid_time()?;
        Ok(cert)
    }

    pub(crate) fn leaf_sha256(&self) -> [u8; 32] {
        self.parsed.sha256
    }

    #[cfg(test)]
    pub(crate) fn leaf_pem(&self) -> Vec<u8> {
        crate::crypto::encode_cert_pem(&self.leaf_der)
    }

    pub(crate) fn key_pkcs8_pem(&self) -> String {
        pem::encode(&pem::Pem::new("PRIVATE KEY", self.key_pkcs8_der.clone()))
    }

    pub(crate) fn to_rustls_certified_key(
        &self,
        provider: &rustls::crypto::CryptoProvider,
    ) -> Result<Arc<rustls::sign::CertifiedKey>> {
        let chain = std::iter::once(&self.leaf_der)
            .chain(self.chain_der.iter())
            .cloned()
            .map(rustls::pki_types::CertificateDer::from)
            .collect::<Vec<_>>();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(self.key_pkcs8_der.clone()),
        );
        let signing = provider.key_provider.load_private_key(key)?;
        Ok(Arc::new(rustls::sign::CertifiedKey::new(chain, signing)))
    }

    pub(crate) const NOT_BEFORE_SKEW_LEEWAY_SECS: i64 = 60;

    #[inline]
    pub(crate) fn valid_time_at(&self, now_unix: i64) -> Result<()> {
        let not_before = self.not_before_unix.unwrap_or(self.parsed.not_before_unix);
        let not_after = self.not_after_unix.unwrap_or(self.parsed.not_after_unix);
        ensure!(
            not_before <= now_unix.saturating_add(Self::NOT_BEFORE_SKEW_LEEWAY_SECS),
            "certificate is not yet valid"
        );
        ensure!(not_after > now_unix, "certificate has expired");
        Ok(())
    }

    #[inline]
    pub fn valid_time(&self) -> Result<()> {
        self.valid_time_at(crate::proxy::hyper::io::coarse_unix_secs())
    }

    pub fn expires_at(&self) -> Result<i64> {
        Ok(self.not_after_unix.unwrap_or(self.parsed.not_after_unix))
    }

    pub fn matches_name(&self, name: &str) -> bool {
        if name.is_empty() || name == "_" {
            return true;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let ip = name.parse::<IpAddr>().ok();
        let has_dns_or_ip_san = !self.parsed.dns_sans.is_empty() || !self.parsed.ip_sans.is_empty();
        if has_dns_or_ip_san {
            if let Some(ip) = ip {
                return self.parsed.ip_sans.contains(&ip);
            }
            return self.parsed.dns_sans.iter().any(|dns| dns_match(dns, &name));
        }
        ip.is_none()
            && self
                .parsed
                .common_names
                .iter()
                .any(|cn| dns_match(cn, &name))
    }

    pub fn validate_name(&self, name: &str) -> Result<()> {
        ensure!(
            self.matches_name(name),
            "certificate does not cover configured host {name}"
        );
        Ok(())
    }

    pub fn diagnostic(&self, name: &str) -> serde_json::Value {
        let expires = self.expires_at().ok();
        let now = chrono::Utc::now().timestamp();
        serde_json::json!({
            "not_before": self.parsed.not_before_str,
            "not_after": self.parsed.not_after_str,
            "expires_at": expires,
            "valid": self.valid_time().is_ok() && self.matches_name(name),
            "hostname_matches": self.matches_name(name),
            "expiring_soon": expires.is_some_and(|t| t - now <= 14 * 86400)
        })
    }
}

fn dns_match(pattern: &str, name: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    pattern == name
        || (!name.starts_with("*.")
            && pattern.strip_prefix("*.").is_some_and(|suffix| {
                name.strip_suffix(suffix)
                    .and_then(|p| p.strip_suffix('.'))
                    .is_some_and(|p| !p.is_empty() && !p.contains('.'))
            }))
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct TestCert(pub Vec<u8>);

#[cfg(test)]
impl TestCert {
    pub fn to_pem(&self) -> Result<Vec<u8>> {
        Ok(crate::crypto::encode_cert_pem(&self.0))
    }

    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.0.clone())
    }
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct TestKey(pub crate::crypto::SigningKey);

#[cfg(test)]
impl TestKey {
    pub fn private_key_to_pem_pkcs8(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_pkcs8_pem())
    }
}

#[cfg(test)]
pub(crate) fn test_self_signed(
    cn: &str,
    dns_sans: &[&str],
    ip_sans: &[&str],
    valid_days: u32,
) -> (TestCert, TestKey, Certificate) {
    let key = crate::crypto::SigningKey::generate_p256().unwrap();
    let now = chrono::Utc::now().timestamp();
    let ips: Vec<IpAddr> = ip_sans.iter().map(|s| s.parse().unwrap()).collect();
    let der = crate::crypto::build_self_signed_cert_der(
        &crate::crypto::CertBuildParams {
            common_name: Some(cn),
            dns_sans,
            ip_sans: &ips,
            uri_sans: &[],
            not_before_unix: now - 60,
            not_after_unix: now + i64::from(valid_days) * 86_400,
            is_ca: false,
            server_auth: true,
            client_auth: true,
            acme_identifier_sha256: None,
            serial: None,
        },
        &key,
    )
    .unwrap();
    let cert_pem = crate::crypto::encode_cert_pem(&der);
    let key_pem = key.to_pkcs8_pem();
    let model = Certificate::parse(&cert_pem, &key_pem).unwrap();
    (TestCert(der), TestKey(key), model)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_with_unix_window(not_before_offset: i64, not_after_offset: i64) -> Result<Certificate> {
        let now = chrono::Utc::now().timestamp();
        let key = crate::crypto::SigningKey::generate_p256()?;
        let der = crate::crypto::build_self_signed_cert_der(
            &crate::crypto::CertBuildParams {
                common_name: Some("skew.test"),
                dns_sans: &["skew.test"],
                ip_sans: &[],
                uri_sans: &[],
                not_before_unix: now + not_before_offset,
                not_after_unix: now + not_after_offset,
                is_ca: false,
                server_auth: true,
                client_auth: false,
                acme_identifier_sha256: None,
                serial: None,
            },
            &key,
        )?;
        Certificate::parse(&crate::crypto::encode_cert_pem(&der), &key.to_pkcs8_pem())
    }

    #[test]
    fn not_before_allows_small_ntp_clock_skew_but_rejects_far_future_and_expired_certs() {
        assert!(
            cert_with_unix_window(30, 3600).is_ok(),
            "freshly rotated cert 30s ahead due to NTP skew must be accepted"
        );
        let far_future = cert_with_unix_window(120, 3600).err().unwrap();
        assert!(
            far_future.to_string().contains("not yet valid"),
            "unexpected error: {far_future:#}"
        );
        let expired = cert_with_unix_window(-3600, -5).err().unwrap();
        assert!(
            expired.to_string().contains("expired"),
            "unexpected error: {expired:#}"
        );
    }
}
