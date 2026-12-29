use crate::model::{Certificate, TlsHost};
use anyhow::{Result, ensure};
use openssl::asn1::Asn1Time;
use std::{
    borrow::Cow,
    cmp::Ordering,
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

fn asn1_time_to_unix(time: &openssl::asn1::Asn1TimeRef) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(time).ok()?;
    i64::from(diff.days)
        .checked_mul(86400)?
        .checked_add(i64::from(diff.secs))
}

impl Certificate {
    pub(crate) fn from_parts(
        leaf: openssl::x509::X509,
        chain: Vec<openssl::x509::X509>,
        key: openssl::pkey::PKey<openssl::pkey::Private>,
    ) -> Self {
        let not_before_unix = asn1_time_to_unix(leaf.not_before());
        let not_after_unix = asn1_time_to_unix(leaf.not_after());
        Self {
            leaf,
            chain,
            key,
            not_before_unix,
            not_after_unix,
        }
    }

    pub fn parse(cert: &[u8], key: &[u8]) -> Result<Self> {
        let mut chain = openssl::x509::X509::stack_from_pem(cert)?;
        ensure!(!chain.is_empty(), "empty certificate chain");
        let leaf = chain.remove(0);
        let key = openssl::pkey::PKey::private_key_from_pem(key)?;
        ensure!(
            leaf.public_key()?.public_eq(&key),
            "certificate and private key do not match"
        );
        let cert = Self::from_parts(leaf, chain, key);
        cert.valid_time()?;
        Ok(cert)
    }
    pub(crate) const NOT_BEFORE_SKEW_LEEWAY_SECS: i64 = 60;

    #[inline]
    pub(crate) fn valid_time_at(&self, now_unix: i64) -> Result<()> {
        if let (Some(not_before), Some(not_after)) = (self.not_before_unix, self.not_after_unix) {
            ensure!(
                not_before <= now_unix.saturating_add(Self::NOT_BEFORE_SKEW_LEEWAY_SECS),
                "certificate is not yet valid"
            );
            ensure!(not_after > now_unix, "certificate has expired");
            return Ok(());
        }
        self.valid_time_openssl(now_unix)
    }

    #[cold]
    fn valid_time_openssl(&self, now_unix: i64) -> Result<()> {
        let now = Asn1Time::from_unix(now_unix)?;
        let not_before_cutoff =
            Asn1Time::from_unix(now_unix.saturating_add(Self::NOT_BEFORE_SKEW_LEEWAY_SECS))?;
        ensure!(
            self.leaf.not_before().compare(&not_before_cutoff)? != Ordering::Greater,
            "certificate is not yet valid"
        );
        ensure!(
            self.leaf.not_after().compare(&now)? == Ordering::Greater,
            "certificate has expired"
        );
        Ok(())
    }

    #[inline]
    pub fn valid_time(&self) -> Result<()> {
        self.valid_time_at(crate::proxy::hyper::io::coarse_unix_secs())
    }
    pub fn expires_at(&self) -> Result<i64> {
        if let Some(na) = self.not_after_unix {
            return Ok(na);
        }
        let diff = Asn1Time::from_unix(0)?.diff(self.leaf.not_after())?;
        Ok(i64::from(diff.days) * 86400 + i64::from(diff.secs))
    }
    pub fn matches_name(&self, name: &str) -> bool {
        if name.is_empty() || name == "_" {
            return true;
        }
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let ip = name.parse::<IpAddr>().ok();
        if let Some(san) = self.leaf.subject_alt_names() {
            let relevant = san
                .iter()
                .any(|entry| entry.dnsname().is_some() || entry.ipaddress().is_some());
            if relevant {
                return san.iter().any(|entry| {
                    if let Some(ip) = ip {
                        return entry.ipaddress().is_some_and(|bytes| match ip {
                            IpAddr::V4(ip) => bytes == ip.octets(),
                            IpAddr::V6(ip) => bytes == ip.octets(),
                        });
                    }
                    entry.dnsname().is_some_and(|dns| dns_match(dns, &name))
                });
            }
        }
        ip.is_none()
            && self
                .leaf
                .subject_name()
                .entries_by_nid(openssl::nid::Nid::COMMONNAME)
                .any(|entry| {
                    entry
                        .data()
                        .to_string()
                        .is_ok_and(|cn| dns_match(&cn, &name))
                })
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
        let now = k8s_openapi::chrono::Utc::now().timestamp();
        serde_json::json!({"not_before":self.leaf.not_before().to_string(),"not_after":self.leaf.not_after().to_string(),"expires_at":expires,"valid":self.valid_time().is_ok() && self.matches_name(name),"hostname_matches":self.matches_name(name),"expiring_soon":expires.is_some_and(|t| t-now <= 14*86400)})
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
pub(crate) fn test_self_signed(
    cn: &str,
    dns_sans: &[&str],
    ip_sans: &[&str],
    valid_days: u32,
) -> (
    openssl::x509::X509,
    openssl::pkey::PKey<openssl::pkey::Private>,
    Certificate,
) {
    let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut builder = openssl::x509::X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(valid_days).unwrap())
        .unwrap();
    if !dns_sans.is_empty() || !ip_sans.is_empty() {
        let mut san = openssl::x509::extension::SubjectAlternativeName::new();
        for dns in dns_sans {
            san.dns(dns);
        }
        for ip in ip_sans {
            san.ip(ip);
        }
        let ext = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(ext).unwrap();
    }
    builder
        .sign(&key, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert = builder.build();
    let model = Certificate::parse(
        &cert.to_pem().unwrap(),
        &key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    (cert, key, model)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_with_unix_window(not_before_offset: i64, not_after_offset: i64) -> Result<Certificate> {
        let now = k8s_openapi::chrono::Utc::now().timestamp();
        let key = openssl::pkey::PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
        let mut name = openssl::x509::X509NameBuilder::new()?;
        name.append_entry_by_text("CN", "skew.test")?;
        let name = name.build();
        let mut builder = openssl::x509::X509::builder()?;
        builder.set_version(2)?;
        builder.set_subject_name(&name)?;
        builder.set_issuer_name(&name)?;
        builder.set_pubkey(&key)?;
        let not_before = Asn1Time::from_unix(now + not_before_offset)?;
        let not_after = Asn1Time::from_unix(now + not_after_offset)?;
        builder.set_not_before(&not_before)?;
        builder.set_not_after(&not_after)?;
        builder.sign(&key, openssl::hash::MessageDigest::sha256())?;
        let cert = builder.build();
        Certificate::parse(&cert.to_pem()?, &key.private_key_to_pem_pkcs8()?)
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
