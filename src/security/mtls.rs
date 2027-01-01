use super::monotonic_ns;
use anyhow::{Result, ensure};
use openssl::{
    asn1::Asn1Time,
    ssl::{SslRef, SslVerifyMode},
    stack::Stack,
    x509::{
        X509, X509StoreContext,
        store::{X509Store, X509StoreBuilder, X509StoreRef},
        verify::X509VerifyFlags,
    },
};
use serde::Serialize;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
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
#[derive(Clone, Default, Serialize)]
pub struct Policy {
    pub mode: Mode,
    pub ca_pem: Option<String>,
    #[serde(skip)]
    pub store: Option<Arc<X509Store>>,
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
    pub leaf: X509,
    pub chain: Stack<X509>,
    verified_fast: AtomicU64,
    verified: std::sync::Mutex<(u64, u64)>,
}
impl Peer {
    pub fn new(leaf: X509, chain: Stack<X509>) -> Self {
        Self {
            leaf,
            chain,
            verified_fast: AtomicU64::new(0),
            verified: std::sync::Mutex::new((0, 0)),
        }
    }
}
fn min_remaining_secs_verified(
    leaf: &openssl::x509::X509Ref,
    verified_chain: Option<&openssl::stack::StackRef<X509>>,
) -> i64 {
    let Ok(now) = Asn1Time::days_from_now(0) else {
        return 0;
    };
    let mut min_secs = i64::MAX;
    let mut check = |cert: &openssl::x509::X509Ref| {
        if let Ok(diff) = now.diff(cert.not_after()) {
            let secs = i64::from(diff.days) * 86400 + i64::from(diff.secs);
            min_secs = min_secs.min(secs);
        } else {
            min_secs = 0;
        }
    };
    check(leaf);
    if let Some(chain) = verified_chain {
        for cert in chain {
            check(cert);
        }
    }
    static MAX_SECS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    let max_secs = *MAX_SECS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MTLS_VERIFY_CACHE_MAX_SECS", 60i64, 0, 86_400)
    });
    min_secs.clamp(0, max_secs)
}
fn set_verify_store_shared(ssl: &mut SslRef, store: &X509StoreRef) -> Result<()> {
    unsafe extern "C" {
        fn SSL_ctrl(
            ssl: *mut libc::c_void,
            cmd: libc::c_int,
            larg: libc::c_long,
            parg: *mut libc::c_void,
        ) -> libc::c_long;
    }
    // `openssl` 0.10 only exposes owning `set_verify_cert_store` (`SSL_set0_verify_cert_store`, larg=0).
    // OpenSSL defines `SSL_set1_verify_cert_store(s, st)` as `SSL_ctrl(s, SSL_CTRL_SET_VERIFY_CERT_STORE, 1, st)`
    // (opcode 106 across OpenSSL 1.1.0..3.x, matching `openssl_sys::SSL_CTRL_SET_VERIFY_CERT_STORE`),
    // incrementing the X509_STORE refcount so handshakes share the pre-built CA store without re-parsing PEM.
    const SSL_CTRL_SET_VERIFY_CERT_STORE: libc::c_int = 106;
    let rc = unsafe {
        SSL_ctrl(
            std::ptr::from_ref(ssl).cast_mut().cast(),
            SSL_CTRL_SET_VERIFY_CERT_STORE,
            1,
            std::ptr::from_ref(store).cast_mut().cast(),
        )
    };
    ensure!(rc == 1, "OpenSSL SSL_set1_verify_cert_store failed");
    Ok(())
}
impl Policy {
    pub fn set_ca(&mut self, pem: String) -> Result<()> {
        let store = build_store(&pem)?;
        self.ca_pem = Some(pem);
        self.store = Some(Arc::new(store));
        self.store_id = NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    pub fn configure(&self, ssl: &mut SslRef) -> Result<()> {
        if self.mode == Mode::Off {
            ssl.set_verify(SslVerifyMode::NONE);
            return Ok(());
        }
        // P25: Share the pre-built X509Store via OpenSSL refcount instead of re-parsing
        // the entire CA PEM bundle on every TLS handshake.
        if let Some(cached) = &self.store {
            set_verify_store_shared(ssl, cached)?;
        } else {
            let pem = self
                .ca_pem
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("client TLS CA missing"))?;
            ssl.set_verify_cert_store(build_store(pem)?)?;
        }
        ssl.set_verify(if self.mode == Mode::Required {
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
        } else {
            SslVerifyMode::PEER
        });
        Ok(())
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
        let Ok(mut context) = X509StoreContext::new() else {
            return false;
        };
        let (ok, ttl) = context
            .init(store, &peer.leaf, &peer.chain, |c| {
                let verified = c.verify_cert()?;
                let ttl = if verified && self.store_id != 0 {
                    min_remaining_secs_verified(&peer.leaf, c.chain())
                } else {
                    0
                };
                Ok((verified, ttl))
            })
            .unwrap_or((false, 0));
        if ok && self.store_id != 0 && ttl > 1 {
            let delta_ms = ((ttl - 1) as u64).saturating_mul(1_000);
            let until_ms = now_ms.saturating_add(delta_ms);
            if self.store_id <= FAST_STORE_ID_MAX && now_ms < FAST_UNTIL_MS_MASK {
                // Cap until_ms to FAST_UNTIL_MS_MASK so reads and writes stay consistent on
                // the lock-free AtomicU64 fast path near the 40-bit boundary or long TTLs.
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

fn build_store(pem: &str) -> Result<X509Store> {
    build_store_with_cap(pem, max_ca_certs())
}

fn build_store_with_cap(pem: &str, max_certs: usize) -> Result<X509Store> {
    let max_certs = max_certs.clamp(1, MAX_CA_CERTS_CEILING);
    let max_pem_bytes = max_certs
        .saturating_mul(8192)
        .clamp(1024 * 1024, 16 * 1024 * 1024);
    ensure!(
        pem.len() <= max_pem_bytes,
        "client CA exceeds {max_pem_bytes} bytes"
    );
    let certs = X509::stack_from_pem(pem.as_bytes())?;
    ensure!(
        !certs.is_empty() && certs.len() <= max_certs,
        "client CA requires 1..={max_certs} certificates"
    );
    let mut builder = X509StoreBuilder::new()?;
    builder.set_flags(X509VerifyFlags::TRUSTED_FIRST)?;
    builder.set_purpose(openssl::x509::X509PurposeId::SSL_CLIENT)?;
    for cert in &certs {
        builder.add_cert(cert.clone())?;
    }
    Ok(builder.build())
}
pub fn peer(ssl: &SslRef) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
    let leaf = ssl.peer_certificate()?;
    let mut chain = Stack::new().ok()?;
    if let Some(certs) = ssl.peer_cert_chain() {
        for cert in certs {
            chain.push(cert.to_owned()).ok()?;
        }
    }
    Some(Arc::new(Peer::new(leaf, chain)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{
            X509Builder, X509NameBuilder,
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        },
    };

    fn build_test_cert(
        cn: &str,
        serial: u32,
        not_before: &Asn1Time,
        not_after: &Asn1Time,
        issuer: Option<(&openssl::x509::X509NameRef, &PKey<openssl::pkey::Private>)>,
        is_ca: bool,
    ) -> (X509, PKey<openssl::pkey::Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut nb = X509NameBuilder::new().unwrap();
        nb.append_entry_by_text("CN", cn).unwrap();
        let subject = nb.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&subject).unwrap();
        b.set_issuer_name(issuer.map_or(subject.as_ref(), |(n, _)| n))
            .unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(not_before).unwrap();
        b.set_not_after(not_after).unwrap();
        if is_ca {
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(KeyUsage::new().key_cert_sign().crl_sign().build().unwrap())
                .unwrap();
        } else {
            b.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
                .unwrap();
        }
        b.sign(issuer.map_or(&key, |(_, k)| k), MessageDigest::sha256())
            .unwrap();
        (b.build(), key)
    }

    fn make_long_lived_cert_pair(days: u32) -> (String, X509) {
        let nb = Asn1Time::days_from_now(0).unwrap();
        let na = Asn1Time::days_from_now(days).unwrap();
        let (ca, ca_key) = build_test_cert("LongLivedTestCA", 1, &nb, &na, None, true);
        let (leaf, _) = build_test_cert(
            "long-lived-client",
            2,
            &nb,
            &na,
            Some((ca.subject_name(), &ca_key)),
            false,
        );
        (String::from_utf8(ca.to_pem().unwrap()).unwrap(), leaf)
    }

    #[test]
    fn mtls_lockfree_cache_handles_long_lived_certs_and_40bit_boundary() {
        let (ca_pem, leaf) = make_long_lived_cert_pair(365 * 50);
        let mut policy = Policy {
            mode: Mode::Required,
            ..Default::default()
        };
        policy.set_ca(ca_pem).unwrap();
        let peer = Peer::new(leaf, Stack::new().unwrap());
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
        let (ca, _) = build_test_cert(
            "ExpiredRotatedCA",
            99,
            &Asn1Time::from_unix(1_500_000_000).unwrap(),
            &Asn1Time::from_unix(1_500_086_400).unwrap(),
            None,
            true,
        );
        String::from_utf8(ca.to_pem().unwrap()).unwrap()
    }

    #[test]
    fn mtls_expired_rotated_ca_does_not_disable_cache_and_cap_exceeds_64() {
        let (valid_ca_pem, leaf) = make_long_lived_cert_pair(365);
        let expired_ca_pem = make_expired_ca_pem();

        // Combining an expired rotated CA with the active CA in one trust bundle must NOT
        // zero out the verified-chain TTL or disable the lock-free verification cache.
        let combined = format!("{expired_ca_pem}{valid_ca_pem}");
        let mut policy = Policy {
            mode: Mode::Required,
            ..Default::default()
        };
        policy.set_ca(combined).unwrap();
        let peer = Peer::new(leaf, Stack::new().unwrap());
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

        // Verify shared X509Store attachment via SSL_set1_verify_cert_store works on OpenSSL Ssl.
        let ctx = openssl::ssl::SslContextBuilder::new(openssl::ssl::SslMethod::tls())
            .unwrap()
            .build();
        let mut ssl = openssl::ssl::Ssl::new(&ctx).unwrap();
        policy.configure(&mut ssl).unwrap();
        assert_eq!(
            ssl.verify_mode(),
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT
        );
        drop(ssl);
        // Shared store remains alive & valid after dropping Ssl instance.
        assert!(policy.authorize(Some(&peer)));
    }
}
