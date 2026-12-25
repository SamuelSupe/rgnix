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
use std::{
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);

fn monotonic_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128) as u64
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
    #[serde(skip)]
    pub(crate) ca_certs: Option<Arc<Vec<X509>>>,
}
impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientTls")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}
const FAST_STORE_ID_MAX: u64 = (1u64 << 24) - 1;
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
fn min_remaining_secs(peer: &Peer, ca_certs: Option<&[X509]>) -> i64 {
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
    check(&peer.leaf);
    for cert in &peer.chain {
        check(cert);
    }
    if let Some(cas) = ca_certs {
        for ca in cas {
            check(ca);
        }
    }
    min_secs.clamp(0, 60)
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
    // OpenSSL SSL_set1_verify_cert_store(s, st) == SSL_ctrl(s, SSL_CTRL_SET_VERIFY_CERT_STORE=106, 1, st)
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
        let (store, certs) = build_store(&pem)?;
        self.ca_pem = Some(pem);
        self.store = Some(Arc::new(store));
        self.ca_certs = Some(Arc::new(certs));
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
            ssl.set_verify_cert_store(build_store(pem)?.0)?;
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
        // Per-connection verification cache keyed by monotonic store_id and bounded by both
        // peer chain and CA trust-anchor not_after. Lock-free AtomicU64 packs (store_id:24, until_ms:40)
        // for multiplexed H2/H3 streams, with Mutex fallback if store_id or uptime ever exceed bounds.
        let now_ns = monotonic_ns();
        let now_ms = now_ns / 1_000_000;
        if self.store_id != 0 {
            if self.store_id <= FAST_STORE_ID_MAX && now_ms <= FAST_UNTIL_MS_MASK {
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
        let ok = context
            .init(store, &peer.leaf, &peer.chain, |c| c.verify_cert())
            .unwrap_or(false);
        if ok && self.store_id != 0 {
            let ttl = min_remaining_secs(peer, self.ca_certs.as_deref().map(Vec::as_slice));
            if ttl > 1 {
                let delta_ms = ((ttl - 1) as u64).saturating_mul(1_000);
                let until_ms = now_ms.saturating_add(delta_ms);
                if self.store_id <= FAST_STORE_ID_MAX && until_ms <= FAST_UNTIL_MS_MASK {
                    peer.verified_fast
                        .store((self.store_id << 40) | until_ms, Ordering::Release);
                } else {
                    let delta_ns = ((ttl - 1) as u64).saturating_mul(1_000_000_000);
                    let mut cache = peer.verified.lock().unwrap_or_else(|e| e.into_inner());
                    *cache = (self.store_id, now_ns.saturating_add(delta_ns));
                }
            }
        }
        ok
    }
}
fn build_store(pem: &str) -> Result<(X509Store, Vec<X509>)> {
    ensure!(pem.len() <= 1024 * 1024, "client CA exceeds 1 MiB");
    let certs = X509::stack_from_pem(pem.as_bytes())?;
    ensure!(
        !certs.is_empty() && certs.len() <= 64,
        "client CA requires 1..64 certificates"
    );
    let mut builder = X509StoreBuilder::new()?;
    builder.set_flags(X509VerifyFlags::TRUSTED_FIRST)?;
    builder.set_purpose(openssl::x509::X509PurposeId::SSL_CLIENT)?;
    for cert in &certs {
        builder.add_cert(cert.clone())?;
    }
    Ok((builder.build(), certs))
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
