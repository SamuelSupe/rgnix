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
    atomic::{AtomicI64, AtomicU64, Ordering},
};

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);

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
pub struct Peer {
    pub leaf: X509,
    pub chain: Stack<X509>,
    verified_store_id: AtomicU64,
    verified_until_unix: AtomicI64,
}
impl Peer {
    pub fn new(leaf: X509, chain: Stack<X509>) -> Self {
        Self {
            leaf,
            chain,
            verified_store_id: AtomicU64::new(0),
            verified_until_unix: AtomicI64::new(0),
        }
    }
}
#[inline]
fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
fn min_remaining_secs(peer: &Peer) -> i64 {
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
        let store = store(&pem)?;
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
            ssl.set_verify_cert_store(store(pem)?)?;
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
        // P25: Lock-free per-connection verification cache keyed by monotonic store_id
        // and bounded by cert chain not_after (re-verifies at most every 60s or on rotation).
        let now = now_unix_secs();
        if self.store_id != 0
            && peer.verified_store_id.load(Ordering::Acquire) == self.store_id
            && now < peer.verified_until_unix.load(Ordering::Relaxed)
        {
            return true;
        }
        let Ok(mut context) = X509StoreContext::new() else {
            return false;
        };
        let ok = context
            .init(store, &peer.leaf, &peer.chain, |c| c.verify_cert())
            .unwrap_or(false);
        if ok && self.store_id != 0 {
            let ttl = min_remaining_secs(peer);
            if ttl > 1 {
                peer.verified_until_unix
                    .store(now.saturating_add(ttl - 1), Ordering::Relaxed);
                peer.verified_store_id
                    .store(self.store_id, Ordering::Release);
            }
        }
        ok
    }
}
fn store(pem: &str) -> Result<X509Store> {
    ensure!(pem.len() <= 1024 * 1024, "client CA exceeds 1 MiB");
    let certs = X509::stack_from_pem(pem.as_bytes())?;
    ensure!(
        !certs.is_empty() && certs.len() <= 64,
        "client CA requires 1..64 certificates"
    );
    let mut builder = X509StoreBuilder::new()?;
    builder.set_flags(X509VerifyFlags::TRUSTED_FIRST)?;
    builder.set_purpose(openssl::x509::X509PurposeId::SSL_CLIENT)?;
    for cert in certs {
        builder.add_cert(cert)?;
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
