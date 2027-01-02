//! L4 TCP & TLS Passthrough (SNI-based without TLS termination) proxy data plane.
use crate::runtime::{BackgroundService, Shared, ShutdownWatch as Sw};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock, atomic::*};
use std::{borrow::Cow, collections::*, hash::BuildHasher, net::SocketAddr as Sa, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, tcp::*};
use tokio::time::{Instant, timeout, timeout_at};
const MAX_TLS_RECORD_BYTES: usize = 16 * 1024;
const EMPTY: u32 = u32::MAX;

fn max_client_hello_bytes() -> usize {
    static BYTES: OnceLock<usize> = OnceLock::new();
    *BYTES.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_L4_MAX_CLIENT_HELLO_BYTES",
            16 * 1024usize,
            4096,
            64 * 1024,
        )
    })
}

fn max_connect_tries() -> usize {
    static TRIES: OnceLock<usize> = OnceLock::new();
    *TRIES.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_L4_MAX_CONNECT_TRIES", 3usize, 1, 32)
    })
}

fn idle_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_L4_IDLE_TIMEOUT_SECS",
            300u64,
            5,
            86_400,
        ))
    })
}

fn default_connect_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_L4_CONNECT_TIMEOUT_SECS",
            10u64,
            1,
            300,
        ))
    })
}

fn sni_handshake_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_L4_SNI_TIMEOUT_SECS",
            5u64,
            1,
            60,
        ))
    })
}
type Bes = Vec<(Option<String>, u32)>;
type Slots = Box<[(u64, u32, u32, u32)]>;
type OptU = Option<usize>;
type StdL = Mutex<Option<std::net::TcpListener>>;
type Idx = (Sa, L4Mode, Vec<L4Route>, SniTable, SniTable, OptU, OptU);
type Pr<'a> = ClientHelloParse<'a>;
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum L4Mode {
    #[default]
    None,
    TlsPassthrough,
    Tcp,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct L4Route {
    pub id: String,
    pub hostnames: Vec<String>,
    pub backends: Bes,
    pub connect_timeout: Duration,
}
impl L4Route {
    pub(crate) fn new(id: String, hostnames: Vec<String>, backends: Bes) -> Self {
        Self {
            id,
            hostnames,
            backends,
            connect_timeout: default_connect_timeout(),
        }
    }
    pub fn total_weight(&self) -> u64 {
        self.backends.iter().map(|(_, w)| u64::from(*w)).sum()
    }
    pub fn select_backend_at(&self, sample: u64) -> Option<&str> {
        let mut d = sample.checked_rem(self.total_weight())?;
        for (b, w) in &self.backends {
            let w = u64::from(*w);
            if d < w {
                return b.as_deref();
            }
            d -= w;
        }
        None
    }
    pub fn select_backend(&self) -> Option<String> {
        let t = self.total_weight();
        let m = t > 1 && self.backends.len() > 1;
        let s = m.then(|| rand::Rng::gen_range(&mut rand::thread_rng(), 0..t));
        self.select_backend_at(s.unwrap_or(0)).map(str::to_owned)
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct L4ListenerRoutes {
    pub mode: L4Mode,
    pub routes: Vec<L4Route>,
}
#[inline(always)]
fn hash_ci(seed: u64, mut b: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mix = |h: u64, v: u64| (h.rotate_left(5) ^ v).wrapping_mul(K);
    let mut h = seed ^ (b.len() as u64).wrapping_mul(K);
    while let Some((c, r)) = b.split_first_chunk::<8>() {
        let w = u64::from_ne_bytes(*c);
        let (hi, lo) = (!w & 0x8080_8080_8080_8080, w & 0x7f7f_7f7f_7f7f_7f7f);
        let a = lo.wrapping_add(0x3f3f_3f3f_3f3f_3f3f) & hi;
        let m = a & !(lo.wrapping_add(0x2525_2525_2525_2525) & hi);
        (h, b) = (mix(h, w | (m >> 2)), r);
    }
    b.iter()
        .for_each(|&c| h = mix(h, u64::from(c.to_ascii_lowercase())));
    h ^ (h >> 33)
}
#[inline(always)]
fn valid_host(b: &[u8]) -> bool {
    let ok = !b.is_empty() && b[0] != b'.' && *b.last().unwrap() != b'.';
    ok && !b.contains(&b'*') && !b.windows(2).any(|w| w == b"..")
}
#[derive(Debug, Default)]
struct SniTable(Slots, Box<[u8]>, usize, u64, u128, usize);
impl SniTable {
    fn build(es: &[(String, usize)], seed: u64) -> Self {
        let cap = (es.len() * 2).next_power_of_two().max(4);
        let (mask, mut slots) = (cap - 1, vec![(0, 0, 0, EMPTY); cap]);
        let (mut ar, mut lm, mut mn) = (vec![], 0u128, usize::MAX);
        for (k, r) in es {
            let (kb, h) = (k.as_bytes(), hash_ci(seed, k.as_bytes()));
            let mut i = (h as usize) & mask;
            while slots[i].3 != EMPTY {
                let (sh, o, l, _) = slots[i];
                if sh == h && &ar[o as usize..o as usize + l as usize] == kb {
                    break;
                }
                i = (i + 1) & mask;
            }
            if slots[i].3 == EMPTY {
                slots[i] = (h, ar.len() as u32, kb.len() as u32, *r as u32);
                ar.extend_from_slice(kb);
                (lm, mn) = (lm | (1u128 << kb.len().min(127)), mn.min(kb.len()));
            }
        }
        Self(slots.into(), ar.into(), mask, seed, lm, mn)
    }
    #[inline(always)]
    fn get_ci(&self, k: &[u8]) -> OptU {
        ((self.4 & (1u128 << k.len().min(127))) != 0).then_some(())?;
        let h = hash_ci(self.3, k);
        let mut i = (h as usize) & self.2;
        while self.0[i].3 != EMPTY {
            let (sh, o, l, r) = self.0[i];
            let sl = &self.1[o as usize..o as usize + l as usize];
            if sh == h && (sl == k || sl.eq_ignore_ascii_case(k)) {
                return Some(r as usize);
            }
            i = (i + 1) & self.2;
        }
        None
    }
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct L4Routing {
    pub listeners: BTreeMap<Sa, L4ListenerRoutes>,
    #[serde(skip)]
    index: Arc<OnceLock<Vec<Idx>>>,
}
impl L4Routing {
    fn build(&self) -> Vec<Idx> {
        let seed = hash_map::RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15u64);
        let mut out = Vec::with_capacity(self.listeners.len());
        for (&a, c) in &self.listeners {
            let (mut ex, mut wc, mut fb, mut tcp) = (vec![], vec![], None, None);
            if c.mode == L4Mode::TlsPassthrough {
                for (i, r) in c.routes.iter().enumerate() {
                    r.hostnames.is_empty().then(|| fb.get_or_insert(i));
                    for raw in &r.hostnames {
                        let p = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
                        match p.strip_prefix("*.") {
                            _ if p.is_empty() => _ = fb.get_or_insert(i),
                            Some(s) if valid_host(s.as_bytes()) => wc.push((s.into(), i)),
                            None if valid_host(p.as_bytes()) => ex.push((p, i)),
                            _ => {}
                        }
                    }
                }
            } else if c.mode == L4Mode::Tcp {
                tcp = c.routes.iter().position(|r| r.total_weight() > 0);
            }
            let (et, wt) = (SniTable::build(&ex, seed), SniTable::build(&wc, seed));
            out.push((a, c.mode, c.routes.clone(), et, wt, fb, tcp));
        }
        out
    }
    pub fn reindex(&mut self) {
        self.index = Arc::new(OnceLock::from(self.build()));
    }
    #[inline(always)]
    fn idx(&self, a: Sa) -> Option<&Idx> {
        let v = self.index.get_or_init(|| self.build());
        let one = v.first().filter(|l| v.len() == 1 && l.0 == a);
        one.or_else(|| v.iter().find(|l| l.0 == a))
    }
    #[inline(always)]
    pub fn match_tls(&self, l: Sa, sni: &str) -> Option<&L4Route> {
        let li = self.idx(l).filter(|li| li.1 == L4Mode::TlsPassthrough)?;
        let b = sni.as_bytes().strip_suffix(b".").unwrap_or(sni.as_bytes());
        if let Some(i) = li.3.get_ci(b) {
            return li.2.get(i);
        }
        if li.4.4 != 0 && b.len() > li.4.5 {
            for (d, &c) in b[..b.len() - li.4.5].iter().enumerate() {
                let hit = (c == b'.').then(|| li.4.get_ci(&b[d + 1..])).flatten();
                if let Some(i) = hit {
                    return li.2.get(if valid_host(&b[..d]) { i } else { li.5? });
                }
            }
        }
        li.2.get(li.5?)
    }
    #[inline(always)]
    pub fn match_tcp(&self, l: Sa) -> Option<&L4Route> {
        let li = self.idx(l)?;
        (li.1 == L4Mode::Tcp).then(|| li.2.get(li.6?))?
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ClientHelloParse<'a> {
    Complete(Option<Cow<'a, str>>),
    Incomplete,
    NotTls,
}
#[inline(always)]
fn ch_sni(ch: &[u8]) -> Option<Option<&str>> {
    fn u16s(b: &[u8]) -> Option<(usize, &[u8])> {
        Some((u16::from_be_bytes(*b.first_chunk::<2>()?) as usize, &b[2..]))
    }
    let sid = usize::from(*ch.get(34)?);
    let ok = ch[0] == 0x03 && (1..=3).contains(&ch[1]) && sid <= 32;
    let r = ok.then(|| ch.get(35 + sid..))??;
    let (cs, r) = u16s(r).filter(|&(n, _)| n >= 2 && n.is_multiple_of(2))?;
    let (&cm, r) = r.get(cs..)?.split_first().filter(|&(&c, _)| c > 0)?;
    let r = r.get(usize::from(cm)..)?;
    if r.is_empty() {
        return Some(None);
    }
    let (el, mut ex) = u16s(r)?;
    (el == ex.len()).then_some(())?;
    let (mut sni, mut seen) = (None, false);
    while let Some(([t0, t1, l0, l1], r)) = ex.split_first_chunk::<4>() {
        let (body, nxt) = r.split_at_checked(u16::from_be_bytes([*l0, *l1]) as usize)?;
        if [*t0, *t1] == [0, 0] {
            let (sl, mut b) = (!seen).then(|| u16s(body))??;
            (sl == b.len()).then_some(())?;
            seen = true;
            while let Some(([nt, n0, n1], r)) = b.split_first_chunk::<3>() {
                let (raw, en) = r.split_at_checked(u16::from_be_bytes([*n0, *n1]) as usize)?;
                if *nt == 0 {
                    (!raw.is_empty() && sni.is_none() && !raw.contains(&0)).then_some(())?;
                    sni = Some(std::str::from_utf8(raw).ok()?);
                }
                b = en;
            }
            b.is_empty().then_some(())?;
        }
        ex = nxt;
    }
    ex.is_empty().then_some(sni)
}
#[inline(always)]
fn parse_hs(hs: &[u8]) -> Pr<'_> {
    let Some((&[ht, h0, h1, h2], body)) = hs.split_first_chunk::<4>() else {
        return Pr::Incomplete;
    };
    let hl = ((h0 as usize) << 16) | (u16::from_be_bytes([h1, h2]) as usize);
    let ok = |ch| ch_sni(ch).map_or(Pr::NotTls, |s| Pr::Complete(s.map(Cow::Borrowed)));
    let v = ht == 0x01 && (38..=max_client_hello_bytes()).contains(&hl);
    let r = v.then(|| body.get(..hl).map_or(Pr::Incomplete, ok));
    r.unwrap_or(Pr::NotTls)
}
#[inline(always)]
fn read_rec(r: &[u8]) -> Result<&[u8], Pr<'static>> {
    let Some((&[t, v0, v1, n0, n1], rest)) = r.split_first_chunk::<5>() else {
        let bad = !r.is_empty()
            && (r[0] != 0x16 || (r.len() > 1 && r[1] != 0x03) || (r.len() > 2 && r[2] > 0x04));
        return Err(if bad { Pr::NotTls } else { Pr::Incomplete });
    };
    let n = u16::from_be_bytes([n0, n1]) as usize;
    let ok = t == 0x16 && v0 == 0x03 && v1 <= 0x04 && (1..=MAX_TLS_RECORD_BYTES).contains(&n);
    ok.then_some(()).ok_or(Pr::NotTls)?;
    rest.get(..n).ok_or(Pr::Incomplete)
}
#[cold]
#[inline(never)]
fn reassemble_ch(buf: &[u8], first: &[u8]) -> Result<Pr<'static>, Pr<'static>> {
    let max_ch = max_client_hello_bytes();
    let (mut acc, mut off) = (first.to_vec(), 5 + first.len());
    for _ in 1..16 {
        let rec = read_rec(&buf[off..])?;
        off += 5 + rec.len();
        let fit = acc.len() + rec.len() <= 4 + max_ch;
        fit.then_some(()).ok_or(Pr::NotTls)?;
        acc.extend_from_slice(rec);
        match parse_hs(&acc) {
            Pr::Complete(s) => return Ok(Pr::Complete(s.map(|v| Cow::Owned(v.into_owned())))),
            Pr::NotTls => return Ok(Pr::NotTls),
            Pr::Incomplete => {}
        }
    }
    Ok(Pr::NotTls)
}
/// Zero-panic RFC 5246/8446 ClientHello SNI extractor (zero-alloc 1-record fast path, <=16 recs / 16 KiB).
#[inline]
pub fn extract_client_hello_sni(buf: &[u8]) -> Pr<'_> {
    let run = |rec| match parse_hs(rec) {
        Pr::Incomplete => reassemble_ch(buf, rec).unwrap_or_else(|e| e),
        r => r,
    };
    read_rec(buf).map_or_else(|e| e, run)
}
fn relay_buf_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_L4_RELAY_BUF_BYTES",
            16 * 1024usize,
            4096,
            1024 * 1024,
        )
    })
}

pub(crate) struct Listener {
    shared: Arc<Shared>,
    addr: Sa,
    mode: L4Mode,
    socket: StdL,
    drain_timeout: Duration,
    pub(crate) worker: usize,
}
impl Listener {
    #[cfg(test)]
    pub fn bind(shared: Arc<Shared>, addr: Sa, mode: L4Mode) -> Result<Self> {
        let l = std::net::TcpListener::bind(addr).with_context(|| format!("L4 {addr}"))?;
        l.set_nonblocking(true)?;
        Ok(Self {
            shared,
            addr,
            mode,
            socket: Mutex::new(Some(l)),
            drain_timeout: Duration::from_secs(25),
            worker: 0,
        })
    }

    pub(crate) fn bind_workers(
        shared: Arc<Shared>,
        addr: Sa,
        mode: L4Mode,
        limits: &crate::runtime::Limits,
    ) -> Result<Vec<Self>> {
        let count = limits.threads.max(1);
        let drain_timeout = Duration::from_secs(limits.shutdown_timeout_seconds.max(1));
        let mut listeners = Vec::with_capacity(count);
        #[cfg(target_os = "linux")]
        let mut bind_addr = addr;
        for worker in 0..count {
            #[cfg(target_os = "linux")]
            let socket = {
                let s = socket2::Socket::new(
                    socket2::Domain::for_address(addr),
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                s.set_reuse_address(true)?;
                s.set_reuse_port(worker > 0)?;
                s.set_nonblocking(true)?;
                s.bind(&bind_addr.into())
                    .with_context(|| format!("L4 {bind_addr}"))?;
                s.set_reuse_port(count > 1)?;
                s.listen(crate::proxy::hyper::listen_backlog())?;
                let l = std::net::TcpListener::from(s);
                bind_addr = l.local_addr()?;
                l
            };
            #[cfg(not(target_os = "linux"))]
            let socket = if let Some(first) = listeners.first() {
                let first: &Self = first;
                first.socket.lock().unwrap().as_ref().unwrap().try_clone()?
            } else {
                let l = std::net::TcpListener::bind(addr).with_context(|| format!("L4 {addr}"))?;
                l.set_nonblocking(true)?;
                l
            };
            listeners.push(Self {
                shared: shared.clone(),
                addr,
                mode,
                socket: Mutex::new(Some(socket)),
                drain_timeout,
                worker,
            });
        }
        Ok(listeners)
    }
}
#[async_trait::async_trait]
impl BackgroundService for Listener {
    async fn start(&self, mut stop: Sw) {
        let sl = self.socket.lock().ok().and_then(|mut g| g.take());
        if let Some(l) = sl.and_then(|l| TcpListener::from_std(l).ok()) {
            let mut tasks = tokio::task::JoinSet::new();
            let drain_timeout = self.drain_timeout;
            let mut accept_backoff_ms = 10u64;
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                    res = l.accept() => match res {
                        Ok((s, peer)) => {
                            accept_backoff_ms = 10;
                            if self.shared.publication_failed() {
                                continue;
                            }
                            let Ok(lease) = self.shared.hyper_admission.acquire(self.addr, peer.ip()) else {
                                continue;
                            };
                            let _ = s.set_nodelay(true);
                            let client_ip = crate::identity::canonical_ip(peer.ip());
                            let (sh, a, m, st) = (self.shared.clone(), self.addr, self.mode, stop.clone());
                            tasks.spawn(async move {
                                let _lease = lease;
                                handle(sh, a, m, s, client_ip, st, &_lease, drain_timeout).await;
                            });
                        }
                        Err(err) => {
                            log::warn!("L4 listener {} accept error: {err}", self.addr);
                            tokio::time::sleep(Duration::from_millis(accept_backoff_ms)).await;
                            accept_backoff_ms = (accept_backoff_ms * 2).min(200);
                        }
                    }
                }
            }
            drop(l);
            let _ = tokio::time::timeout(
                drain_timeout.saturating_add(Duration::from_secs(1)),
                async { while tasks.join_next().await.is_some() {} },
            )
            .await;
            tasks.abort_all();
        }
    }
}
async fn relay(mut r: ReadHalf<'_>, mut w: WriteHalf<'_>, act: &AtomicBool) -> Result<(), ()> {
    let idle = idle_timeout();
    let mut b = vec![0u8; relay_buf_bytes()];
    loop {
        match timeout(idle, r.read(&mut b)).await {
            Ok(Ok(0)) => {
                let _ = w.shutdown().await;
                return Ok(());
            }
            Ok(Ok(n)) => {
                act.store(true, Ordering::Relaxed);
                let ok = matches!(timeout(idle, w.write_all(&b[..n])).await, Ok(Ok(())));
                ok.then_some(()).ok_or(())?;
            }
            Err(_) if act.swap(false, Ordering::Relaxed) => {}
            _ => return Err(()),
        }
    }
}
#[allow(clippy::too_many_arguments)]
async fn handle(
    sh: Arc<Shared>,
    a: Sa,
    m: L4Mode,
    mut ds: TcpStream,
    client_ip: std::net::IpAddr,
    mut s: Sw,
    admission: &crate::proxy::hyper::admission::Lease,
    drain_timeout: Duration,
) -> Option<()> {
    if sh.publication_failed() || *s.borrow() {
        return None;
    }
    let (mut init, mut sni) = (vec![], None);
    if m == L4Mode::TlsPassthrough {
        let (dl, mut tmp) = (Instant::now() + sni_handshake_timeout(), [0u8; 2048]);
        sni = loop {
            match extract_client_hello_sni(&init) {
                Pr::Complete(v) => break v.map(Cow::into_owned),
                Pr::NotTls => return None,
                Pr::Incomplete => {
                    let cap = (4 + max_client_hello_bytes() + 80)
                        .saturating_sub(init.len())
                        .min(tmp.len());
                    let n = tokio::select! {
                        _ = s.changed() => return None,
                        res = timeout_at(dl, ds.read(&mut tmp[..cap])) => res.ok()?.ok()?,
                    };
                    (n > 0 && cap > 0).then(|| init.extend_from_slice(&tmp[..n]))?;
                }
            }
        };
    }
    if sh.publication_failed() {
        return None;
    }
    let snap = sh.snapshot.load_full();
    let rt = match m {
        L4Mode::TlsPassthrough => snap.l4.match_tls(a, sni.as_deref().unwrap_or(""))?,
        L4Mode::Tcp => snap.l4.match_tcp(a)?,
        L4Mode::None => return None,
    };
    let (t, d) = (rt.connect_timeout, default_connect_timeout());
    let to = if t.is_zero() { d } else { t };
    let (pri, mut conn) = (rt.select_backend()?, None);
    let alt = |x: &&(Option<String>, u32)| x.1 > 0 && x.0.as_deref() != Some(&pri);
    let rest = rt.backends.iter().filter(alt);
    let client_key = client_ip.to_string();
    'dial: for k in std::iter::once(pri.as_str()).chain(rest.filter_map(|(b, _)| b.as_deref())) {
        let b_opt = snap.backends.get(k);
        if let Some(be) = b_opt.filter(|b| k == pri || b.is_healthy_for_routing()) {
            let (mut tried, max) = (vec![], be.endpoint_count().clamp(1, max_connect_tries()));
            while tried.len() < max
                && let Some(lease) = be.select_excluding(&client_key, &tried)
            {
                let res = tokio::select! {
                    _ = s.changed() => return None,
                    res = timeout(to, TcpStream::connect(lease.address)) => res,
                };
                let (mf, ft) = (sh.upstream_max_fails, sh.upstream_fail_timeout);
                be.record_result(lease.address, !matches!(res, Ok(Ok(_))), mf, ft);
                if let Ok(Ok(us)) = res {
                    conn = Some((lease, us));
                    break 'dial;
                }
                tried.push(lease.address);
            }
        }
    }
    let (_lease, mut us) = conn?;
    let _ = us.set_nodelay(true);
    tokio::select! {
        _ = s.changed() => return None,
        res = timeout(to, us.write_all(&init)) => res.ok()?.ok()?,
    }
    admission.established();
    let (act, (dr, dw), (ur, uw)) = (AtomicBool::new(false), ds.split(), us.split());
    let mut io = std::pin::pin!(async {
        let _ = tokio::try_join!(relay(dr, uw, &act), relay(ur, dw, &act));
    });
    tokio::select! { _ = &mut io => {}, _ = s.changed() => { let _ = timeout(drain_timeout, io).await; } }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello_packet(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = Vec::new();
        hs.push(0x01);
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);
        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_sni_from_raw_tls_client_hello_and_handles_fragmentation() {
        let pkt = build_client_hello_packet("db.prod.example.test");
        assert_eq!(
            extract_client_hello_sni(&pkt[..10]),
            ClientHelloParse::Incomplete
        );
        assert_eq!(
            extract_client_hello_sni(&pkt),
            ClientHelloParse::Complete(Some(Cow::Borrowed("db.prod.example.test")))
        );
        assert_eq!(
            extract_client_hello_sni(b"GET / HTTP/1.1\r\n"),
            ClientHelloParse::NotTls
        );
    }

    #[tokio::test]
    async fn tls_passthrough_routes_by_sni_without_terminating_tls() {
        let spawn_echo = |tag: &'static [u8]| async move {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 512];
                    let n = s.read(&mut buf).await.unwrap();
                    let _ = s.write_all(tag).await;
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
            addr
        };
        let be_a = spawn_echo(b"BACKEND_A:").await;
        let be_b = spawn_echo(b"BACKEND_B:").await;
        let l4_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let l4_addr = l4_sock.local_addr().unwrap();
        drop(l4_sock);

        let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
        snap.l4_ports
            .insert((L4Mode::TlsPassthrough, l4_addr.port()), l4_addr);
        snap.backends.insert(
            "be_a".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: be_a,
                    weight: 1,
                }],
                false,
                "a".into(),
                "a".into(),
            )),
        );
        snap.backends.insert(
            "be_b".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: be_b,
                    weight: 1,
                }],
                false,
                "b".into(),
                "b".into(),
            )),
        );
        snap.l4.listeners.insert(
            l4_addr,
            L4ListenerRoutes {
                mode: L4Mode::TlsPassthrough,
                routes: vec![
                    L4Route {
                        id: "r-a".into(),
                        hostnames: vec!["alpha.example.test".into()],
                        backends: vec![(Some("be_a".into()), 1)],
                        connect_timeout: Duration::from_secs(2),
                    },
                    L4Route {
                        id: "r-b".into(),
                        hostnames: vec!["*.wild.test".into()],
                        backends: vec![(Some("be_b".into()), 1)],
                        connect_timeout: Duration::from_secs(2),
                    },
                ],
            },
        );

        let shared = Shared::for_test(snap);
        let listener = Listener::bind(shared, l4_addr, L4Mode::TlsPassthrough).unwrap();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(async move { listener.start(shut_rx).await });

        let pkt_a = build_client_hello_packet("alpha.example.test");
        let mut c1 = TcpStream::connect(l4_addr).await.unwrap();
        c1.write_all(&pkt_a).await.unwrap();
        let mut resp1 = vec![0u8; 512];
        let n1 = c1.read(&mut resp1).await.unwrap();
        assert!(resp1[..n1].starts_with(b"BACKEND_A:"));
        assert_eq!(&resp1[10..n1], pkt_a.as_slice());

        let pkt_b = build_client_hello_packet("foo.wild.test");
        let mut c2 = TcpStream::connect(l4_addr).await.unwrap();
        c2.write_all(&pkt_b).await.unwrap();
        let mut resp2 = vec![0u8; 512];
        let n2 = c2.read(&mut resp2).await.unwrap();
        assert!(resp2[..n2].starts_with(b"BACKEND_B:"));
        assert_eq!(&resp2[10..n2], pkt_b.as_slice());

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn l4_uses_admission_not_l7_budget_honors_publication_failed_and_drains_cleanly() {
        let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = up.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf).await
                        && n > 0
                    {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                    // Keep stream open until peer closes so we can verify permits while active.
                    let _ = s.read(&mut buf).await;
                });
            }
        });

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let l4_addr = probe.local_addr().unwrap();
        drop(probe);

        let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
        snap.l4_ports.insert((L4Mode::Tcp, l4_addr.port()), l4_addr);
        snap.backends.insert(
            "tcp_be".into(),
            Arc::new(crate::backend::Backend::new(
                vec![crate::model::Endpoint {
                    address: up_addr,
                    weight: 1,
                }],
                false,
                "tcp".into(),
                "tcp".into(),
            )),
        );
        snap.l4.listeners.insert(
            l4_addr,
            L4ListenerRoutes {
                mode: L4Mode::Tcp,
                routes: vec![L4Route {
                    id: "r-tcp".into(),
                    hostnames: vec![],
                    backends: vec![(Some("tcp_be".into()), 1)],
                    connect_timeout: Duration::from_secs(2),
                }],
            },
        );

        let shared = Shared::for_test(snap);
        let l7_before = shared.requests.available_permits();
        let listener = Listener::bind(shared.clone(), l4_addr, L4Mode::Tcp).unwrap();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(async move { listener.start(shut_rx).await });

        // 1. Active L4 connection must consume hyper_admission, NOT L7 RequestBudget (`shared.requests`).
        let mut c1 = TcpStream::connect(l4_addr).await.unwrap();
        c1.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        c1.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        assert_eq!(
            shared.requests.available_permits(),
            l7_before,
            "L4 stream must not consume global L7 RequestBudget permits"
        );
        assert_eq!(shared.telemetry.traffic.hyper_connections.get(), 1);
        assert_eq!(shared.telemetry.traffic.hyper_pending.get(), 0);

        // 2. When controller publication has failed, L4 must fail closed immediately.
        shared.reject_controller_publication(
            "gateway",
            &anyhow::anyhow!("revoked route publish failed"),
        );
        let mut c2 = TcpStream::connect(l4_addr).await.unwrap();
        let mut buf = Vec::new();
        let n = timeout(Duration::from_secs(1), c2.read_to_end(&mut buf))
            .await
            .expect("L4 connection must close immediately when publication_failed")
            .unwrap();
        assert_eq!(n, 0);

        // 3. Closing c1 and sending shutdown drains the JoinSet cleanly.
        drop(c1);
        let _ = shut_tx.send(true);
        timeout(Duration::from_secs(2), srv)
            .await
            .expect("L4 listener must drain cleanly on shutdown")
            .unwrap();
        assert_eq!(shared.telemetry.traffic.hyper_connections.get(), 0);
        up_task.abort();
    }

    #[test]
    fn l4_bind_workers_shards_across_threads_and_honors_shutdown_timeout() {
        let mut snap = crate::model::RuntimeSnapshot::empty(vec![]);
        snap.ready = true;
        let shared = Shared::for_test(snap);
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let mut limits = crate::runtime::Limits::for_test();
        limits.threads = 2;
        limits.shutdown_timeout_seconds = 42;
        let listeners = Listener::bind_workers(shared, addr, L4Mode::Tcp, &limits).unwrap();
        assert_eq!(listeners.len(), 2);
        assert_eq!(listeners[0].worker, 0);
        assert_eq!(listeners[1].worker, 1);
        assert_eq!(listeners[0].drain_timeout, Duration::from_secs(42));
        assert_eq!(listeners[1].drain_timeout, Duration::from_secs(42));
    }
}
