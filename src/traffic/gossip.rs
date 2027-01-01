//! Soft-consistent distributed rate limiting over HMAC-SHA256 UDP Gossip (`RGL1`).
use crate::defense::gossip::{ct_eq, derive_subkey, hmac_sha256};
use std::sync::{Mutex, atomic::Ordering::*, atomic::*};
pub const RATE_GOSSIP_MAGIC: [u8; 4] = *b"RGL1";
pub const MAX_ENTRIES_PER_PACKET: usize = 32;
pub(crate) const MAX_RATE_VALUE: u32 = 1_000_000;
const M: u32 = MAX_RATE_VALUE;
const K: u64 = 0x9e37_79b9_7f4a_7c15;
type D = RateGossipDelta;
type Pkt = DecodedRatePacket;
type Err = RateDecodeError;
type Slot = [AtomicU64; 4];
macro_rules! check { ($($c:expr => $e:expr;)+) => { $(if !$c { return Err($e); })+ }; }
macro_rules! fns {
    ($($(#[$a:meta])* $v:vis fn $f:ident($($p:tt)*) $(-> $r:ty)? => $e:expr;)*) => {
        $($(#[$a])* $v fn $f($($p)*) $(-> $r)? { $e })*
    };
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateGossipDelta {
    pub key: (u64, u64),
    pub hits: u32,
    pub per_second: u32,
    pub burst: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedRatePacket {
    pub origin_id: u64,
    pub seq: u64,
    pub ts_unix: u64,
    pub entries: Vec<D>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateDecodeError {
    Malformed,
    InvalidMac,
    StaleTimestamp,
    SelfOrigin,
}
#[repr(align(128))]
struct Gate(AtomicUsize);
static NTID: AtomicUsize = AtomicUsize::new(0);
thread_local! { static TID: usize = NTID.fetch_add(1, Relaxed) & 63; }
/// Lock-free open-addressed 4096-key hit accumulator with zero hot-key amplification.
pub struct PendingRateDeltas(Box<[Slot]>, [Gate; 64], AtomicBool, Mutex<Vec<u16>>);
impl Default for PendingRateDeltas {
    fns! { fn default() -> Self => Self((0..8192).map(|_| Slot::default()).collect(), std::array::from_fn(|_| Gate(0.into())), false.into(), Mutex::default()); }
}
impl PendingRateDeltas {
    fns! {
        #[inline] fn hit(&self, mut i: usize, k: (u64, u64), rb: u64, o: Ordering) -> Option<usize> => loop {
            let s = &self.0[i];
            match s[0].load(o) {
                0 => return Some(i),
                m if s[1].load(Relaxed) == k.0 && s[2].load(Relaxed) == k.1 => { s[3].fetch_add(1, Relaxed); (m != rb).then(|| s[0].store(rb, Release)); return None; }
                _ => i = (i + 1) & 8191,
            }
        };
        #[inline] pub fn record_hit(&self, key: (u64, u64), per_second: u32, burst: u32) => {
            let ((r, b), h) = ((per_second.min(M), burst.min(M)), ((key.0.rotate_left(17) ^ key.1).wrapping_mul(K) >> 51) as usize);
            if r > 0 && b > 0 {
                let (rb, g) = ((u64::from(r) << 32) | u64::from(b), &self.1[TID.with(|&t| t)]);
                g.0.fetch_add(1, SeqCst);
                let miss = self.2.load(SeqCst) || self.hit(h, key, rb, Acquire).is_some();
                g.0.fetch_sub(1, Release);
                miss.then(|| self.insert(h, key, rb));
            }
        };
        #[cold] fn insert(&self, h: usize, k: (u64, u64), rb: u64) => {
            let mut occ = self.3.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = self.hit(h, k, rb, Relaxed).filter(|_| occ.len() < 4096) {
                let s = &self.0[i];
                let _ = [(1, k.0), (2, k.1), (3, 1)].map(|(j, v)| s[j].store(v, Relaxed));
                s[0].store(rb, Release);
                occ.push(i as u16);
            }
        };
        pub fn drain_batches(&self) -> Vec<Vec<D>> => {
            let (mut all, mut occ) = (Vec::new(), self.3.lock().unwrap_or_else(|e| e.into_inner()));
            if !occ.is_empty() {
                self.2.store(true, SeqCst);
                while self.1.iter().any(|g| g.0.load(SeqCst) != 0) { std::hint::spin_loop(); }
                for idx in occ.drain(..) {
                    let s = &self.0[idx as usize];
                    let (m, mut h, k) = (s[0].swap(0, Relaxed), s[3].swap(0, Relaxed), (s[1].load(Relaxed), s[2].load(Relaxed)));
                    while h > 0 { let d = h.min(u64::from(M)) as u32; all.push(mk(k, d, (m >> 32) as u32, m as u32)); h -= u64::from(d); }
                }
                self.2.store(false, Release);
            }
            drop(occ);
            all.chunks(32).map(<[_]>::to_vec).collect()
        };
    }
}
fns! {
    pub fn derive_rate_limit_gossip_key(m: &[u8; 32]) -> [u8; 32] => derive_subkey(m, b"rgnix:ratelimit:gossip:v1");
    pub(crate) fn mk(key: (u64, u64), hits: u32, per_second: u32, burst: u32) -> D => D { key, hits, per_second, burst };
    pub fn encode_rate_packet(k: &[u8; 32], o: u64, seq: u64, ts: u64, xs: &[D]) -> Vec<u8> => {
        let mut b = Vec::with_capacity(62 + xs.len().min(32) * 28);
        b.extend(RATE_GOSSIP_MAGIC);
        let _ = [ts, o, seq].map(|w| b.extend(w.to_be_bytes()));
        b.extend([0, 0]);
        let (mut n, ok) = (0u16, |e: &&D| e.hits > 0 && e.per_second > 0 && e.burst > 0);
        for e in xs.iter().filter(ok).take(32) {
            let _ = [e.key.0, e.key.1].map(|w| b.extend(w.to_be_bytes()));
            let _ = [e.hits, e.per_second, e.burst].map(|d| b.extend(d.min(M).to_be_bytes()));
            n += 1;
        }
        if seq == 0 || n == 0 { return Vec::new(); }
        b[28..30].copy_from_slice(&n.to_be_bytes());
        b.extend(hmac_sha256(k, &b));
        b
    };
    pub fn encode_rate_keepalive(k: &[u8; 32], o: u64, seq: u64, ts: u64) -> Vec<u8> => {
        if seq == 0 { return Vec::new(); }
        let mut b = Vec::with_capacity(62);
        b.extend(RATE_GOSSIP_MAGIC);
        let _ = [ts, o, seq].map(|w| b.extend(w.to_be_bytes()));
        b.extend([0, 0]);
        b.extend(hmac_sha256(k, &b));
        b
    };
    pub fn decode_rate_packet(k: &[u8; 32], loc: u64, now: u64, r: &[u8]) -> Result<Pkt, Err> => {
        use RateDecodeError::*;
        let (w64, w32) = (|s: &[u8]| u64::from_be_bytes(s.try_into().unwrap()), |s: &[u8]| u32::from_be_bytes(s.try_into().unwrap()));
        check! { r.len() >= 62 && r[..4] == RATE_GOSSIP_MAGIC => Malformed; }
        let n = u16::from_be_bytes([r[28], r[29]]) as usize;
        let body = 30 + n * 28;
        check! { n <= 32 && r.len() == body + 32 => Malformed; ct_eq(&r[body..], &hmac_sha256(k, &r[..body])) => InvalidMac; }
        let (ts_unix, origin_id, seq) = (w64(&r[4..12]), w64(&r[12..20]), w64(&r[20..28]));
        check! { origin_id != loc => SelfOrigin; seq != 0 => Malformed; ts_unix.abs_diff(now) <= crate::defense::gossip::max_clock_skew_secs() => StaleTimestamp; }
        let entries = r[30..body].as_chunks::<28>().0.iter().map(|c| {
            let (h, p, b) = (w32(&c[16..20]), w32(&c[20..24]), w32(&c[24..28]));
            check! { [h, p, b].iter().all(|v| (1..=M).contains(v)) => Malformed; }
            Ok(mk((w64(&c[..8]), w64(&c[8..16])), h, p, b))
        }).collect::<Result<_, _>>()?;
        Ok(Pkt { origin_id, seq, ts_unix, entries })
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_gossip_packet_roundtrips_and_rejects_tampering_and_stale() {
        let key = derive_rate_limit_gossip_key(&[0x11u8; 32]);
        let deltas = vec![
            RateGossipDelta {
                key: (0xdead_beef, 0xcafe_babe),
                hits: 15,
                per_second: 100,
                burst: 200,
            },
            RateGossipDelta {
                key: (1, 2),
                hits: 3,
                per_second: 50,
                burst: 50,
            },
        ];
        let mut pkt = encode_rate_packet(&key, 42, 7, 1_700_000_000, &deltas);
        let decoded = decode_rate_packet(&key, 99, 1_700_000_010, &pkt).unwrap();
        assert_eq!(
            (decoded.origin_id, decoded.seq, decoded.entries),
            (42, 7, deltas)
        );
        assert_eq!(
            decode_rate_packet(&key, 42, 1_700_000_010, &pkt),
            Err(RateDecodeError::SelfOrigin)
        );
        assert_eq!(
            decode_rate_packet(&key, 99, 1_700_000_200, &pkt),
            Err(RateDecodeError::StaleTimestamp)
        );
        pkt[35] ^= 0xff;
        assert_eq!(
            decode_rate_packet(&key, 99, 1_700_000_010, &pkt),
            Err(RateDecodeError::InvalidMac)
        );
    }
}
