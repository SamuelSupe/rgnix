//! Zero-dependency HMAC-SHA256 primitives, stateless canary cookie tripwire,
//! and multi-replica UDP taint gossip sync across sibling Gateway Pods.

use super::taint::{IpKey, MAX_TAINT_TTL, TaintLevel, TaintScope, TaintTable};
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::Path,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, sync::mpsc};

pub const DEFAULT_GOSSIP_PORT: u16 = 9443;
pub const GOSSIP_PACKET_LEN: usize = 96;
pub const GOSSIP_EXT_PACKET_LEN: usize = 105;
pub const GOSSIP_V1_PACKET_LEN: usize = 88;
const GOSSIP_BODY_LEN: usize = 64;
const GOSSIP_EXT_BODY_LEN: usize = 73;
const GOSSIP_V1_BODY_LEN: usize = 56;
const GOSSIP_MAGIC: [u8; 4] = *b"RGT2";
const GOSSIP_EXT_MAGIC: [u8; 4] = *b"RGT3";
const GOSSIP_V1_MAGIC: [u8; 4] = *b"RGT1";
const MAX_CLOCK_SKEW_SECS: u64 = 60;
const MAX_REPLAY_ORIGINS: usize = 4096;
const MAX_LEGACY_REPLAY_ENTRIES: usize = 4096;
const LEGACY_PEER_TTL: Duration = Duration::from_secs(600);
const REPLAY_SEQ_WINDOW: u64 = 256;
const GOSSIP_CHANNEL_CAP: usize = 2048;
const MAX_INVALID_PER_SRC_PER_SEC: u32 = 200;
const MAX_GLOBAL_INVALID_PER_SEC: u32 = 2_000;
const MAX_TRACKED_INVALID_SRCS: usize = 128;

pub(crate) fn max_clock_skew_secs() -> u64 {
    static SKEW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SKEW.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_GOSSIP_MAX_CLOCK_SKEW_SECS",
            MAX_CLOCK_SKEW_SECS,
            5,
            3600,
        )
    })
}

fn replay_window_secs() -> u64 {
    max_clock_skew_secs().saturating_mul(2).saturating_add(5)
}

fn max_replay_origins() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_GOSSIP_MAX_REPLAY_ORIGINS",
            MAX_REPLAY_ORIGINS,
            64,
            131_072,
        )
    })
}

fn gossip_channel_cap() -> usize {
    static CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_GOSSIP_CHANNEL_CAP",
            GOSSIP_CHANNEL_CAP,
            64,
            65_536,
        )
    })
}

/// RFC 2104 HMAC-SHA256 built directly over `sha2::Sha256` (zero extra dependencies).
pub fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[msg])
}

/// Arbitrary-key-length RFC 2104 HMAC-SHA256 (zero heap allocation, shared with Wasm v2 host ABI).
#[inline]
pub(crate) fn hmac_sha256_any_key(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    hmac_sha256_block(&key_block, &[msg])
}

/// Multi-slice RFC 2104 HMAC-SHA256 (avoids temporary heap `format!` allocations).
fn hmac_sha256_slices(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    key_block[..32].copy_from_slice(key);
    hmac_sha256_block(&key_block, parts)
}

#[inline]
fn hmac_sha256_block(key_block: &[u8; 64], parts: &[&[u8]]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time byte-slice equality.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[inline]
pub fn now_unix_secs() -> u64 {
    crate::controls::now_unix_secs().max(0) as u64
}

/// Loads a shared defense cluster secret file (32..=4096 bytes) and hashes it to a 32B key.
pub fn load_cluster_secret(path: &Path) -> Result<[u8; 32]> {
    let raw = crate::controls::read_bounded(path, 4098)
        .with_context(|| format!("read defense cluster secret {}", path.display()))?;
    let bytes = match std::str::from_utf8(&raw) {
        Ok(text) => text.trim().as_bytes(),
        Err(_) => raw.as_slice(),
    };
    ensure!(
        (32..=4096).contains(&bytes.len()),
        "defense cluster secret must be 32..=4096 bytes"
    );
    Ok(Sha256::digest(bytes).into())
}

/// Derives a domain-separated 32-byte subkey from the cluster master secret.
pub fn derive_subkey(master: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    hmac_sha256(master, domain)
}

pub fn derive_gossip_key(master: &[u8; 32]) -> [u8; 32] {
    derive_subkey(master, b"rgnix:defense:gossip:v1")
}

pub fn derive_canary_key(master: &[u8; 32]) -> [u8; 32] {
    derive_subkey(master, b"rgnix:defense:canary:v1")
}

// ---------------------------------------------------------------------------
// Stateless HMAC-Signed Canary Cookie Tripwire (Cross-IP Attacker Tracking)
// ---------------------------------------------------------------------------

pub const CANARY_PREFIX: &str = "cnry_";
const MAX_CANARY_TS: u64 = (1u64 << 48) - 1;

pub(crate) fn canary_prefix() -> &'static str {
    static PREFIX: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PREFIX
        .get_or_init(|| {
            std::env::var("RGNIX_DEFENSE_CANARY_PREFIX")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| {
                    (2..=24).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
                .unwrap_or_else(|| CANARY_PREFIX.to_owned())
        })
        .as_str()
}

/// Mints a stateless HMAC-SHA256 signed canary cookie value: `<prefix><ts12>_<nonce16>_<mac16>`.
pub fn sign_canary_token(secret: &[u8; 32], cookie_name: &str, now_unix: u64) -> String {
    sign_canary_token_with_prefix(secret, cookie_name, now_unix, canary_prefix())
}

pub fn sign_canary_token_with_prefix(
    secret: &[u8; 32],
    cookie_name: &str,
    now_unix: u64,
    prefix: &str,
) -> String {
    let nonce: u64 = rand::random();
    sign_canary_token_with_nonce_and_prefix(secret, cookie_name, now_unix, nonce, prefix)
}

#[inline]
fn fmt_hex_lower(val: u64, out: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = (n - 1 - i) * 4;
        *slot = HEX[((val >> shift) & 0xf) as usize];
    }
}

pub fn sign_canary_token_with_nonce(
    secret: &[u8; 32],
    cookie_name: &str,
    now_unix: u64,
    nonce: u64,
) -> String {
    sign_canary_token_with_nonce_and_prefix(secret, cookie_name, now_unix, nonce, canary_prefix())
}

pub fn sign_canary_token_with_nonce_and_prefix(
    secret: &[u8; 32],
    cookie_name: &str,
    now_unix: u64,
    nonce: u64,
    prefix: &str,
) -> String {
    let ts = now_unix.min(MAX_CANARY_TS);
    let mut ts_buf = [0u8; 12];
    let mut nonce_buf = [0u8; 16];
    fmt_hex_lower(ts, &mut ts_buf);
    fmt_hex_lower(nonce, &mut nonce_buf);
    let mac = hmac_sha256_slices(
        secret,
        &[cookie_name.as_bytes(), b":", &ts_buf, b":", &nonce_buf],
    );
    let mac_u64 = u64::from_be_bytes(mac[..8].try_into().unwrap());
    let mut mac_buf = [0u8; 16];
    fmt_hex_lower(mac_u64, &mut mac_buf);
    let mut out = String::with_capacity(prefix.len() + 12 + 1 + 16 + 1 + 16);
    out.push_str(prefix);
    out.push_str(std::str::from_utf8(&ts_buf).unwrap());
    out.push('_');
    out.push_str(std::str::from_utf8(&nonce_buf).unwrap());
    out.push('_');
    out.push_str(std::str::from_utf8(&mac_buf).unwrap());
    out
}

/// Verifies a stateless HMAC-SHA256 canary cookie value within `max_age_secs` (60s future skew tolerance).
pub fn verify_canary_token(
    secret: &[u8; 32],
    cookie_name: &str,
    token: &str,
    now_unix: u64,
    max_age_secs: u64,
) -> bool {
    verify_canary_token_with_prefix(
        secret,
        cookie_name,
        token,
        now_unix,
        max_age_secs,
        canary_prefix(),
    )
}

pub fn verify_canary_token_with_prefix(
    secret: &[u8; 32],
    cookie_name: &str,
    token: &str,
    now_unix: u64,
    max_age_secs: u64,
    prefix: &str,
) -> bool {
    let Some(rest) = token.strip_prefix(prefix) else {
        return false;
    };
    let mut parts = rest.split('_');
    let (Some(ts_hex), Some(nonce_hex), Some(mac_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ts_hex.len() != 12
        || nonce_hex.len() != 16
        || mac_hex.len() != 16
        || !ts_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !nonce_hex.bytes().all(|b| b.is_ascii_hexdigit())
        || !mac_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return false;
    }
    let (Ok(ts), Ok(nonce), Ok(got_mac)) = (
        u64::from_str_radix(ts_hex, 16),
        u64::from_str_radix(nonce_hex, 16),
        u64::from_str_radix(mac_hex, 16),
    ) else {
        return false;
    };
    if ts > now_unix.saturating_add(max_clock_skew_secs()) {
        return false;
    }
    if now_unix.saturating_sub(ts) > max_age_secs.max(1) {
        return false;
    }
    let mut ts_buf = [0u8; 12];
    let mut nonce_buf = [0u8; 16];
    fmt_hex_lower(ts, &mut ts_buf);
    fmt_hex_lower(nonce, &mut nonce_buf);
    let expected = hmac_sha256_slices(
        secret,
        &[cookie_name.as_bytes(), b":", &ts_buf, b":", &nonce_buf],
    );
    ct_eq(&got_mac.to_be_bytes(), &expected[..8])
}

// ---------------------------------------------------------------------------
// Multi-Replica Taint Gossip Wire Protocol & UDP Service
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipEvent {
    Record {
        scope: TaintScope,
        route_hash: u64,
        ip: IpKey,
        disc: u64,
        level: TaintLevel,
        score: u32,
        ttl_secs: u32,
    },
    ClearIp {
        ip: IpKey,
        route_hash: Option<u64>,
    },
    ClearDiscriminator {
        ip: Option<IpKey>,
        disc: u64,
        route_hash: Option<u64>,
    },
    ClearAll,
}

fn encode_event_payload(dst: &mut [u8; 36], event: GossipEvent) {
    let (op, scope, level, score, ttl_secs, route_hash, ip_opt, disc) = match event {
        GossipEvent::Record {
            scope,
            route_hash,
            ip,
            disc,
            level,
            score,
            ttl_secs,
        } => (
            1u8,
            scope as u8,
            level as u8,
            score,
            ttl_secs,
            route_hash,
            Some(ip),
            disc,
        ),
        GossipEvent::ClearIp { ip, route_hash } => match route_hash {
            None => (2u8, 0, 0, 0, 0, 0, Some(ip), 0),
            Some(rh) => (3u8, 1, 0, 0, 0, rh, Some(ip), 0),
        },
        GossipEvent::ClearDiscriminator {
            ip,
            disc,
            route_hash,
        } => match route_hash {
            None => (5u8, 0, 0, 0, 0, 0, ip, disc),
            Some(rh) => (6u8, 1, 0, 0, 0, rh, ip, disc),
        },
        GossipEvent::ClearAll => (4u8, 0, 0, 0, 0, 0, None, 0),
    };
    dst[0] = op;
    dst[1] = scope;
    dst[2] = level;
    if let Some(ip) = ip_opt {
        match ip {
            IpKey::V4(v4) => {
                dst[3] = 4;
                dst[20..24].copy_from_slice(&v4.to_be_bytes());
            }
            IpKey::V6Prefix64(p64) => {
                dst[3] = 6;
                dst[20..28].copy_from_slice(&p64.to_be_bytes());
            }
            IpKey::V6Masked(addr, _prefix) => {
                // Wire-compatible RGT2 fallback: transmit top /64 prefix over the 8-byte IPv6 slot.
                dst[3] = 6;
                dst[20..28].copy_from_slice(&((addr >> 64) as u64).to_be_bytes());
            }
        }
    }
    dst[4..8].copy_from_slice(&score.to_be_bytes());
    dst[8..12].copy_from_slice(&ttl_secs.to_be_bytes());
    dst[12..20].copy_from_slice(&route_hash.to_be_bytes());
    dst[28..36].copy_from_slice(&disc.to_be_bytes());
}

fn decode_event_payload_ext(
    src: &[u8; 36],
    ext: Option<&[u8; 9]>,
) -> std::result::Result<GossipEvent, DecodeError> {
    let scope = match src[1] {
        0 => TaintScope::Gateway,
        1 => TaintScope::Route,
        _ => return Err(DecodeError::Malformed),
    };
    let level = match src[2] {
        0 => TaintLevel::None,
        1 => TaintLevel::Suspicious,
        2 => TaintLevel::Trapped,
        3 => TaintLevel::Banned,
        _ => return Err(DecodeError::Malformed),
    };
    let ip = match src[3] {
        0 => None,
        4 => Some(IpKey::V4(u32::from_be_bytes(
            src[20..24].try_into().unwrap(),
        ))),
        6 => {
            let p64 = u64::from_be_bytes(src[20..28].try_into().unwrap());
            Some(IpKey::V6Prefix64(p64))
        }
        7 => {
            let ext = ext.ok_or(DecodeError::Malformed)?;
            let hi = u64::from_be_bytes(src[20..28].try_into().unwrap());
            let lo = u64::from_be_bytes(ext[0..8].try_into().unwrap());
            let prefix = ext[8];
            if !(48..=128).contains(&prefix) {
                return Err(DecodeError::Malformed);
            }
            let addr = (u128::from(hi) << 64) | u128::from(lo);
            Some(IpKey::from_ip_with_v6_prefix(
                IpAddr::V6(std::net::Ipv6Addr::from(addr)),
                prefix,
            ))
        }
        _ => return Err(DecodeError::Malformed),
    };
    let score = u32::from_be_bytes(src[4..8].try_into().unwrap());
    let ttl_secs = u32::from_be_bytes(src[8..12].try_into().unwrap());
    let route_hash = u64::from_be_bytes(src[12..20].try_into().unwrap());
    let disc = u64::from_be_bytes(src[28..36].try_into().unwrap());
    match src[0] {
        1 => Ok(GossipEvent::Record {
            scope,
            route_hash,
            ip: ip.ok_or(DecodeError::Malformed)?,
            disc,
            level,
            score,
            ttl_secs,
        }),
        2 => Ok(GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: None,
        }),
        3 => Ok(GossipEvent::ClearIp {
            ip: ip.ok_or(DecodeError::Malformed)?,
            route_hash: Some(route_hash),
        }),
        4 => Ok(GossipEvent::ClearAll),
        5 if disc != 0 => Ok(GossipEvent::ClearDiscriminator {
            ip,
            disc,
            route_hash: None,
        }),
        6 if disc != 0 => Ok(GossipEvent::ClearDiscriminator {
            ip,
            disc,
            route_hash: Some(route_hash),
        }),
        _ => Err(DecodeError::Malformed),
    }
}

/// Encodes an authenticated `RGT2` (96B) packet, or `RGT3` (105B) when carrying a non-`/64`
/// masked IPv6 key (`IpKey::V6Masked`) so peers preserve full prefix/host fidelity.
pub fn encode_wire_packet(
    secret: &[u8; 32],
    origin_id: u64,
    seq: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> ([u8; GOSSIP_EXT_PACKET_LEN], usize) {
    let v6_masked = match event {
        GossipEvent::Record {
            ip: IpKey::V6Masked(addr, prefix),
            ..
        }
        | GossipEvent::ClearIp {
            ip: IpKey::V6Masked(addr, prefix),
            ..
        }
        | GossipEvent::ClearDiscriminator {
            ip: Some(IpKey::V6Masked(addr, prefix)),
            ..
        } => Some((addr, prefix)),
        _ => None,
    };
    let mut out = [0u8; GOSSIP_EXT_PACKET_LEN];
    if let Some((addr, prefix)) = v6_masked {
        out[0..4].copy_from_slice(&GOSSIP_EXT_MAGIC);
        out[4..12].copy_from_slice(&ts_unix.to_be_bytes());
        out[12..20].copy_from_slice(&origin_id.to_be_bytes());
        out[20..28].copy_from_slice(&seq.to_be_bytes());
        encode_event_payload((&mut out[28..64]).try_into().unwrap(), event);
        out[28 + 3] = 7;
        out[64..72].copy_from_slice(&(addr as u64).to_be_bytes());
        out[72] = prefix.clamp(48, 128);
        let mac = hmac_sha256(secret, &out[..GOSSIP_EXT_BODY_LEN]);
        out[GOSSIP_EXT_BODY_LEN..GOSSIP_EXT_PACKET_LEN].copy_from_slice(&mac);
        (out, GOSSIP_EXT_PACKET_LEN)
    } else {
        let pkt = encode_packet_with_seq(secret, origin_id, seq, ts_unix, event);
        out[..GOSSIP_PACKET_LEN].copy_from_slice(&pkt);
        (out, GOSSIP_PACKET_LEN)
    }
}

pub fn encode_packet(
    secret: &[u8; 32],
    origin_id: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> [u8; GOSSIP_PACKET_LEN] {
    encode_packet_with_seq(secret, origin_id, 1, ts_unix, event)
}

pub fn encode_packet_with_seq(
    secret: &[u8; 32],
    origin_id: u64,
    seq: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> [u8; GOSSIP_PACKET_LEN] {
    let mut buf = [0u8; GOSSIP_PACKET_LEN];
    buf[0..4].copy_from_slice(&GOSSIP_MAGIC);
    buf[4..12].copy_from_slice(&ts_unix.to_be_bytes());
    buf[12..20].copy_from_slice(&origin_id.to_be_bytes());
    buf[20..28].copy_from_slice(&seq.to_be_bytes());
    encode_event_payload((&mut buf[28..64]).try_into().unwrap(), event);
    let mac = hmac_sha256(secret, &buf[..GOSSIP_BODY_LEN]);
    buf[GOSSIP_BODY_LEN..GOSSIP_PACKET_LEN].copy_from_slice(&mac);
    buf
}

/// Encodes a legacy `RGT1` (88-byte) gossip packet compatible with `v2.1.0`/`v2.1.1` peers
/// during mixed-version rolling upgrades.
pub fn encode_packet_v1(
    secret: &[u8; 32],
    origin_id: u64,
    ts_unix: u64,
    event: GossipEvent,
) -> [u8; GOSSIP_V1_PACKET_LEN] {
    let mut buf = [0u8; GOSSIP_V1_PACKET_LEN];
    buf[0..4].copy_from_slice(&GOSSIP_V1_MAGIC);
    buf[4..12].copy_from_slice(&ts_unix.to_be_bytes());
    buf[12..20].copy_from_slice(&origin_id.to_be_bytes());
    encode_event_payload((&mut buf[20..56]).try_into().unwrap(), event);
    let mac = hmac_sha256(secret, &buf[..GOSSIP_V1_BODY_LEN]);
    buf[GOSSIP_V1_BODY_LEN..GOSSIP_V1_PACKET_LEN].copy_from_slice(&mac);
    buf
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    Malformed,
    InvalidMac,
    StaleTimestamp,
    SelfOrigin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedPacket {
    pub origin_id: u64,
    pub seq: u64,
    pub ts_unix: u64,
    pub event: GossipEvent,
    legacy_mac: Option<[u8; 32]>,
}

impl DecodedPacket {
    #[inline]
    pub fn is_legacy_v1(&self) -> bool {
        self.legacy_mac.is_some()
    }
}

pub fn decode_packet(
    secret: &[u8; 32],
    local_origin: u64,
    now_unix: u64,
    raw: &[u8],
) -> std::result::Result<GossipEvent, DecodeError> {
    decode_packet_with_meta(secret, local_origin, now_unix, raw).map(|d| d.event)
}

/// Decodes an authenticated `RGT2` (96B) or legacy `RGT1` (88B, v2.1.0/v2.1.1 rolling-upgrade)
/// gossip packet.
pub fn decode_packet_with_meta(
    secret: &[u8; 32],
    local_origin: u64,
    now_unix: u64,
    raw: &[u8],
) -> std::result::Result<DecodedPacket, DecodeError> {
    let (body_len, is_v2, is_ext) = if raw.len() == GOSSIP_PACKET_LEN && raw[0..4] == GOSSIP_MAGIC {
        (GOSSIP_BODY_LEN, true, false)
    } else if raw.len() == GOSSIP_EXT_PACKET_LEN && raw[0..4] == GOSSIP_EXT_MAGIC {
        (GOSSIP_EXT_BODY_LEN, true, true)
    } else if raw.len() == GOSSIP_V1_PACKET_LEN && raw[0..4] == GOSSIP_V1_MAGIC {
        (GOSSIP_V1_BODY_LEN, false, false)
    } else {
        return Err(DecodeError::Malformed);
    };
    let expected = hmac_sha256(secret, &raw[..body_len]);
    if !ct_eq(&raw[body_len..], &expected) {
        return Err(DecodeError::InvalidMac);
    }
    let ts = u64::from_be_bytes(raw[4..12].try_into().unwrap());
    if now_unix.abs_diff(ts) > max_clock_skew_secs() {
        return Err(DecodeError::StaleTimestamp);
    }
    let origin = u64::from_be_bytes(raw[12..20].try_into().unwrap());
    if origin == local_origin {
        return Err(DecodeError::SelfOrigin);
    }
    let (seq, payload_slice, ext_slice, legacy_mac) = if is_v2 {
        let seq = u64::from_be_bytes(raw[20..28].try_into().unwrap());
        if seq == 0 {
            return Err(DecodeError::Malformed);
        }
        let ext: Option<&[u8; 9]> = if is_ext {
            Some(raw[64..73].try_into().unwrap())
        } else {
            None
        };
        (seq, &raw[28..64], ext, None)
    } else {
        (0, &raw[20..56], None, Some(expected))
    };
    let event = decode_event_payload_ext(payload_slice.try_into().unwrap(), ext_slice)?;
    Ok(DecodedPacket {
        origin_id: origin,
        seq,
        ts_unix: ts,
        event,
        legacy_mac,
    })
}

fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(crate::identity::canonical_ip(addr.ip()), addr.port())
}

fn parse_self_addrs(
    bind: SocketAddr,
    gossip_port: u16,
    pod_ip: Option<&str>,
    pod_ips: Option<&str>,
) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    if !bind.ip().is_unspecified() {
        out.insert(canonical_socket_addr(bind));
        out.insert(canonical_socket_addr(SocketAddr::new(
            bind.ip(),
            gossip_port,
        )));
    }
    if let Some(raw) = pod_ip
        && let Ok(ip) = raw.trim().parse::<IpAddr>()
    {
        out.insert(canonical_socket_addr(SocketAddr::new(ip, gossip_port)));
    }
    if let Some(raw) = pod_ips {
        for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                out.insert(canonical_socket_addr(SocketAddr::new(ip, gossip_port)));
            }
        }
    }
    out
}

/// Adapts or filters a peer address so it matches the bound UDP socket address family.
/// Avoids `EAFNOSUPPORT`/`EINVAL` spam on dual-stack clusters and maps IPv4 peers onto
/// dual-stack `[::]` sockets when `IPV6_V6ONLY == false`.
pub(crate) fn adapt_peer_for_socket(
    local: SocketAddr,
    v6_only: bool,
    peer: SocketAddr,
) -> Option<SocketAddr> {
    match (local, peer) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => Some(peer),
        (SocketAddr::V4(_), SocketAddr::V6(v6)) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|v4| SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => Some(peer),
        (SocketAddr::V6(lv6), SocketAddr::V4(v4)) if lv6.ip().is_unspecified() && !v6_only => Some(
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0)),
        ),
        (SocketAddr::V6(_), SocketAddr::V4(_)) => None,
    }
}

fn socket_is_v6_only(socket: &UdpSocket) -> bool {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut val: libc::c_int = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                std::ptr::addr_of_mut!(val).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            return val != 0;
        }
    }
    #[cfg(not(unix))]
    let _ = socket;
    false
}

#[derive(Default)]
struct PeerSet {
    static_peers: Vec<SocketAddr>,
    k8s_peers: Vec<SocketAddr>,
    merged: Vec<SocketAddr>,
}
impl PeerSet {
    fn rebuild(&mut self, self_addrs: &BTreeSet<SocketAddr>) {
        let mut uniq = BTreeSet::new();
        for &a in self.static_peers.iter().chain(&self.k8s_peers) {
            let canon = canonical_socket_addr(a);
            if self_addrs.contains(&canon) {
                continue;
            }
            uniq.insert(canon);
        }
        self.merged = uniq.into_iter().collect();
    }
}

pub const DEFAULT_PEER_LIVENESS_TTL: Duration = Duration::from_secs(15);

pub struct GossipPeers {
    port: u16,
    self_addrs: BTreeSet<SocketAddr>,
    inner: RwLock<PeerSet>,
    peer_last_seen: RwLock<HashMap<IpAddr, Instant>>,
    last_rx_unix: std::sync::atomic::AtomicI64,
}
impl GossipPeers {
    pub fn new(port: u16, static_peers: Vec<SocketAddr>, self_addr: Option<SocketAddr>) -> Self {
        let self_addrs = self_addr
            .into_iter()
            .map(canonical_socket_addr)
            .collect::<BTreeSet<_>>();
        Self::with_self_addrs(port, static_peers, self_addrs)
    }
    pub fn with_self_addrs(
        port: u16,
        static_peers: Vec<SocketAddr>,
        self_addrs: BTreeSet<SocketAddr>,
    ) -> Self {
        let mut set = PeerSet {
            static_peers,
            k8s_peers: Vec::new(),
            merged: Vec::new(),
        };
        set.rebuild(&self_addrs);
        Self {
            port,
            self_addrs,
            inner: RwLock::new(set),
            peer_last_seen: RwLock::new(HashMap::new()),
            last_rx_unix: std::sync::atomic::AtomicI64::new(0),
        }
    }
    pub fn update_k8s_ips(&self, ips: &[IpAddr]) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        g.k8s_peers = ips
            .iter()
            .map(|&ip| SocketAddr::new(ip, self.port))
            .collect();
        g.rebuild(&self.self_addrs);
    }
    pub fn snapshot(&self) -> Vec<SocketAddr> {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .clone()
    }
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let target = crate::identity::canonical_ip(ip);
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .iter()
            .any(|a| crate::identity::canonical_ip(a.ip()) == target)
    }
    pub fn record_peer_seen(&self, ip: IpAddr, now: Instant, now_unix: u64) {
        let canon = crate::identity::canonical_ip(ip);
        let mut seen = self
            .peer_last_seen
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if seen.len() >= max_replay_origins()
            && !seen.contains_key(&canon)
            && let Some((&oldest, _)) = seen.iter().min_by_key(|(_, t)| **t)
        {
            seen.remove(&oldest);
        }
        seen.insert(canon, now);
        self.last_rx_unix
            .store(now_unix as i64, std::sync::atomic::Ordering::Release);
    }
    pub fn healthy_peer_count(&self, now: Instant, ttl: Duration) -> usize {
        let configured: BTreeSet<IpAddr> = self
            .inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .merged
            .iter()
            .map(|a| crate::identity::canonical_ip(a.ip()))
            .collect();
        let seen = self
            .peer_last_seen
            .read()
            .unwrap_or_else(|e| e.into_inner());
        configured
            .iter()
            .filter(|ip| {
                seen.get(*ip)
                    .is_some_and(|t| now.saturating_duration_since(*t) <= ttl)
            })
            .count()
    }
    pub fn last_rx_unix(&self) -> i64 {
        self.last_rx_unix.load(std::sync::atomic::Ordering::Acquire)
    }
}

pub struct TaintGossip {
    pub enabled: bool,
    pub peers: Arc<GossipPeers>,
}
impl TaintGossip {
    pub fn disabled() -> Arc<Self> {
        Arc::new(Self {
            enabled: false,
            peers: Arc::new(GossipPeers::new(DEFAULT_GOSSIP_PORT, vec![], None)),
        })
    }
    pub fn prepare(
        bind: SocketAddr,
        gossip_port: u16,
        static_peers: Vec<SocketAddr>,
        taint: &TaintTable,
    ) -> (Arc<Self>, mpsc::Receiver<GossipEvent>) {
        let (tx, rx) = mpsc::channel(gossip_channel_cap());
        taint.attach_gossip(tx);
        let pod_ip = std::env::var("POD_IP").ok();
        let pod_ips = std::env::var("POD_IPS").ok();
        let self_addrs = parse_self_addrs(bind, gossip_port, pod_ip.as_deref(), pod_ips.as_deref());
        let peers = Arc::new(GossipPeers::with_self_addrs(
            gossip_port,
            static_peers,
            self_addrs,
        ));
        (
            Arc::new(Self {
                enabled: true,
                peers,
            }),
            rx,
        )
    }
    pub fn update_k8s_peers(&self, ips: &[IpAddr]) {
        if self.enabled {
            self.peers.update_k8s_ips(ips);
        }
    }
}

struct OriginReplayWindow {
    max_seq: u64,
    bitmap: [u64; 4],
    last_seen: Instant,
}

impl OriginReplayWindow {
    fn new(seq: u64, now: Instant) -> Self {
        Self {
            max_seq: seq,
            bitmap: [1, 0, 0, 0],
            last_seen: now,
        }
    }

    fn shift_left(&mut self, shift: u64) {
        if shift >= REPLAY_SEQ_WINDOW {
            self.bitmap = [0; 4];
            return;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = (shift % 64) as u32;
        let mut next = [0u64; 4];
        for (i, slot) in next.iter_mut().enumerate().skip(word_shift) {
            let src = i - word_shift;
            let mut v = self.bitmap[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                v |= self.bitmap[src - 1] >> (64 - bit_shift);
            }
            *slot = v;
        }
        self.bitmap = next;
    }

    fn accept(&mut self, seq: u64, now: Instant) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.max_seq {
            self.shift_left(seq - self.max_seq);
            self.bitmap[0] |= 1;
            self.max_seq = seq;
            self.last_seen = now;
            return true;
        }
        let delta = self.max_seq - seq;
        if delta >= REPLAY_SEQ_WINDOW {
            return false;
        }
        let word = (delta / 64) as usize;
        let bit = 1u64 << (delta % 64);
        if (self.bitmap[word] & bit) != 0 {
            return false;
        }
        self.bitmap[word] |= bit;
        self.last_seen = now;
        true
    }
}

/// Per-origin monotonic sliding-window replay filter for `RGT2` plus bounded MAC-digest
/// replay filter for legacy `RGT1` (`v2.1.0`/`v2.1.1`) packets during mixed-version rolling upgrades.
pub struct GossipReplayCache {
    origins: HashMap<u64, OriginReplayWindow>,
    legacy_seen: HashMap<[u8; 32], Instant>,
    legacy_order: VecDeque<([u8; 32], Instant)>,
    window: Duration,
    capacity: usize,
    legacy_capacity: usize,
}
impl Default for GossipReplayCache {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(replay_window_secs()),
            max_replay_origins(),
        )
    }
}
impl GossipReplayCache {
    pub fn new(window: Duration, capacity: usize) -> Self {
        let cap = capacity.max(16);
        Self {
            origins: HashMap::with_capacity(cap.min(64)),
            legacy_seen: HashMap::new(),
            legacy_order: VecDeque::new(),
            window,
            capacity: cap,
            legacy_capacity: cap.min(MAX_LEGACY_REPLAY_ENTRIES),
        }
    }

    /// Checks and records `(origin_id, seq)` against the per-origin 256-packet sliding window.
    pub fn check_and_insert_seq(&mut self, origin_id: u64, seq: u64, now: Instant) -> bool {
        if seq == 0 {
            return false;
        }
        if let Some(win) = self.origins.get_mut(&origin_id) {
            if now.saturating_duration_since(win.last_seen) >= self.window {
                *win = OriginReplayWindow::new(seq, now);
                return true;
            }
            return win.accept(seq, now);
        }
        self.origins
            .retain(|_, w| now.saturating_duration_since(w.last_seen) < self.window);
        if self.origins.len() >= self.capacity
            && let Some((&oldest_origin, _)) = self.origins.iter().min_by_key(|(_, w)| w.last_seen)
        {
            self.origins.remove(&oldest_origin);
        }
        self.origins
            .insert(origin_id, OriginReplayWindow::new(seq, now));
        true
    }

    /// Bounded replay filter for legacy `RGT1` packets keyed by their authenticated 32-byte MAC.
    /// Isolated from `origins` so legacy traffic can never evict `RGT2` sliding-window state.
    pub fn check_and_insert_legacy_mac(&mut self, mac: [u8; 32], now: Instant) -> bool {
        while let Some(&(old_mac, at)) = self.legacy_order.front() {
            if now.saturating_duration_since(at) < self.window {
                break;
            }
            self.legacy_order.pop_front();
            if self.legacy_seen.get(&old_mac) == Some(&at) {
                self.legacy_seen.remove(&old_mac);
            }
        }
        if let Some(&prev) = self.legacy_seen.get(&mac)
            && now.saturating_duration_since(prev) < self.window
        {
            return false;
        }
        while self.legacy_seen.len() >= self.legacy_capacity {
            let Some((old_mac, at)) = self.legacy_order.pop_front() else {
                self.legacy_seen.clear();
                break;
            };
            if self.legacy_seen.get(&old_mac) == Some(&at) {
                self.legacy_seen.remove(&old_mac);
            }
        }
        self.legacy_seen.insert(mac, now);
        self.legacy_order.push_back((mac, now));
        true
    }

    /// Checks and records either an `RGT2` (`seq >= 1`) or legacy `RGT1` (`legacy_mac`) packet.
    pub fn check_and_insert_decoded(&mut self, decoded: &DecodedPacket, now: Instant) -> bool {
        if let Some(mac) = decoded.legacy_mac {
            self.check_and_insert_legacy_mac(mac, now)
        } else {
            self.check_and_insert_seq(decoded.origin_id, decoded.seq, now)
        }
    }

    /// Returns `true` if `packet` has not been observed within the replay window (and records it),
    /// or `false` if it is a replay. Supports both `RGT2` (96B) and legacy `RGT1` (88B).
    pub fn check_and_insert(&mut self, raw_packet: &[u8], now: Instant) -> bool {
        if (raw_packet.len() == GOSSIP_PACKET_LEN && raw_packet[0..4] == GOSSIP_MAGIC)
            || (raw_packet.len() == GOSSIP_EXT_PACKET_LEN && raw_packet[0..4] == GOSSIP_EXT_MAGIC)
        {
            let origin_id = u64::from_be_bytes(raw_packet[12..20].try_into().unwrap());
            let seq = u64::from_be_bytes(raw_packet[20..28].try_into().unwrap());
            return self.check_and_insert_seq(origin_id, seq, now);
        }
        if raw_packet.len() == GOSSIP_V1_PACKET_LEN && raw_packet[0..4] == GOSSIP_V1_MAGIC {
            let mac: [u8; 32] = raw_packet[GOSSIP_V1_BODY_LEN..GOSSIP_V1_PACKET_LEN]
                .try_into()
                .unwrap();
            return self.check_and_insert_legacy_mac(mac, now);
        }
        false
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GossipWireMode {
    V2,
    V1,
    Dual,
}

fn configured_wire_mode() -> GossipWireMode {
    match std::env::var("RGNIX_DEFENSE_GOSSIP_WIRE_VERSION")
        .ok()
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("v1" | "1" | "rgt1") => GossipWireMode::V1,
        Some("dual" | "compat") => GossipWireMode::Dual,
        _ => GossipWireMode::V2,
    }
}

/// Runs the authenticated UDP taint gossip send/receive loop until `shutdown` fires.
pub(crate) fn peer_liveness_ttl() -> Duration {
    Duration::from_millis(crate::runtime::env_parse_clamped(
        "RGNIX_GOSSIP_PEER_TTL_MS",
        DEFAULT_PEER_LIVENESS_TTL.as_millis() as u64,
        150,
        300_000,
    ))
}

#[allow(clippy::too_many_arguments)]
pub async fn run_gossip_loop(
    socket: UdpSocket,
    secret: [u8; 32],
    origin_id: u64,
    taint: Arc<TaintTable>,
    peers: Arc<GossipPeers>,
    rx: mpsc::Receiver<GossipEvent>,
    telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    run_gossip_loop_with_rate_limiter(
        socket, secret, [0u8; 32], origin_id, taint, None, peers, rx, telemetry, shutdown,
    )
    .await;
}

/// Runs the unified authenticated UDP gossip loop handling both WAF taint (`RGT2`/`RGT1`)
/// and soft-consistent distributed rate-limit deltas (`RGL1`, domain-separated `rate_secret`).
#[allow(clippy::too_many_arguments)]
pub async fn run_gossip_loop_with_rate_limiter(
    socket: UdpSocket,
    secret: [u8; 32],
    rate_secret: [u8; 32],
    origin_id: u64,
    taint: Arc<TaintTable>,
    limiter: Option<Arc<crate::traffic::Limiter>>,
    peers: Arc<GossipPeers>,
    rx: mpsc::Receiver<GossipEvent>,
    telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let flush_ms =
        crate::runtime::env_parse_clamped("RGNIX_RATELIMIT_GOSSIP_FLUSH_MS", 100u64, 20, 2000);
    let heartbeat_ms =
        crate::runtime::env_parse_clamped("RGNIX_GOSSIP_HEARTBEAT_MS", 5_000u64, 50, 60_000);
    let peer_ttl = peer_liveness_ttl();
    run_gossip_loop_with_intervals(
        socket,
        secret,
        rate_secret,
        origin_id,
        taint,
        limiter,
        peers,
        rx,
        telemetry,
        shutdown,
        Duration::from_millis(flush_ms),
        Duration::from_millis(heartbeat_ms),
        peer_ttl,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_gossip_loop_with_intervals(
    socket: UdpSocket,
    secret: [u8; 32],
    rate_secret: [u8; 32],
    origin_id: u64,
    taint: Arc<TaintTable>,
    limiter: Option<Arc<crate::traffic::Limiter>>,
    peers: Arc<GossipPeers>,
    mut rx: mpsc::Receiver<GossipEvent>,
    telemetry: Option<Arc<crate::telemetry::Telemetry>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    flush_interval: Duration,
    heartbeat_interval: Duration,
    peer_ttl: Duration,
) {
    if *shutdown.borrow() {
        return;
    }
    let local_addr = socket.local_addr().ok();
    let v6_only = local_addr.is_some_and(|a| a.is_ipv6()) && socket_is_v6_only(&socket);
    let wire_mode = configured_wire_mode();
    let mut recv_buf = [0u8; 1400];
    let mut replay_cache = GossipReplayCache::default();
    let mut rate_replay_cache = GossipReplayCache::default();
    let mut legacy_v1_peers: HashMap<IpAddr, Instant> = HashMap::new();
    let mut next_seq: u64 = 1;
    let mut next_rate_seq: u64 = 1;
    let mut rate_tick = tokio::time::interval(flush_interval);
    rate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut heartbeat_tick = tokio::time::interval(heartbeat_interval);
    heartbeat_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut invalid_window_start = Instant::now();
    let mut invalid_total = 0u32;
    let mut invalid_by_src: HashMap<IpAddr, u32> = HashMap::new();
    let inc = |dir: &'static str, res: &'static str| {
        if let Some(tel) = &telemetry {
            tel.defense_gossip_packets
                .with_label_values(&[dir, res])
                .inc();
        }
    };
    let inc_rate = |dir: &'static str, res: &'static str| {
        if let Some(tel) = &telemetry {
            tel.ratelimit_gossip_packets
                .with_label_values(&[dir, res])
                .inc();
        }
    };
    let sync_peer_health = |now_inst: Instant| {
        if let Some(tel) = &telemetry {
            let configured = peers.len();
            let healthy = peers.healthy_peer_count(now_inst, peer_ttl);
            tel.gossip_peers_configured.set(configured as i64);
            tel.gossip_peers_healthy.set(healthy as i64);
            tel.gossip_last_rx_timestamp.set(peers.last_rx_unix());
            tel.ratelimit_gossip_degraded.set(i64::from(
                limiter.is_some() && configured > 0 && healthy == 0,
            ));
        }
    };
    let sync_gauges = || {
        if let Some(tel) = &telemetry {
            let st = taint.stats();
            tel.defense_taint_entries
                .with_label_values(&["gateway"])
                .set(st.gateway_entries as i64);
            tel.defense_taint_entries
                .with_label_values(&["route"])
                .set(st.route_entries as i64);
        }
    };
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = heartbeat_tick.tick() => {
                let now_inst = Instant::now();
                let targets = peers.snapshot();
                if limiter.is_some() && !targets.is_empty() {
                    let seq = next_rate_seq;
                    next_rate_seq = next_rate_seq.wrapping_add(1).max(1);
                    let pkt = crate::traffic::gossip::encode_rate_keepalive(
                        &rate_secret,
                        origin_id,
                        seq,
                        now_unix_secs(),
                    );
                    for &addr in targets.iter().filter(|_| !pkt.is_empty()) {
                        let Some(dest) = local_addr.map_or(Some(addr), |la| adapt_peer_for_socket(la, v6_only, addr)) else { continue };
                        inc_rate("sent", if socket.send_to(&pkt, dest).await.is_ok() { "ok" } else { "error" });
                    }
                }
                sync_peer_health(now_inst);
            }
            _ = rate_tick.tick(), if limiter.is_some() => {
                let batches = limiter.as_ref().map_or_else(Vec::new, |l| l.drain_gossip_batches());
                let targets = if batches.is_empty() { Vec::new() } else { peers.snapshot() };
                let now_u = now_unix_secs();
                for batch in batches.into_iter().filter(|_| !targets.is_empty()) {
                    let seq = next_rate_seq;
                    next_rate_seq = next_rate_seq.wrapping_add(1).max(1);
                    let pkt = crate::traffic::gossip::encode_rate_packet(&rate_secret, origin_id, seq, now_u, &batch);
                    for &addr in targets.iter().filter(|_| !pkt.is_empty()) {
                        let Some(dest) = local_addr.map_or(Some(addr), |la| adapt_peer_for_socket(la, v6_only, addr)) else { continue };
                        inc_rate("sent", if socket.send_to(&pkt, dest).await.is_ok() { "ok" } else { "error" });
                    }
                }
            }
            maybe_ev = rx.recv() => {
                let Some(ev) = maybe_ev else { break };
                let targets = peers.snapshot();
                if targets.is_empty() {
                    continue;
                }
                let now_inst = Instant::now();
                let now_u = now_unix_secs();
                let seq = next_seq;
                next_seq = next_seq.wrapping_add(1).max(1);
                let pkt_v2 = (wire_mode != GossipWireMode::V1)
                    .then(|| encode_wire_packet(&secret, origin_id, seq, now_u, ev));
                let mut pkt_v1: Option<[u8; GOSSIP_V1_PACKET_LEN]> = (wire_mode != GossipWireMode::V2)
                    .then(|| encode_packet_v1(&secret, origin_id, now_u, ev));
                legacy_v1_peers.retain(|_, seen| now_inst.saturating_duration_since(*seen) < LEGACY_PEER_TTL);
                for addr in targets {
                    let Some(dest) = local_addr
                        .map_or(Some(addr), |la| adapt_peer_for_socket(la, v6_only, addr))
                    else {
                        continue;
                    };
                    let peer_ip = crate::identity::canonical_ip(addr.ip());
                    let is_legacy = wire_mode == GossipWireMode::V2
                        && legacy_v1_peers.contains_key(&peer_ip);
                    let send_v2 = wire_mode == GossipWireMode::Dual
                        || (wire_mode == GossipWireMode::V2 && !is_legacy);
                    let send_v1 = wire_mode != GossipWireMode::V2 || is_legacy;
                    if send_v2 && let Some((ref pkt, len)) = pkt_v2 {
                        match socket.send_to(&pkt[..len], dest).await {
                            Ok(_) => inc("sent", "ok"),
                            Err(_) => inc("sent", "error"),
                        }
                    }
                    if send_v1 {
                        let pkt = pkt_v1.get_or_insert_with(|| {
                            encode_packet_v1(&secret, origin_id, now_u, ev)
                        });
                        match socket.send_to(pkt, dest).await {
                            Ok(_) => inc("sent", "ok"),
                            Err(_) => inc("sent", "error"),
                        }
                    }
                }
            }
            recv_res = socket.recv_from(&mut recv_buf) => {
                let Ok((n, src)) = recv_res else {
                    inc("received", "error");
                    continue;
                };
                let now_inst = Instant::now();
                if now_inst.duration_since(invalid_window_start) >= Duration::from_secs(1) {
                    invalid_window_start = now_inst;
                    invalid_total = 0;
                    invalid_by_src.clear();
                }
                let src_ip = crate::identity::canonical_ip(src.ip());
                let is_known_peer = peers.contains_ip(src_ip);
                let src_throttled = invalid_by_src
                    .get(&src_ip)
                    .is_some_and(|&c| c >= MAX_INVALID_PER_SRC_PER_SEC);
                if !is_known_peer
                    && (src_throttled || invalid_total >= MAX_GLOBAL_INVALID_PER_SEC)
                {
                    inc("received", "rate_limited");
                    continue;
                }
                if n >= 4 && recv_buf[0..4] == crate::traffic::gossip::RATE_GOSSIP_MAGIC {
                    if let Some(ref lim) = limiter {
                        use crate::traffic::gossip::{RateDecodeError::SelfOrigin, decode_rate_packet};
                        let now_u = now_unix_secs();
                        match decode_rate_packet(&rate_secret, origin_id, now_u, &recv_buf[..n]) {
                            Ok(d) if !rate_replay_cache.check_and_insert_seq(d.origin_id, d.seq, now_inst) => {
                                inc_rate("received", "replay");
                            }
                            Ok(d) => {
                                for e in d.entries {
                                    lim.apply_remote_hits(e.key, e.hits, e.per_second, e.burst);
                                }
                                peers.record_peer_seen(src_ip, now_inst, now_u);
                                sync_peer_health(now_inst);
                                inc_rate("received", "ok");
                            }
                            Err(SelfOrigin) => {}
                            Err(_) => {
                                invalid_total = invalid_total.saturating_add(1);
                                if let Some(c) = invalid_by_src.get_mut(&src_ip) {
                                    *c = c.saturating_add(1);
                                } else if invalid_by_src.len() < MAX_TRACKED_INVALID_SRCS {
                                    invalid_by_src.insert(src_ip, 1);
                                }
                                inc_rate("received", "invalid");
                            }
                        }
                    }
                    continue;
                }
                let now_u = now_unix_secs();
                match decode_packet_with_meta(&secret, origin_id, now_u, &recv_buf[..n]) {
                    Ok(decoded) => {
                        if !replay_cache.check_and_insert_decoded(&decoded, now_inst) {
                            inc("received", "replay");
                            continue;
                        }
                        peers.record_peer_seen(src_ip, now_inst, now_u);
                        sync_peer_health(now_inst);
                        if decoded.is_legacy_v1() {
                            if legacy_v1_peers.len() >= MAX_REPLAY_ORIGINS
                                && !legacy_v1_peers.contains_key(&src_ip)
                                && let Some((&oldest, _)) =
                                    legacy_v1_peers.iter().min_by_key(|(_, t)| **t)
                            {
                                legacy_v1_peers.remove(&oldest);
                            }
                            legacy_v1_peers.insert(src_ip, now_inst);
                        } else {
                            legacy_v1_peers.remove(&src_ip);
                        }
                        let normalize_ip = |ip: IpKey| -> IpKey {
                            let local_prefix = super::taint::taint_ipv6_prefix();
                            match ip {
                                IpKey::V6Prefix64(p64) if local_prefix < 64 => {
                                    IpKey::from_ip_with_v6_prefix(
                                        IpAddr::V6(std::net::Ipv6Addr::from(u128::from(p64) << 64)),
                                        local_prefix,
                                    )
                                }
                                IpKey::V6Masked(addr, prefix) if prefix > local_prefix => {
                                    IpKey::from_ip_with_v6_prefix(
                                        IpAddr::V6(std::net::Ipv6Addr::from(addr)),
                                        local_prefix,
                                    )
                                }
                                other => other,
                            }
                        };
                        match decoded.event {
                            GossipEvent::Record {
                                scope,
                                route_hash,
                                ip,
                                disc,
                                level,
                                score,
                                ttl_secs,
                            } => {
                                let ttl = Duration::from_secs(
                                    u64::from(ttl_secs).clamp(1, MAX_TAINT_TTL.as_secs()),
                                );
                                taint.apply_remote_record(
                                    scope,
                                    route_hash,
                                    normalize_ip(ip),
                                    disc,
                                    level,
                                    score,
                                    ttl,
                                    now_inst,
                                );
                                sync_gauges();
                                inc("received", "ok");
                            }
                            GossipEvent::ClearIp { ip, route_hash } => {
                                taint.clear_ip_key_local(normalize_ip(ip), route_hash);
                                sync_gauges();
                                inc("received", "ok");
                            }
                            GossipEvent::ClearDiscriminator {
                                ip,
                                disc,
                                route_hash,
                            } => {
                                taint.clear_discriminator_local(
                                    ip.map(normalize_ip),
                                    disc,
                                    route_hash,
                                );
                                sync_gauges();
                                inc("received", "ok");
                            }
                            GossipEvent::ClearAll => {
                                taint.clear_all_local();
                                sync_gauges();
                                inc("received", "ok");
                            }
                        }
                    }
                    Err(DecodeError::SelfOrigin) => {}
                    Err(_) => {
                        invalid_total = invalid_total.saturating_add(1);
                        if let Some(cnt) = invalid_by_src.get_mut(&src_ip) {
                            *cnt = cnt.saturating_add(1);
                        } else if invalid_by_src.len() < MAX_TRACKED_INVALID_SRCS {
                            invalid_by_src.insert(src_ip, 1);
                        }
                        inc("received", "invalid");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gossip_replay_cache_blocks_replayed_packets_until_window_expires() {
        let secret = [0x42u8; 32];
        let pkt = encode_packet_with_seq(&secret, 1, 1, 1_700_000_000, GossipEvent::ClearAll);
        let mut cache = GossipReplayCache::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(cache.check_and_insert(&pkt, t0));
        assert!(!cache.check_and_insert(&pkt, t0 + Duration::from_secs(5)));
        assert!(cache.check_and_insert(&pkt, t0 + Duration::from_secs(61)));

        // Same-second distinct sequence numbers are NOT dropped as replays.
        let t1 = t0 + Duration::from_secs(62);
        let p2 = encode_packet_with_seq(&secret, 1, 2, 1_700_000_000, GossipEvent::ClearAll);
        let p3 = encode_packet_with_seq(&secret, 1, 3, 1_700_000_000, GossipEvent::ClearAll);
        assert!(cache.check_and_insert(&p2, t1));
        assert!(cache.check_and_insert(&p3, t1));

        // High-volume flood (>4096 packets) from origin 1 MUST NOT allow replaying earlier ClearAll (`seq = 2`).
        for seq in 4..=5_000u64 {
            let p = encode_packet_with_seq(&secret, 1, seq, 1_700_000_000, GossipEvent::ClearAll);
            assert!(cache.check_and_insert(&p, t1));
        }
        assert!(
            !cache.check_and_insert(&p2, t1),
            "captured ClearAll seq=2 must remain blocked after 5000 packets"
        );

        // Out-of-order delivery within the 256-seq sliding window succeeds once, then rejects replay.
        let p_hi = encode_packet_with_seq(&secret, 1, 5_010, 1_700_000_000, GossipEvent::ClearAll);
        let p_ooo = encode_packet_with_seq(&secret, 1, 5_005, 1_700_000_000, GossipEvent::ClearAll);
        assert!(cache.check_and_insert(&p_hi, t1));
        assert!(cache.check_and_insert(&p_ooo, t1));
        assert!(!cache.check_and_insert(&p_ooo, t1));

        // Origin capacity bound evicts oldest idle origins cleanly.
        for origin in 10..=40u64 {
            let p =
                encode_packet_with_seq(&secret, origin, 1, 1_700_000_000, GossipEvent::ClearAll);
            assert!(cache.check_and_insert(&p, t1 + Duration::from_secs(origin)));
        }
        assert!(cache.origins.len() <= 16);
    }

    #[test]
    fn gossip_dual_stack_self_filter_and_socket_family_adaptation() {
        let bind_v4: SocketAddr = "0.0.0.0:9443".parse().unwrap();
        let self_addrs = parse_self_addrs(
            bind_v4,
            9443,
            Some("10.244.0.5"),
            Some("10.244.0.5,fd00:10:244::5"),
        );
        let peers = GossipPeers::with_self_addrs(9443, vec![], self_addrs);
        peers.update_k8s_ips(&[
            "10.244.0.5".parse().unwrap(),
            "fd00:10:244::5".parse().unwrap(),
            "10.244.0.6".parse().unwrap(),
            "fd00:10:244::6".parse().unwrap(),
        ]);
        // Both self IPs from POD_IPS must be filtered out; peer v4 and v6 remain.
        assert!(!peers.contains_ip("10.244.0.5".parse().unwrap()));
        assert!(!peers.contains_ip("fd00:10:244::5".parse().unwrap()));
        assert!(peers.contains_ip("10.244.0.6".parse().unwrap()));
        assert!(peers.contains_ip("::ffff:10.244.0.6".parse().unwrap()));
        assert!(peers.contains_ip("fd00:10:244::6".parse().unwrap()));

        // IPv4 socket drops pure IPv6 peers and unmaps v4-mapped peers.
        let v4_peer: SocketAddr = "10.244.0.6:9443".parse().unwrap();
        let v6_peer: SocketAddr = "[fd00:10:244::6]:9443".parse().unwrap();
        let mapped_peer: SocketAddr = "[::ffff:10.244.0.6]:9443".parse().unwrap();
        assert_eq!(
            adapt_peer_for_socket(bind_v4, false, v4_peer),
            Some(v4_peer)
        );
        assert_eq!(adapt_peer_for_socket(bind_v4, false, v6_peer), None);
        assert_eq!(
            adapt_peer_for_socket(bind_v4, false, mapped_peer),
            Some(v4_peer)
        );

        // Dual-stack `[::]` socket maps IPv4 peers to v4-mapped IPv6; v6-only socket skips IPv4.
        let bind_v6: SocketAddr = "[::]:9443".parse().unwrap();
        assert_eq!(
            adapt_peer_for_socket(bind_v6, false, v4_peer),
            Some(mapped_peer)
        );
        assert_eq!(
            adapt_peer_for_socket(bind_v6, false, v6_peer),
            Some(v6_peer)
        );
        assert_eq!(adapt_peer_for_socket(bind_v6, true, v4_peer), None);
        assert_eq!(adapt_peer_for_socket(bind_v6, true, v6_peer), Some(v6_peer));
    }

    #[tokio::test]
    async fn gossip_preserves_multiday_taint_ttl_and_same_second_clear_re_taint_clear() {
        let secret = [0x33u8; 32];
        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let taint_a = Arc::new(TaintTable::with_cluster_key(256, secret));
        let taint_b = Arc::new(TaintTable::with_cluster_key(256, secret));
        let (gossip_a, rx_a) = TaintGossip::prepare(addr_a, addr_a.port(), vec![addr_b], &taint_a);
        let (gossip_b, rx_b) = TaintGossip::prepare(addr_b, addr_b.port(), vec![addr_a], &taint_b);
        let (stop_tx, stop_rx_a) = tokio::sync::watch::channel(false);
        let stop_rx_b = stop_tx.subscribe();

        let task_a = tokio::spawn(run_gossip_loop(
            sock_a,
            secret,
            11,
            taint_a.clone(),
            gossip_a.peers.clone(),
            rx_a,
            None,
            stop_rx_a,
        ));
        let task_b = tokio::spawn(run_gossip_loop(
            sock_b,
            secret,
            22,
            taint_b.clone(),
            gossip_b.peers.clone(),
            rx_b,
            None,
            stop_rx_b,
        ));

        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let seven_days = Duration::from_secs(7 * 86_400);
        taint_a.record(
            ip,
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            10,
            30,
            seven_days,
            "multiday",
            Instant::now(),
        );
        let mut ttl_ok = false;
        for _ in 0..50 {
            let top = taint_b.list_top(10, Instant::now());
            if let Some(e) = top.iter().find(|e| e.ip == "198.51.100.77")
                && e.ttl_remaining_secs > 6 * 86_400
            {
                ttl_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            ttl_ok,
            "7-day replicated taint TTL must not be clamped to 24h"
        );

        // Same-second ClearIp -> re-taint -> ClearIp must NOT be dropped as replay on peer B.
        taint_a.clear_ip(ip, None);
        taint_a.record(
            ip,
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            10,
            30,
            Duration::from_secs(300),
            "re-taint",
            Instant::now(),
        );
        taint_a.clear_ip(ip, None);
        let mut cleared = false;
        for _ in 0..50 {
            if taint_b
                .lookup(ip, 0, TaintScope::Gateway, false, Instant::now())
                .is_none()
            {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cleared, "second same-second ClearIp must clear peer B");

        let _ = stop_tx.send(true);
        let _ = tokio::join!(task_a, task_b);
    }

    #[test]
    fn canary_token_rejects_plus_sign_hex_malleability() {
        let key = derive_canary_key(&[0x11u8; 32]);
        let now = 1_700_000_100;
        let tok = sign_canary_token(&key, "rgnix_canary", now);
        assert!(verify_canary_token(
            &key,
            "rgnix_canary",
            &tok,
            now + 5,
            3600
        ));
        // Mutating hex segment with leading `+` (accepted by `u64::from_str_radix`) must fail.
        let body = tok.strip_prefix(CANARY_PREFIX).unwrap();
        let parts: Vec<&str> = body.split('_').collect();
        let plus_ts = format!("{CANARY_PREFIX}+{}_{}_{}", parts[0], parts[1], parts[2]);
        assert!(!verify_canary_token(
            &key,
            "rgnix_canary",
            &plus_ts,
            now + 5,
            3600
        ));
    }

    #[tokio::test]
    async fn gossip_rolling_upgrade_rgt1_interop_replay_and_whitespace_secret_reject() {
        let secret = [0x55u8; 32];
        let now_u = now_unix_secs();
        let ev = GossipEvent::Record {
            scope: TaintScope::Gateway,
            route_hash: 0,
            ip: IpKey::from_ip("198.51.100.88".parse().unwrap()),
            disc: 0,
            level: TaintLevel::Trapped,
            score: 18,
            ttl_secs: 600,
        };
        let pkt_v1 = encode_packet_v1(&secret, 101, now_u, ev);
        assert_eq!(pkt_v1.len(), GOSSIP_V1_PACKET_LEN);
        let decoded_v1 = decode_packet_with_meta(&secret, 202, now_u, &pkt_v1).unwrap();
        assert!(decoded_v1.is_legacy_v1());
        assert_eq!(decoded_v1.event, ev);

        // Replay cache blocks repeated RGT1 datagrams without disturbing RGT2 sliding windows.
        let mut cache = GossipReplayCache::new(Duration::from_secs(60), 16);
        let t0 = Instant::now();
        assert!(cache.check_and_insert_decoded(&decoded_v1, t0));
        assert!(!cache.check_and_insert_decoded(&decoded_v1, t0 + Duration::from_secs(5)));
        let pkt_v2 = encode_packet_with_seq(&secret, 101, 1, now_u, GossipEvent::ClearAll);
        assert!(cache.check_and_insert(&pkt_v2, t0));
        assert!(!cache.check_and_insert(&pkt_v2, t0 + Duration::from_secs(1)));

        // Live UDP loop: legacy v2.1.1 pod sends RGT1 -> upgraded node accepts it, learns peer
        // speaks RGT1, and sends RGT1 back when broadcasting local taint updates.
        let legacy_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v2_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let legacy_addr = legacy_sock.local_addr().unwrap();
        let v2_addr = v2_sock.local_addr().unwrap();
        let taint_v2 = Arc::new(TaintTable::with_cluster_key(256, secret));
        let (gossip_v2, rx_v2) =
            TaintGossip::prepare(v2_addr, v2_addr.port(), vec![legacy_addr], &taint_v2);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(run_gossip_loop(
            v2_sock,
            secret,
            202,
            taint_v2.clone(),
            gossip_v2.peers.clone(),
            rx_v2,
            None,
            stop_rx,
        ));

        legacy_sock.send_to(&pkt_v1, v2_addr).await.unwrap();
        let mut synced = false;
        for _ in 0..50 {
            if taint_v2
                .lookup(
                    "198.51.100.88".parse().unwrap(),
                    0,
                    TaintScope::Gateway,
                    false,
                    Instant::now(),
                )
                .is_some()
            {
                synced = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(synced, "upgraded node must accept legacy RGT1 gossip");

        // Trigger outbound gossip from upgraded node -> legacy socket receives RGT1!
        taint_v2.record(
            "198.51.100.89".parse().unwrap(),
            0,
            TaintScope::Gateway,
            20,
            TaintLevel::Trapped,
            10,
            30,
            Duration::from_secs(300),
            "reply-v1",
            Instant::now(),
        );
        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), legacy_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, GOSSIP_V1_PACKET_LEN);
        assert_eq!(&buf[..4], b"RGT1");
        assert!(matches!(
            decode_packet(&secret, 101, now_unix_secs(), &buf[..n]).unwrap(),
            GossipEvent::Record { .. }
        ));
        let _ = stop_tx.send(true);
        let _ = task.await;

        // All-whitespace UTF-8 cluster secret file must be rejected.
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws.key");
        std::fs::write(&ws, " ".repeat(64)).unwrap();
        assert!(load_cluster_secret(&ws).is_err());
    }

    #[tokio::test]
    async fn rate_gossip_packet_loss_partition_and_restart_rejoin_observability() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let secret = [0x77u8; 32];
        let rate_secret = crate::traffic::gossip::derive_rate_limit_gossip_key(&secret);
        let gossip_key: [u8; 16] = rate_secret[..16].try_into().unwrap();

        let sock_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let relay_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();
        let relay_a_addr = relay_a.local_addr().unwrap();
        let relay_b_addr = relay_b.local_addr().unwrap();

        let partitioned = Arc::new(AtomicBool::new(false));
        let drop_counter = Arc::new(AtomicU64::new(0));
        let target_a = Arc::new(std::sync::RwLock::new(addr_a));
        let (stop_tx, stop_rx_relay) = tokio::sync::watch::channel(false);

        // Controlled fault-injection UDP relay: drops every 4th packet (25% loss) and drops 100% while partitioned.
        let relay_task = {
            let relay_a = relay_a.clone();
            let relay_b = relay_b.clone();
            let partitioned = partitioned.clone();
            let drop_counter = drop_counter.clone();
            let target_a = target_a.clone();
            let mut stop = stop_rx_relay;
            tokio::spawn(async move {
                let mut buf_a = [0u8; 1500];
                let mut buf_b = [0u8; 1500];
                loop {
                    tokio::select! {
                        _ = stop.changed() => break,
                        res = relay_a.recv_from(&mut buf_a) => {
                            if let Ok((n, _)) = res {
                                let seq = drop_counter.fetch_add(1, Ordering::Relaxed);
                                if !partitioned.load(Ordering::Acquire) && !seq.is_multiple_of(4) {
                                    let _ = relay_b.send_to(&buf_a[..n], addr_b).await;
                                }
                            }
                        }
                        res = relay_b.recv_from(&mut buf_b) => {
                            if let Ok((n, _)) = res {
                                let seq = drop_counter.fetch_add(1, Ordering::Relaxed);
                                if !partitioned.load(Ordering::Acquire) && !seq.is_multiple_of(4) {
                                    let dst = *target_a.read().unwrap();
                                    let _ = relay_a.send_to(&buf_b[..n], dst).await;
                                }
                            }
                        }
                    }
                }
            })
        };

        let taint_a = Arc::new(TaintTable::with_cluster_key(64, secret));
        let taint_b = Arc::new(TaintTable::with_cluster_key(64, secret));
        let lim_a = Arc::new(crate::traffic::Limiter::default());
        let lim_b = Arc::new(crate::traffic::Limiter::default());
        lim_a.set_capacity(1024);
        lim_b.set_capacity(1024);
        lim_a.set_gossip_key(gossip_key);
        lim_b.set_gossip_key(gossip_key);

        let otlp = || crate::otlp::Options {
            otlp_logs_endpoint: None,
            otlp_traces_endpoint: None,
            trace_sample_ratio: 0.0,
        };
        let tel_a = crate::telemetry::Telemetry::with_workers(otlp(), 1).unwrap();
        let tel_b = crate::telemetry::Telemetry::with_workers(otlp(), 1).unwrap();

        let (gossip_a, rx_a) =
            TaintGossip::prepare(addr_a, addr_a.port(), vec![relay_a_addr], &taint_a);
        let (gossip_b, rx_b) =
            TaintGossip::prepare(addr_b, addr_b.port(), vec![relay_b_addr], &taint_b);

        let (stop_a_tx, stop_a_rx) = tokio::sync::watch::channel(false);
        let stop_b_rx = stop_tx.subscribe();
        let flush = Duration::from_millis(25);
        let heartbeat = Duration::from_millis(45);
        let peer_ttl = Duration::from_millis(220);

        let task_a = tokio::spawn(run_gossip_loop_with_intervals(
            sock_a,
            secret,
            rate_secret,
            101,
            taint_a.clone(),
            Some(lim_a.clone()),
            gossip_a.peers.clone(),
            rx_a,
            Some(tel_a.clone()),
            stop_a_rx,
            flush,
            heartbeat,
            peer_ttl,
        ));
        let task_b = tokio::spawn(run_gossip_loop_with_intervals(
            sock_b,
            secret,
            rate_secret,
            202,
            taint_b.clone(),
            Some(lim_b.clone()),
            gossip_b.peers.clone(),
            rx_b,
            Some(tel_b.clone()),
            stop_b_rx,
            flush,
            heartbeat,
            peer_ttl,
        ));

        let policy = crate::traffic::Policy {
            rate: Some(crate::traffic::Rate {
                per_second: 1,
                burst: 4,
                key: crate::traffic::Key::Ip,
                scope: crate::traffic::RateScope::Gossip,
            }),
            concurrency: None,
            external_rate: None,
        };
        let mk_req = |ip: &str| crate::script::RequestData {
            claims: Default::default(),
            method: "GET".into(),
            path: "/api".into(),
            query: String::new(),
            host: "app.test".into(),
            remote_addr: ip.into(),
            scheme: "http".into(),
            now_ms: 0,
            headers: Default::default(),
            body: None,
            backend_health: Default::default(),
            defense: Default::default(),
        };
        let req = mk_req("198.51.100.5");
        let claims = std::collections::BTreeMap::new();

        // Phase 1: Under 25% packet loss, peers detect liveness and gossip rate deltas converge.
        for _ in 0..4 {
            assert!(lim_a.acquire("rt-gossip", &policy, &req, &claims).is_ok());
        }
        let mut converged = false;
        for _ in 0..60 {
            if tel_b.gossip_peers_healthy.get() == 1
                && tel_b.ratelimit_gossip_degraded.get() == 0
                && tel_b
                    .ratelimit_gossip_packets
                    .with_label_values(&["received", "ok"])
                    .get()
                    > 0
                && tel_b.gossip_last_rx_timestamp.get() > 0
                && lim_b.acquire("rt-gossip", &policy, &req, &claims).is_err()
            {
                converged = true;
                break;
            }
            // Re-emit if the first delta hit the deterministic 25% drop slot.
            let _ = lim_a.acquire("rt-gossip", &policy, &req, &claims);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            converged,
            "peer B must observe healthy peer and enforce gossiped hits under 25% loss"
        );
        assert_eq!(tel_b.gossip_peers_configured.get(), 1);
        assert_eq!(tel_b.gossip_peers_healthy.get(), 1);
        assert_eq!(tel_b.ratelimit_gossip_degraded.get(), 0);

        // Phase 2: Full partition transitions peer B to degraded local enforcement after peer_ttl.
        partitioned.store(true, Ordering::Release);
        let mut degraded = false;
        for _ in 0..50 {
            if tel_b.gossip_peers_healthy.get() == 0 && tel_b.ratelimit_gossip_degraded.get() == 1 {
                degraded = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            degraded,
            "partitioned peer must report healthy=0 and ratelimit_gossip_degraded=1"
        );
        // Local limiter remains functional (degrades softly to local counting) during partition.
        let local_req = mk_req("198.51.100.6");
        for _ in 0..4 {
            assert!(
                lim_b
                    .acquire("rt-gossip", &policy, &local_req, &claims)
                    .is_ok()
            );
        }
        assert_eq!(
            lim_b
                .acquire("rt-gossip", &policy, &local_req, &claims)
                .err(),
            Some(429)
        );

        // Phase 3: Peer A restarts with a new origin_id & reset seq=1, partition heals -> peer B recovers!
        let _ = stop_a_tx.send(true);
        let _ = task_a.await;
        let sock_a2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a2 = sock_a2.local_addr().unwrap();
        *target_a.write().unwrap() = addr_a2;
        let taint_a2 = Arc::new(TaintTable::with_cluster_key(64, secret));
        let lim_a2 = Arc::new(crate::traffic::Limiter::default());
        lim_a2.set_capacity(1024);
        lim_a2.set_gossip_key(gossip_key);
        let (gossip_a2, rx_a2) =
            TaintGossip::prepare(addr_a2, addr_a2.port(), vec![relay_a_addr], &taint_a2);
        let task_a2 = tokio::spawn(run_gossip_loop_with_intervals(
            sock_a2,
            secret,
            rate_secret,
            303,
            taint_a2,
            Some(lim_a2.clone()),
            gossip_a2.peers.clone(),
            rx_a2,
            None,
            stop_tx.subscribe(),
            flush,
            heartbeat,
            peer_ttl,
        ));
        partitioned.store(false, Ordering::Release);

        let rejoined_req = mk_req("198.51.100.7");
        let mut recovered = false;
        for _ in 0..60 {
            let _ = lim_a2.acquire("rt-gossip", &policy, &rejoined_req, &claims);
            if tel_b.gossip_peers_healthy.get() == 1
                && tel_b.ratelimit_gossip_degraded.get() == 0
                && lim_b
                    .acquire("rt-gossip", &policy, &rejoined_req, &claims)
                    .is_err()
            {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            recovered,
            "peer B must clear degraded state and accept deltas from restarted peer A"
        );

        let _ = stop_tx.send(true);
        let _ = tokio::join!(task_b, task_a2, relay_task);
    }

    #[test]
    fn rgt3_ipv6_masked_roundtrip_and_peer_throttle_exemption() {
        let secret = [0x42u8; 32];
        let now = now_unix_secs();
        let full_v6: std::net::Ipv6Addr = "2001:db8:abcd:ef01:2345:6789:abcd:ef01".parse().unwrap();
        let raw_v6 = u128::from(full_v6);
        for prefix in [48u8, 64, 96, 128] {
            let mask = if prefix == 128 {
                u128::MAX
            } else {
                !0u128 << (128 - u32::from(prefix))
            };
            let key = IpKey::V6Masked(raw_v6 & mask, prefix);
            let event = GossipEvent::Record {
                scope: TaintScope::Gateway,
                route_hash: 0,
                ip: key,
                disc: 0,
                level: TaintLevel::Trapped,
                score: 15,
                ttl_secs: 600,
            };
            let (pkt, len) = encode_wire_packet(&secret, 777, 1, now, event);
            assert_eq!(
                len, GOSSIP_EXT_PACKET_LEN,
                "V6Masked must use 105-byte RGT3 wire packet"
            );
            assert_eq!(&pkt[..4], &GOSSIP_EXT_MAGIC);
            let dec = decode_packet_with_meta(&secret, 888, now, &pkt[..len])
                .expect("RGT3 must verify and decode");
            assert_eq!(dec.origin_id, 777);
            assert_eq!(dec.seq, 1);
            let expected_key = if prefix == 64 {
                IpKey::V6Prefix64((raw_v6 >> 64) as u64)
            } else {
                key
            };
            match dec.event {
                GossipEvent::Record { ip, score, .. } => {
                    assert_eq!(
                        ip, expected_key,
                        "RGT3 must preserve full IPv6 mask for /{prefix}"
                    );
                    assert_eq!(score, 15);
                }
                other => panic!("unexpected decoded event: {other:?}"),
            }
        }

        let peers = GossipPeers::new(
            9099,
            vec!["10.0.0.5:9099".parse().unwrap()],
            Some("10.0.0.1:9099".parse().unwrap()),
        );
        assert!(peers.contains_ip("10.0.0.5".parse().unwrap()));
        assert!(!peers.contains_ip("10.0.0.99".parse().unwrap()));
    }
}
