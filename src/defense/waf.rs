//! Fast-Path WAF: zero-spill aarch64 NEON prefilter, bounded normalizer,
//! stack-only SQLi lexer, zero-alloc XSS scanner, OWASP RegexSet, custom rules, exclusions.

use crate::regex_util::BoundedRegex;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use anyhow::{Result, ensure};
use regex::{RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, sync::OnceLock};

pub const MAX_FIELD_BYTES: usize = 8 * 1024;
pub const MAX_EXTRACTED_FIELDS: usize = 128;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_CUSTOM_RULES: usize = 64;
pub const MAX_EXCLUSIONS: usize = 64;

pub(crate) fn max_extracted_fields() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_WAF_MAX_EXTRACTED_FIELDS",
            MAX_EXTRACTED_FIELDS,
            32,
            4096,
        )
    })
}

pub(crate) fn max_custom_rules() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_WAF_MAX_CUSTOM_RULES", MAX_CUSTOM_RULES, 1, 2048)
    })
}

pub(crate) fn max_exclusions() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_WAF_MAX_EXCLUSIONS", MAX_EXCLUSIONS, 1, 2048)
    })
}
pub const ALL_RULESETS: &[&str] = &[
    "sqli",
    "xss",
    "path-traversal",
    "rce",
    "ssrf",
    "java-rce",
    "xxe-ssti",
    "scanner",
];
#[cfg(test)]
const DEFAULT_HEADERS: &[&str] = &[
    "cookie",
    "origin",
    "referer",
    "x-scanner",
    "user-agent",
    "content-type",
    "x-rewrite-url",
    "x-original-url",
    "x-forwarded-for",
    "x-forwarded-host",
    "acunetix-product",
];

#[inline]
pub fn ruleset_index(name: &str) -> Option<usize> {
    ALL_RULESETS.iter().position(|&r| r == name)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RulesetMask(u16);
impl RulesetMask {
    pub const SQLI: u16 = 1 << 0;
    pub const XSS: u16 = 1 << 1;
    pub const SCANNER: u16 = 1 << 7;
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    #[inline]
    pub const fn has_bit(self, bit: u16) -> bool {
        (self.0 & bit) != 0
    }
    #[inline]
    pub fn contains(&self, n: &str) -> bool {
        ruleset_index(n).is_some_and(|i| (self.0 & (1 << i)) != 0)
    }
    pub fn from_names(names: &[String]) -> Result<Self> {
        ensure!(names.len() <= 16, "too many rulesets");
        let mut bits = 0u16;
        for rs in names {
            let i = ruleset_index(rs).ok_or_else(|| anyhow::anyhow!("unknown ruleset {rs:?}"))?;
            bits |= 1 << i;
        }
        Ok(Self(bits))
    }
}

#[inline]
pub fn is_default_inspected_header(n: &str) -> bool {
    let b = n.as_bytes();
    match (b.len(), b.first().copied().unwrap_or(0)) {
        (6, b'c') => n == "cookie",
        (6, b'o') => n == "origin",
        (7, b'r') => n == "referer",
        (9, b'x') => n == "x-scanner",
        (10, b'u') => n == "user-agent",
        (12, b'c') => n == "content-type",
        (13, b'x') => n == "x-rewrite-url",
        (14, b'x') => n == "x-original-url",
        (15, b'x') => n == "x-forwarded-for",
        (16, b'x') => n == "x-forwarded-host",
        (16, b'a') => n == "acunetix-product",
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    RawUri,
    Path,
    QueryRaw,
    QueryArg,
    Header,
    Cookie,
    FormArg,
    Json,
    BodyRaw,
}
impl FieldKind {
    #[inline]
    pub const fn cat_idx(self) -> usize {
        match self {
            Self::RawUri | Self::Path => 0,
            Self::QueryRaw | Self::QueryArg => 1,
            Self::Header => 2,
            Self::Cookie => 3,
            Self::FormArg | Self::Json | Self::BodyRaw => 4,
        }
    }
    #[inline]
    pub const fn category(self) -> &'static str {
        ["path", "query", "header", "cookie", "body"][self.cat_idx()]
    }
    /// `+` decodes as space ONLY in form-urlencoded query/form fields (BUG-6a).
    #[inline]
    pub const fn plus_as_space(self) -> bool {
        matches!(self, Self::QueryRaw | Self::QueryArg | Self::FormArg)
    }
}

#[inline]
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ---------------------------------------------------------------------------
// 1. Zero-Spill aarch64 NEON / Portable Clean-Traffic Prefilter
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CleanMode {
    Plain = 0,
    Query = 1,
    Json = 2,
    Header = 3,
    Cookie = 4,
}

#[derive(Clone, Copy)]
struct NibPair {
    lo: [u8; 16],
    hi: [u8; 16],
}
const EMPTY_NIB: NibPair = NibPair {
    lo: [0; 16],
    hi: [0; 16],
};

#[repr(C, align(64))]
struct ScanTables {
    #[cfg(target_arch = "aarch64")]
    digram: [NibPair; 2],
    #[cfg(target_arch = "aarch64")]
    k0: NibPair,
    #[cfg(target_arch = "aarch64")]
    kw4: [[u8; 32]; 4],
    mode_trig: [NibPair; 5],
    #[cfg(target_arch = "aarch64")]
    ua3: [[u8; 32]; 3],
}

const fn set_nib(p: &mut NibPair, b: u8, bit: u8) {
    p.lo[(b & 0xf) as usize] |= bit;
    p.hi[(b >> 4) as usize] |= bit;
}

const fn build_scan_tables() -> ScanTables {
    // Rows 0 (0x00..0x0f) and 1 (0x10..0x1f) are ALL bad, so they share bit 0x01 with
    // zero cross-row collisions. That frees a second aux bit so hi=2 (`(` / `)`) uses 0x40
    // and hi=3 (`;`) uses 0x80 — mathematically exact across all 256 bytes (zero FPs on '+', '8', '9').
    const HI_BIT: [u8; 16] = [
        0x01, 0x01, 0x02, 0x04, 0, 0x08, 0x10, 0x20, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    const MODE_BAD: [&[u8]; 5] = [b"\"()=;&", b"\"();+", b"()=;&", b"\"", b"\"()&"];
    const MODE_AUX_HI2: [&[u8]; 5] = [b"", b"", b"", b"()", b""];
    const MODE_AUX_HI3: [&[u8]; 5] = [b"", b"", b"", b";", b";"];
    #[cfg(target_arch = "aarch64")]
    const DIG: [&[u8]; 8] = [
        b"..",
        b"--",
        b"/*",
        b"{{",
        b"t:T:a:A:",
        b" :",
        b"0x0X",
        b"&&",
    ];
    #[cfg(target_arch = "aarch64")]
    const KW4: [&[u8]; 8] = [
        b"n.ina.go169.uniotfiltexmleepgexphellsloa",
        b"t.incmd.07060:0:selechmab-in",
        b"r://bin/w.lojavampfitforttimval ldap",
        b" or  and lik",
        b"0or 0and0lik",
        b"t://tftpoc/s/tcpognlfd00a9fe",
        b"hp:/ct:/etc/::1]_schctvadocuhoam",
        b"p://er:/e://0.10d_firlikxor ",
    ];
    #[cfg(target_arch = "aarch64")]
    const UA3: [&[u8]; 8] = [
        b"lmanikjae",
        b"nuccunrox",
        b"ssusscffu",
        b"zgrgob",
        b"rbuwfu",
        b"hydnma",
        b"wpsurp",
        b"tsppsc",
    ];
    let mut t = ScanTables {
        #[cfg(target_arch = "aarch64")]
        digram: [EMPTY_NIB; 2],
        #[cfg(target_arch = "aarch64")]
        k0: EMPTY_NIB,
        #[cfg(target_arch = "aarch64")]
        kw4: [[0; 32]; 4],
        mode_trig: [EMPTY_NIB; 5],
        #[cfg(target_arch = "aarch64")]
        ua3: [[0; 32]; 3],
    };
    let mut m = 0;
    while m < 5 {
        let p = &mut t.mode_trig[m];
        let mut c = 0u8;
        while c < 32 {
            set_nib(p, c, 0x01);
            c += 1;
        }
        set_nib(p, 127, 0x20);
        let mut i = 0;
        while i < 10 {
            let b = b"'<>|$`%\\#!"[i];
            set_nib(p, b, HI_BIT[(b >> 4) as usize]);
            i += 1;
        }
        let mut i = 0;
        while i < MODE_BAD[m].len() {
            let b = MODE_BAD[m][i];
            set_nib(p, b, HI_BIT[(b >> 4) as usize]);
            i += 1;
        }
        let mut i = 0;
        while i < MODE_AUX_HI2[m].len() {
            set_nib(p, MODE_AUX_HI2[m][i], 0x40);
            i += 1;
        }
        let mut i = 0;
        while i < MODE_AUX_HI3[m].len() {
            set_nib(p, MODE_AUX_HI3[m][i], 0x80);
            i += 1;
        }
        m += 1;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut bi = 0;
        while bi < 8 {
            let bit = 1u8 << bi;
            let mut i = 0;
            while i < DIG[bi].len() {
                set_nib(&mut t.digram[0], DIG[bi][i], bit);
                set_nib(&mut t.digram[1], DIG[bi][i + 1], bit);
                i += 2;
            }
            let mut i = 0;
            while i < KW4[bi].len() {
                let c0 = KW4[bi][i];
                set_nib(&mut t.k0, c0, bit);
                if c0.is_ascii_lowercase() {
                    set_nib(&mut t.k0, c0 - 32, bit);
                }
                let mut k = 0;
                while k < 4 {
                    t.kw4[k][(KW4[bi][i + k] & 0x1f) as usize] |= bit;
                    k += 1;
                }
                i += 4;
            }
            let mut i = 0;
            while i < UA3[bi].len() {
                let mut k = 0;
                while k < 3 {
                    t.ua3[k][(UA3[bi][i + k] - b'a') as usize] |= bit;
                    k += 1;
                }
                i += 3;
            }
            bi += 1;
        }
        // Dot-glued SQLi logic (`.or `, `.and `, `.like `) shares bit 3 with `' '` (both hi=2,
        // zero cross-product with `"`), while digit-glued (`0or `..`9like `) owns bit 4 (all hi=3).
        set_nib(&mut t.k0, b'.', 1u8 << 3);
        let mut d = b'0';
        while d <= b'9' {
            set_nib(&mut t.k0, d, 1u8 << 4);
            d += 1;
        }
    }
    t
}
static SCAN_TABLES: ScanTables = build_scan_tables();

#[cfg(test)]
pub(crate) fn debug_mode_trig_byte(mode: CleanMode, b: u8) -> u8 {
    let mt = &SCAN_TABLES.mode_trig[mode as usize];
    mt.lo[(b & 0xf) as usize] & mt.hi[(b >> 4) as usize]
}

/// Detects hex-literal-glued SQLi logic keywords (`0x1or `, `0xaor `, `0x1xor `, `0x1like `)
/// without false-positiving benign strings like `1920x1080` or `0xdeadbeef`.
#[inline]
fn has_hex_glued_logic(b: &[u8]) -> bool {
    let mut i = 0usize;
    while let Some(rel) = memchr::memchr(b'0', &b[i..]) {
        let pos = i + rel;
        if pos + 4 < b.len() && matches!(b[pos + 1], b'x' | b'X') {
            let mut j = pos + 2;
            while j < b.len() && b[j].is_ascii_hexdigit() {
                j += 1;
            }
            let r = &b[j..];
            if (r.len() >= 3
                && r[..2].eq_ignore_ascii_case(b"or")
                && matches!(r[2], b' ' | b'(' | b'"' | b'@'))
                || (r.len() >= 4
                    && r[..3].eq_ignore_ascii_case(b"xor")
                    && matches!(r[3], b' ' | b'(' | b'"' | b'@'))
                || (r.len() >= 5
                    && r[..4].eq_ignore_ascii_case(b"like")
                    && matches!(r[4], b' ' | b'(' | b'"' | b'@'))
            {
                return true;
            }
            i = j;
        } else {
            i = pos + 1;
        }
    }
    false
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn load_short_neon(bytes: &[u8]) -> std::arch::aarch64::uint8x16_t {
    let mut tail = [b','; 16];
    let (n, s, d) = (bytes.len(), bytes.as_ptr(), tail.as_mut_ptr());
    macro_rules! cp {
        ($t:ty, $k:expr) => {
            d.cast::<$t>()
                .write_unaligned(s.cast::<$t>().read_unaligned());
            d.add(n - $k)
                .cast::<$t>()
                .write_unaligned(s.add(n - $k).cast::<$t>().read_unaligned());
        };
    }
    unsafe {
        if n >= 8 {
            cp!(u64, 8);
        } else if n >= 4 {
            cp!(u32, 4);
        } else if n >= 2 {
            cp!(u16, 2);
        } else if n == 1 {
            *d = *s;
        }
        std::arch::aarch64::vld1q_u8(d)
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn neon_mask64(v: std::arch::aarch64::uint8x16_t) -> u64 {
    use std::arch::aarch64::*;
    unsafe {
        vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(
            v,
        ))))
    }
}

/// Zero-spill aarch64 NEON prefilter across all request fields.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub fn fast_scan_request(
    fields: &[(&[u8], CleanMode)],
    ua: Option<&[u8]>,
    eng: &BuiltinEngine,
) -> bool {
    use std::arch::aarch64::*;
    let tbl = &SCAN_TABLES;
    let (mut q_long, mut aux_mask) = (false, 0u64);
    unsafe {
        let ld32 = |a: &[u8; 32]| uint8x16x2_t(vld1q_u8(a.as_ptr()), vld1q_u8(a.as_ptr().add(16)));
        let (m0f, m9f, z) = (vdupq_n_u8(0x0f), vdupq_n_u8(0x9f), vdupq_n_u8(0));
        let (mut acc_trig, mut acc_kw) = (z, z);
        let (d0_lo, d0_hi) = (
            vld1q_u8(tbl.digram[0].lo.as_ptr()),
            vld1q_u8(tbl.digram[0].hi.as_ptr()),
        );
        let (d1_lo, d1_hi) = (
            vld1q_u8(tbl.digram[1].lo.as_ptr()),
            vld1q_u8(tbl.digram[1].hi.as_ptr()),
        );
        let (k0_lo, k0_hi) = (vld1q_u8(tbl.k0.lo.as_ptr()), vld1q_u8(tbl.k0.hi.as_ptr()));
        let (k1_t, k2_t, k3_t) = (ld32(&tbl.kw4[1]), ld32(&tbl.kw4[2]), ld32(&tbl.kw4[3]));

        for (fi, &(raw, mode)) in fields.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            if raw.len() > MAX_FIELD_BYTES {
                return false;
            }
            let bytes = raw;
            if mode == CleanMode::Query && bytes.len() >= max_extracted_fields() {
                q_long = true;
            }
            let mt = &tbl.mode_trig[mode as usize];
            let (t_lo, t_hi) = (vld1q_u8(mt.lo.as_ptr()), vld1q_u8(mt.hi.as_ptr()));
            let (mut acc_f, mut pd0, mut pk0, mut pk1, mut pk2) = (z, z, z, z, z);
            macro_rules! step {
                ($v:expr, $p0:expr, $q0:expr, $q1:expr, $q2:expr $(, $sv:ident)?) => {{
                    let v = $v;
                    let (lo, hi, idx) = (vandq_u8(v, m0f), vshrq_n_u8::<4>(v), vandq_u8(v, m9f));
                    acc_f = vorrq_u8(acc_f, vandq_u8(vqtbl1q_u8(t_lo, lo), vqtbl1q_u8(t_hi, hi)));
                    let d0 = vandq_u8(vqtbl1q_u8(d0_lo, lo), vqtbl1q_u8(d0_hi, hi));
                    let d1 = vandq_u8(vqtbl1q_u8(d1_lo, lo), vqtbl1q_u8(d1_hi, hi));
                    let dm = vandq_u8(vextq_u8::<15>($p0, d0), d1);
                    let k0 = vandq_u8(vqtbl1q_u8(k0_lo, lo), vqtbl1q_u8(k0_hi, hi));
                    let (k1, k2, k3) = (vqtbl2q_u8(k1_t, idx), vqtbl2q_u8(k2_t, idx), vqtbl2q_u8(k3_t, idx));
                    let km = vandq_u8(vandq_u8(vextq_u8::<13>($q0, k0), vextq_u8::<14>($q1, k1)), vandq_u8(vextq_u8::<15>($q2, k2), k3));
                    acc_kw = vorrq_u8(acc_kw, vorrq_u8(dm, km));
                    $(let _ = stringify!($sv); pd0 = d0; pk0 = k0; pk1 = k1; pk2 = k2;)?
                }};
            }
            let (len, ptr, mut i) = (bytes.len(), bytes.as_ptr(), 0usize);
            while i + 16 <= len {
                step!(vld1q_u8(ptr.add(i)), pd0, pk0, pk1, pk2, save);
                i += 16;
            }
            let rem = len - i;
            if rem > 0 {
                if len >= 16 {
                    if rem > 13 {
                        step!(vld1q_u8(ptr.add(i - 3)), z, z, z, z);
                    }
                    step!(vld1q_u8(ptr.add(len - 16)), z, z, z, z);
                } else {
                    step!(load_short_neon(bytes), z, z, z, z);
                }
            }
            acc_trig = vorrq_u8(acc_trig, acc_f);
            if matches!(mode, CleanMode::Header | CleanMode::Cookie) && vmaxvq_u8(acc_f) >= 0x40 {
                aux_mask |= 1u64 << fi.min(63);
            }
        }
        if vmaxvq_u8(vandq_u8(acc_trig, vdupq_n_u8(0x3f))) != 0 {
            return false;
        }
        let kw_any = vmaxvq_u8(acc_kw) != 0;
        if let Some(u) = ua
            && ua_might_be_scanner(u)
            && is_scanner_ua(u, eng)
        {
            return false;
        }
        if (aux_mask != 0 || q_long) && !check_aux_fields(fields, aux_mask, q_long) {
            return false;
        }
        if kw_any {
            return verify_kw_cold(fields, eng);
        }
    }
    true
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
fn check_aux_fields(fields: &[(&[u8], CleanMode)], aux_mask: u64, q_long: bool) -> bool {
    for (fi, &(raw, mode)) in fields.iter().enumerate() {
        if raw.is_empty() {
            continue;
        }
        let b = &raw[..raw.len().min(MAX_FIELD_BYTES)];
        let aux_flagged = (aux_mask & (1u64 << fi.min(63))) != 0;
        let max_fields = max_extracted_fields();
        let hit = match mode {
            CleanMode::Query if q_long && b.len() >= max_fields => {
                b.iter().filter(|&&c| c == b'&').count() >= max_fields
            }
            CleanMode::Header if aux_flagged => aux_suspicious::<true>(b),
            CleanMode::Cookie if aux_flagged => {
                (b.len() >= max_fields && b.iter().filter(|&&c| c == b';').count() >= max_fields)
                    || aux_suspicious::<false>(b)
            }
            _ => false,
        };
        if hit {
            return false;
        }
    }
    true
}

#[cfg(target_arch = "aarch64")]
#[cold]
#[inline(never)]
fn verify_kw_cold(fields: &[(&[u8], CleanMode)], eng: &BuiltinEngine) -> bool {
    fields.iter().all(|&(r, _)| {
        if r.is_empty() {
            return true;
        }
        let b = &r[..r.len().min(MAX_FIELD_BYTES)];
        !eng.fast_prefilter.is_match(b) && !has_hex_glued_logic(b)
    })
}

#[cfg(not(target_arch = "aarch64"))]
pub fn fast_scan_request(
    fields: &[(&[u8], CleanMode)],
    ua: Option<&[u8]>,
    eng: &BuiltinEngine,
) -> bool {
    ua.is_none_or(|u| !is_scanner_ua(u, eng))
        && fields.iter().all(|&(b, m)| is_strictly_clean(b, m, eng))
}

#[cfg_attr(target_arch = "aarch64", inline(never))]
pub fn ua_might_be_scanner(ua: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        if ua.len() < 4 {
            return false;
        }
        unsafe {
            use std::arch::aarch64::*;
            let (m20, ma, z) = (vdupq_n_u8(0x20), vdupq_n_u8(b'a'), vdupq_n_u8(0));
            let ld32 =
                |a: &[u8; 32]| uint8x16x2_t(vld1q_u8(a.as_ptr()), vld1q_u8(a.as_ptr().add(16)));
            let (u0, u1, u2) = (
                ld32(&SCAN_TABLES.ua3[0]),
                ld32(&SCAN_TABLES.ua3[1]),
                ld32(&SCAN_TABLES.ua3[2]),
            );
            let (mut acc, mut p0, mut p1) = (z, z, z);
            macro_rules! ustep {
                ($v:expr, $q0:expr, $q1:expr $(, $sv:ident)?) => {{
                    let idx = vsubq_u8(vorrq_u8($v, m20), ma);
                    let (m0, m1, m2) = (vqtbl2q_u8(u0, idx), vqtbl2q_u8(u1, idx), vqtbl2q_u8(u2, idx));
                    acc = vorrq_u8(acc, vandq_u8(vandq_u8(vextq_u8::<14>($q0, m0), vextq_u8::<15>($q1, m1)), m2));
                    $(let _ = stringify!($sv); p0 = m0; p1 = m1;)?
                }};
            }
            let (len, ptr, mut i) = (ua.len(), ua.as_ptr(), 0usize);
            while i + 16 <= len {
                ustep!(vld1q_u8(ptr.add(i)), p0, p1, save);
                i += 16;
            }
            let rem = len - i;
            if rem > 0 {
                if len >= 16 {
                    if rem > 14 {
                        ustep!(vld1q_u8(ptr.add(i - 2)), z, z);
                    }
                    ustep!(vld1q_u8(ptr.add(len - 16)), z, z);
                } else {
                    ustep!(load_short_neon(ua), z, z);
                }
            }
            vmaxvq_u8(acc) != 0
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        ua.len() >= 4
    }
}

#[inline(always)]
fn semi_at_suspicious<const HEADER: bool>(bytes: &[u8], semi_idx: usize) -> bool {
    let mut j = semi_idx + 1;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    let r = &bytes[j..];
    if r.is_empty() {
        return false;
    }
    let sw = |p: &[u8]| r.len() >= p.len() && r[..p.len()].eq_ignore_ascii_case(p);
    let cmd = |p: &[u8]| sw(p) && r.get(p.len()).is_some_and(u8::is_ascii_whitespace);
    let hit = match r[0].to_ascii_lowercase() {
        b'/' => sw(b"/bin/") || sw(b"/usr/bin/"),
        b'a' => sw(b"alter"),
        b'b' => sw(b"bash"),
        b'c' => cmd(b"cat") || cmd(b"curl") || sw(b"cmd.exe") || sw(b"create"),
        b'd' => sw(b"drop") || sw(b"delete") || sw(b"declare"),
        b'e' => sw(b"exec"),
        b'g' => sw(b"group"),
        b'h' => sw(b"having"),
        b'i' => {
            sw(b"insert")
                || (sw(b"id")
                    && r.get(2)
                        .is_none_or(|&b| b.is_ascii_whitespace() || b == b';'))
        }
        b'n' => cmd(b"nc"),
        b'o' => sw(b"order"),
        b'p' => sw(b"python") || sw(b"perl") || sw(b"powershell"),
        b's' => sw(b"select") || cmd(b"sh") || sw(b"shutdown"),
        b't' => sw(b"truncate"),
        b'u' => sw(b"update"),
        b'w' => cmd(b"wget") || sw(b"whoami") || sw(b"waitfor"),
        _ => false,
    };
    if hit {
        return true;
    }
    // In Header mode, the full header string enters detect_sqli(), where `;D` matches stacked
    // SQL statement starters and `;f(` / `;U` match functions/unions. Avoid triggering slow-path
    // SQLi on benign header params like `; by=1` or `; end` while preserving stacked SQLi/RCE.
    if HEADER && (r[0].is_ascii_alphabetic() || matches!(r[0], b'_' | b'@')) {
        let mut end = 1usize;
        while end < r.len() && (r[end].is_ascii_alphanumeric() || matches!(r[end], b'_' | b'$')) {
            end += 1;
        }
        let w = &r[..end];
        return is_sql_stmt_start(w) || matches!(classify_sql_word(w), Tok::Union | Tok::Func);
    }
    false
}

#[inline(always)]
fn is_sql_stmt_start(w: &[u8]) -> bool {
    let Some(&first) = w.first() else {
        return false;
    };
    let eq = |p: &[u8]| w.eq_ignore_ascii_case(p);
    match (first.to_ascii_lowercase(), w.len()) {
        (b'a', 5) => eq(b"alter"),
        (b'c', 6) => eq(b"create"),
        (b'd', 4) => eq(b"drop"),
        (b'd', 6) => eq(b"delete"),
        (b'd', 7) => eq(b"declare"),
        (b'e', 4) => eq(b"exec"),
        (b'e', 7) => eq(b"execute"),
        (b'i', 6) => eq(b"insert"),
        (b's', 6) => eq(b"select"),
        (b's', 8) => eq(b"shutdown"),
        (b't', 8) => eq(b"truncate"),
        (b'u', 6) => eq(b"update"),
        (b'w', 7) => eq(b"waitfor"),
        _ => false,
    }
}

#[inline(always)]
fn is_sql_dotted_pkg(prefix: &[u8]) -> bool {
    match (prefix.first().map(u8::to_ascii_lowercase), prefix.len()) {
        (Some(b'i'), 18) => prefix.eq_ignore_ascii_case(b"information_schema"),
        (Some(b'd'), 9) => prefix.eq_ignore_ascii_case(b"dbms_pipe"),
        (Some(b'u'), 8) => prefix.eq_ignore_ascii_case(b"utl_http"),
        (Some(b'u'), 10) => prefix.eq_ignore_ascii_case(b"utl_inaddr"),
        _ => false,
    }
}

#[inline(always)]
fn semi_precedes_named_html_entity(bytes: &[u8], semi_idx: usize) -> bool {
    // Named HTML entities decoded by `decode_html_entities`:
    // lt, gt, quot, apos, amp, colon, tab, newline (lengths 2..=7; `&<name>;` = 4..=9 bytes).
    if semi_idx < 3 {
        return false;
    }
    let start = semi_idx.saturating_sub(8);
    let mut k = semi_idx - 2;
    loop {
        if bytes[k] == b'&' {
            let name = &bytes[k + 1..semi_idx];
            return match name.len() {
                2 => name.eq_ignore_ascii_case(b"lt") || name.eq_ignore_ascii_case(b"gt"),
                3 => name.eq_ignore_ascii_case(b"amp") || name.eq_ignore_ascii_case(b"tab"),
                4 => name.eq_ignore_ascii_case(b"quot") || name.eq_ignore_ascii_case(b"apos"),
                5 => name.eq_ignore_ascii_case(b"colon"),
                7 => name.eq_ignore_ascii_case(b"newline"),
                _ => false,
            };
        }
        if k <= start || !bytes[k].is_ascii_alphabetic() {
            return false;
        }
        k -= 1;
    }
}

#[inline(always)]
fn rparen_followed_by_sql_logic(r: &[u8]) -> bool {
    let mut s = 0usize;
    while s < r.len() && r[s].is_ascii_whitespace() {
        s += 1;
    }
    let t = &r[s..];
    let is_word_end = |len: usize| {
        t.get(len)
            .is_none_or(|&c| !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$')))
    };
    (t.len() >= 2 && t[..2].eq_ignore_ascii_case(b"or") && is_word_end(2))
        || (t.len() >= 3
            && (t[..3].eq_ignore_ascii_case(b"and") || t[..3].eq_ignore_ascii_case(b"xor"))
            && is_word_end(3))
        || (t.len() >= 4 && t[..4].eq_ignore_ascii_case(b"like") && is_word_end(4))
}

#[inline(always)]
fn check_aux_at(bytes: &[u8], i: usize) -> bool {
    match bytes[i] {
        b'(' => {
            if i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'$'))
            {
                return true;
            }
            let mut p = i;
            while p > 0 && bytes[p - 1].is_ascii_whitespace() {
                p -= 1;
            }
            let end = p;
            while p > 0
                && (bytes[p - 1].is_ascii_alphanumeric()
                    || matches!(bytes[p - 1], b'_' | b'$' | b'.'))
            {
                p -= 1;
            }
            let w = &bytes[p..end];
            if w.len() < 2 {
                return false;
            }
            let tok = if let Some(dot) = memchr::memchr(b'.', w) {
                if is_sql_dotted_pkg(&w[..dot]) {
                    classify_sql_word(&w[..dot])
                } else {
                    Tok::Word
                }
            } else {
                classify_sql_word(w)
            };
            matches!(tok, Tok::Func | Tok::Logic | Tok::Union | Tok::Kw)
                || (w.len() >= 4
                    && [
                        b"eval"[..].as_ref(),
                        b"settimeout",
                        b"expression",
                        b"fromcharcode",
                    ]
                    .iter()
                    .any(|k| w.eq_ignore_ascii_case(k)))
        }
        b')' => rparen_followed_by_sql_logic(&bytes[(i + 1).min(bytes.len())..]),
        _ => semi_precedes_named_html_entity(bytes, i) || semi_at_suspicious::<true>(bytes, i),
    }
}

#[inline(always)]
fn aux_suspicious<const HEADER: bool>(bytes: &[u8]) -> bool {
    let hit_at = |k: usize| {
        if HEADER {
            check_aux_at(bytes, k)
        } else {
            semi_at_suspicious::<false>(bytes, k)
        }
    };
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use std::arch::aarch64::*;
        let (lp, rp, sc) = (vdupq_n_u8(b'('), vdupq_n_u8(b')'), vdupq_n_u8(b';'));
        let (ptr, len, mut i) = (bytes.as_ptr(), bytes.len(), 0usize);
        while i + 16 <= len {
            let v = vld1q_u8(ptr.add(i));
            let hit = if HEADER {
                vorrq_u8(vorrq_u8(vceqq_u8(v, lp), vceqq_u8(v, rp)), vceqq_u8(v, sc))
            } else {
                vceqq_u8(v, sc)
            };
            let mut m = neon_mask64(hit);
            while m != 0 {
                let pos = (m.trailing_zeros() >> 2) as usize;
                if hit_at(i + pos) {
                    return true;
                }
                m &= !(0xfu64 << (pos << 2));
            }
            i += 16;
        }
        (i..len).any(|k| {
            (if HEADER {
                matches!(bytes[k], b'(' | b')' | b';')
            } else {
                bytes[k] == b';'
            }) && hit_at(k)
        })
    }
    #[cfg(not(target_arch = "aarch64"))]
    bytes.iter().enumerate().any(|(k, &b)| {
        (if HEADER {
            matches!(b, b'(' | b')' | b';')
        } else {
            b == b';'
        }) && hit_at(k)
    })
}

#[cfg(any(test, not(target_arch = "aarch64")))]
#[inline]
pub(crate) fn is_strictly_clean_portable(
    bytes: &[u8],
    mode: CleanMode,
    engine: &BuiltinEngine,
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.len() > MAX_FIELD_BYTES {
        return false;
    }
    let mt = &SCAN_TABLES.mode_trig[mode as usize];
    let acc = bytes.iter().fold(0u8, |a, &c| {
        a | (mt.lo[(c & 0xf) as usize] & mt.hi[(c >> 4) as usize])
    });
    if (acc & 0x3f) != 0 {
        return false;
    }
    let max_fields = max_extracted_fields();
    let q_ovf = mode == CleanMode::Query
        && bytes.len() >= max_fields
        && bytes.iter().filter(|&&c| c == b'&').count() >= max_fields;
    let c_ovf = mode == CleanMode::Cookie
        && bytes.len() >= max_fields
        && bytes.iter().filter(|&&c| c == b';').count() >= max_fields;
    let aux = (acc & 0xc0) != 0
        && if mode == CleanMode::Header {
            aux_suspicious::<true>(bytes)
        } else {
            aux_suspicious::<false>(bytes)
        };
    !q_ovf
        && !c_ovf
        && !aux
        && !engine.fast_prefilter.is_match(bytes)
        && !has_hex_glued_logic(bytes)
}

#[inline]
pub fn is_strictly_clean(bytes: &[u8], mode: CleanMode, engine: &BuiltinEngine) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if bytes.len() > MAX_FIELD_BYTES {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        fast_scan_request(&[(bytes, mode)], None, engine)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        is_strictly_clean_portable(bytes, mode, engine)
    }
}

// ---------------------------------------------------------------------------
// 2. Bounded Anti-Evasion Normalization (BUG-6a & BUG-6b)
// ---------------------------------------------------------------------------

pub struct NormalizedValue<'a> {
    pub decoded: Cow<'a, str>,
    pub sql_folded: Cow<'a, str>,
    pub double_encoded: bool,
}

fn percent_decode_once(input: &str, plus: bool) -> (String, bool) {
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let (b, mut out, mut chg, mut i) =
        (input.as_bytes(), Vec::with_capacity(input.len()), false, 0);
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h1), Some(h2)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h1 << 4) | h2);
            chg = true;
            i += 3;
        } else if plus && b[i] == b'+' {
            out.push(b' ');
            chg = true;
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), chg)
}

/// Decodes named HTML entities plus zero-padded & semicolon-less numeric entities (BUG-6b).
pub fn decode_html_entities(input: &str) -> Cow<'_, str> {
    const NAMED: &[(&[u8], char)] = &[
        (b"lt", '<'),
        (b"gt", '>'),
        (b"quot", '"'),
        (b"apos", '\''),
        (b"amp", '&'),
        (b"colon", ':'),
        (b"tab", '\t'),
        (b"newline", '\n'),
        (b"nbsp", '\u{00a0}'),
        (b"mdash", '\u{2014}'),
        (b"ndash", '\u{2013}'),
        (b"rsquo", '\u{2019}'),
        (b"lsquo", '\u{2018}'),
        (b"rdquo", '\u{201d}'),
        (b"ldquo", '\u{201c}'),
        (b"hellip", '\u{2026}'),
        (b"copy", '\u{00a9}'),
        (b"reg", '\u{00ae}'),
        (b"trade", '\u{2122}'),
        (b"bull", '\u{2022}'),
        (b"middot", '\u{00b7}'),
    ];
    let b = input.as_bytes();
    if memchr::memchr(b'&', b).is_none() {
        return Cow::Borrowed(input);
    }
    let (mut out, mut i, mut chg) = (String::with_capacity(input.len()), 0, false);
    while i < b.len() {
        if b[i] == b'&' && i + 2 < b.len() {
            if b[i + 1] == b'#' {
                let hex = matches!(b.get(i + 2), Some(b'x' | b'X'));
                let st = i + 2 + usize::from(hex);
                let mut j = st;
                // Skip arbitrary leading zeros (valid in HTML5 numeric character references)
                // so attackers cannot push payload digits past a fixed 32-digit window.
                while j < b.len() && b[j] == b'0' {
                    j += 1;
                }
                let nz_start = j;
                let nz_lim = (nz_start + 9).min(b.len());
                while j < nz_lim
                    && if hex {
                        b[j].is_ascii_hexdigit()
                    } else {
                        b[j].is_ascii_digit()
                    }
                {
                    j += 1;
                }
                let any_digits = j > st;
                let too_many_nz = j == nz_lim
                    && j < b.len()
                    && if hex {
                        b[j].is_ascii_hexdigit()
                    } else {
                        b[j].is_ascii_digit()
                    };
                let ch = (any_digits && !too_many_nz)
                    .then(|| {
                        let s = if j == nz_start {
                            "0"
                        } else {
                            &input[nz_start..j]
                        };
                        u32::from_str_radix(s, if hex { 16 } else { 10 })
                            .ok()
                            .and_then(char::from_u32)
                    })
                    .flatten();
                if let Some(c) = ch {
                    out.push(c);
                    chg = true;
                    i = j + usize::from(b.get(j) == Some(&b';'));
                    continue;
                }
            } else if let Some(rel) = memchr::memchr(b';', &b[i + 1..(i + 10).min(b.len())])
                && let Some(&(_, c)) = NAMED
                    .iter()
                    .find(|&&(n, _)| b[i + 1..i + 1 + rel].eq_ignore_ascii_case(n))
            {
                out.push(c);
                chg = true;
                i += rel + 2;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if chg {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(input)
    }
}

fn fold_sql_comments(input: &str) -> Cow<'_, str> {
    if !input.contains("/*") {
        return Cow::Borrowed(input);
    }
    let (b, mut out, mut i) = (input.as_bytes(), String::with_capacity(input.len()), 0);
    while i < b.len() {
        if b.get(i..i + 2) == Some(b"/*")
            && let Some(cl) = input[i + 2..].find("*/")
        {
            out.push(' ');
            if let Some(ab) = input[i + 2..i + 2 + cl].strip_prefix('!') {
                out.push_str(ab.trim_start_matches(|c: char| c.is_ascii_digit()));
                out.push(' ');
            }
            i += cl + 4;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Cow::Owned(out)
}

pub(crate) struct NormalizedFast<'a> {
    pub decoded: Cow<'a, str>,
    sql_folded_override: Option<String>,
    pub double_encoded: bool,
}
impl NormalizedFast<'_> {
    #[inline]
    pub fn sql_folded(&self) -> &str {
        self.sql_folded_override
            .as_deref()
            .unwrap_or(self.decoded.as_ref())
    }
}

pub(crate) fn normalize_bounded_fast<'a>(raw: &'a str, plus_as_space: bool) -> NormalizedFast<'a> {
    let (mut cur, mut dbl) = (Cow::Borrowed(truncate_utf8(raw, MAX_FIELD_BYTES)), false);
    for pass in 0..2 {
        let plus = plus_as_space && pass == 0;
        if memchr::memchr(b'%', cur.as_bytes()).is_none()
            && (!plus || memchr::memchr(b'+', cur.as_bytes()).is_none())
        {
            break;
        }
        let (next, changed) = percent_decode_once(&cur, plus);
        if !changed {
            break;
        }
        if pass == 1 {
            dbl = next
                .as_bytes()
                .iter()
                .any(|&x| b"./\\'\"<>;|$()\0".contains(&x));
        }
        cur = Cow::Owned(next);
    }
    if cur.as_bytes().contains(&0) {
        cur = Cow::Owned(cur.replace('\0', ""));
    }
    if let Cow::Owned(s) = decode_html_entities(&cur) {
        cur = Cow::Owned(s);
    }
    if cur.as_bytes().contains(&0) {
        cur = Cow::Owned(cur.replace('\0', ""));
    }
    let sql_folded_override = match fold_sql_comments(&cur) {
        Cow::Borrowed(_) => None,
        Cow::Owned(s) => Some(s),
    };
    NormalizedFast {
        decoded: cur,
        sql_folded_override,
        double_encoded: dbl,
    }
}

pub fn normalize_bounded<'a>(raw: &'a str, plus_as_space: bool) -> NormalizedValue<'a> {
    let fast = normalize_bounded_fast(raw, plus_as_space);
    let sql_folded = match fast.sql_folded_override {
        Some(s) => Cow::Owned(s),
        None => fast.decoded.clone(),
    };
    NormalizedValue {
        decoded: fast.decoded,
        sql_folded,
        double_encoded: fast.double_encoded,
    }
}

// ---------------------------------------------------------------------------
// 3. Stack-Only Linear-Time SQLi Lexer (BUG-6c & BUG-6e)
// ---------------------------------------------------------------------------

const SQLI_WINDOW_TOKENS: usize = 64;
/// Maximum SQLi fingerprint length in `SQLI_FP_STR` is 6 bytes; keeping 8 overlapping tokens
/// across rolling windows guarantees exact equivalence with unbounded token matching.
const SQLI_WINDOW_OVERLAP: usize = 8;
const SQLI_FP_STR: &str = "s&1o1 1&1o1 s&sos 1&sos s)o1 s)&1o1 1)&1o1 s)&sos s&1c 1&1c s&sc s&nc 1&nc sknc 1knc skknc 1kknc s&no s&(1o1 1&(1o1 s&(sos s)&( s&vo1 s&vos 1&vo1 s)c sc sUk 1Uk vUk s)Uk 1)Uk sUk1 1Uk1 Uk1 Ukk Ukf Ukv Uks Uk( U(k s;D 1;D s);D 1);D v;D ;D( ;Dv ;Dk ;DD s&f( 1&f( s)&f( 1)&f( s;f( 1;f( so1&f( 1o1&f( k(f( kf( 1of( sof( &f(1) &(k s&(k 1&(k s)kk1 skk1 1kk1c s&1o( 1&1o(";

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Tok {
    Str = b's',
    Num = b'1',
    Word = b'v',
    Kw = b'k',
    Stmt = b'D',
    Union = b'U',
    Logic = b'&',
    Func = b'f',
    Null = b'n',
    Op = b'o',
    LParen = b'(',
    RParen = b')',
    Comma = b',',
    Semi = b';',
    Comment = b'c',
}

#[inline]
fn lower_buf<'a>(word: &[u8], buf: &'a mut [u8; 40]) -> Option<&'a [u8]> {
    if word.len() > buf.len() {
        return None;
    }
    for (d, &b) in buf.iter_mut().zip(word) {
        *d = b.to_ascii_lowercase();
    }
    Some(&buf[..word.len()])
}

/// Direct O(1) `(first_byte_lower, len)` SQL keyword classifier — zero `OnceLock`,
/// zero stack buffer copy, zero binary-search cache misses on rolling SQLi windows.
#[inline(always)]
fn classify_sql_word(w: &[u8]) -> Tok {
    let Some(&first) = w.first() else {
        return Tok::Word;
    };
    let eq = |p: &[u8]| w.eq_ignore_ascii_case(p);
    match (first.to_ascii_lowercase(), w.len()) {
        (b'a', 3) if eq(b"and") => Tok::Logic,
        (b'a', 3) if eq(b"all") => Tok::Kw,
        (b'a', 5) if eq(b"alter") => Tok::Kw,
        (b'a', 5) if eq(b"ascii") => Tok::Func,
        (b'b', 2) if eq(b"by") => Tok::Kw,
        (b'b', 9) if eq(b"benchmark") => Tok::Func,
        (b'c', 3) if eq(b"chr") => Tok::Func,
        (b'c', 4) if eq(b"char") => Tok::Func,
        (b'c', 4) if eq(b"case") || eq(b"cast") => Tok::Kw,
        (b'c', 5) if eq(b"count") => Tok::Func,
        (b'c', 6) if eq(b"concat") => Tok::Func,
        (b'c', 6) if eq(b"create") => Tok::Kw,
        (b'c', 7) if eq(b"convert") => Tok::Kw,
        (b'c', 12) if eq(b"current_user") => Tok::Func,
        (b'd', 3) if eq(b"div") => Tok::Kw,
        (b'd', 4) if eq(b"drop") || eq(b"dual") => Tok::Kw,
        (b'd', 5) if eq(b"delay") => Tok::Kw,
        (b'd', 6) if eq(b"delete") => Tok::Kw,
        (b'd', 7) if eq(b"declare") => Tok::Kw,
        (b'd', 8) if eq(b"database") => Tok::Func,
        (b'd', 8) if eq(b"dumpfile") || eq(b"distinct") => Tok::Kw,
        (b'd', 9) if eq(b"dbms_pipe") => Tok::Func,
        (b'e', 3) if eq(b"end") => Tok::Kw,
        (b'e', 4) if eq(b"exec") || eq(b"else") => Tok::Kw,
        (b'e', 7) if eq(b"execute") => Tok::Kw,
        (b'e', 12) if eq(b"extractvalue") => Tok::Func,
        (b'f', 4) if eq(b"from") => Tok::Kw,
        (b'f', 5) if eq(b"false") => Tok::Null,
        (b'g', 5) if eq(b"group") => Tok::Kw,
        (b'g', 12) if eq(b"group_concat") => Tok::Func,
        (b'h', 3) if eq(b"hex") => Tok::Func,
        (b'h', 6) if eq(b"having") => Tok::Kw,
        (b'i', 2) if eq(b"is") => Tok::Kw,
        (b'i', 4) if eq(b"into") => Tok::Kw,
        (b'i', 6) if eq(b"insert") => Tok::Kw,
        (b'i', 18) if eq(b"information_schema") => Tok::Kw,
        (b'l', 4) if eq(b"like") => Tok::Logic,
        (b'l', 5) if eq(b"limit") => Tok::Kw,
        (b'l', 9) if eq(b"load_file") => Tok::Func,
        (b'm', 3) if eq(b"md5") => Tok::Func,
        (b'm', 3) if eq(b"mod") => Tok::Kw,
        (b'n', 3) if eq(b"not") => Tok::Kw,
        (b'n', 4) if eq(b"null") => Tok::Null,
        (b'o', 2) if eq(b"or") => Tok::Logic,
        (b'o', 5) if eq(b"order") => Tok::Kw,
        (b'o', 6) if eq(b"offset") => Tok::Kw,
        (b'o', 7) if eq(b"outfile") => Tok::Kw,
        (b'p', 8) if eq(b"pg_sleep") => Tok::Func,
        (b'r', 5) if eq(b"rlike") => Tok::Logic,
        (b'r', 6) if eq(b"regexp") => Tok::Logic,
        (b's', 4) if eq(b"sha1") => Tok::Func,
        (b's', 5) if eq(b"sleep") => Tok::Func,
        (b's', 6) if eq(b"substr") => Tok::Func,
        (b's', 6) if eq(b"select") || eq(b"schema") => Tok::Kw,
        (b's', 8) if eq(b"schemata") || eq(b"shutdown") => Tok::Kw,
        (b's', 9) if eq(b"substring") => Tok::Func,
        (b's', 10) if eq(b"sysobjects") || eq(b"syscolumns") => Tok::Kw,
        (b's', 11) if eq(b"system_user") => Tok::Func,
        (b's', 12) if eq(b"session_user") => Tok::Func,
        (b't', 4) if eq(b"true") => Tok::Null,
        (b't', 4) if eq(b"then") => Tok::Kw,
        (b't', 5) if eq(b"table") => Tok::Kw,
        (b't', 6) if eq(b"tables") => Tok::Kw,
        (b't', 8) if eq(b"truncate") => Tok::Kw,
        (b'u', 5) if eq(b"union") => Tok::Union,
        (b'u', 5) if eq(b"unhex") => Tok::Func,
        (b'u', 6) if eq(b"update") => Tok::Kw,
        (b'u', 8) if eq(b"utl_http") => Tok::Func,
        (b'u', 9) if eq(b"updatexml") => Tok::Func,
        (b'u', 10) if eq(b"utl_inaddr") => Tok::Func,
        (b'v', 7) if eq(b"version") => Tok::Func,
        (b'w', 4) if eq(b"when") => Tok::Kw,
        (b'w', 5) if eq(b"where") => Tok::Kw,
        (b'w', 7) if eq(b"waitfor") => Tok::Kw,
        (b'x', 3) if eq(b"xor") => Tok::Logic,
        (b'x', 11) if eq(b"xp_cmdshell") => Tok::Func,
        _ => Tok::Word,
    }
}

fn skip_quoted(b: &[u8], mut i: usize, q: u8) -> (usize, bool) {
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
        } else if b[i] == q {
            if b.get(i + 1) == Some(&q) {
                i += 2;
            } else {
                return (i + 1, true);
            }
        } else {
            i += 1;
        }
    }
    (i, false)
}

#[inline]
fn check_sqli_window(window: &[u8], leading_q: Option<u8>, eng: &BuiltinEngine) -> Option<SqliHit> {
    for m in eng.sqli_fp.find_overlapping_iter(window) {
        let pat = eng.sqli_fp_pats[m.pattern().as_usize()];
        if leading_q.is_none() && matches!(pat, "sc" | "s)c") {
            continue;
        }
        let sc = if leading_q.is_some() {
            if matches!(pat, "sc" | "s)c") { 8 } else { 10 }
        } else if pat.contains(['U', ';', 'f']) {
            10
        } else {
            8
        };
        return Some(SqliHit {
            fingerprint: pat,
            severity_score: sc,
        });
    }
    None
}

fn scan_sqli_stream(input: &str, leading_q: Option<u8>, eng: &BuiltinEngine) -> Option<SqliHit> {
    let mut fp = [0u8; SQLI_WINDOW_TOKENS];
    let (b, mut i, mut len) = (input.as_bytes(), 0, 0usize);
    macro_rules! push {
        ($tok:expr) => {{
            let tok = $tok;
            let tb = tok as u8;
            if !(len > 0 && fp[len - 1] == tb && matches!(tok, Tok::Logic | Tok::Op | Tok::Comment))
            {
                fp[len] = tb;
                len += 1;
                if len == SQLI_WINDOW_TOKENS {
                    if let Some(hit) = check_sqli_window(&fp[..len], leading_q, eng) {
                        return Some(hit);
                    }
                    fp.copy_within(
                        SQLI_WINDOW_TOKENS - SQLI_WINDOW_OVERLAP..SQLI_WINDOW_TOKENS,
                        0,
                    );
                    len = SQLI_WINDOW_OVERLAP;
                }
            }
        }};
    }
    if let Some(q) = leading_q {
        let (ni, closed) = skip_quoted(b, 0, q);
        if !closed {
            return None;
        }
        push!(Tok::Str);
        i = ni;
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let tok = match c {
            b'\'' | b'"' => {
                i = skip_quoted(b, i + 1, c).0;
                Tok::Str
            }
            b'-' if b.get(i + 1) == Some(&b'-') => {
                push!(Tok::Comment);
                break;
            }
            b'#' => {
                push!(Tok::Comment);
                break;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                Tok::Comment
            }
            b'(' => {
                i += 1;
                Tok::LParen
            }
            b')' => {
                i += 1;
                Tok::RParen
            }
            b',' => {
                i += 1;
                Tok::Comma
            }
            b';' => {
                i += 1;
                Tok::Semi
            }
            b'|' | b'&' if b.get(i + 1) == Some(&c) => {
                i += 2;
                Tok::Logic
            }
            b'|' | b'&' | b'=' | b'<' | b'>' | b'!' | b'+' | b'-' | b'*' | b'/' | b'~' | b'^' => {
                i += 1 + usize::from(matches!(b.get(i + 1), Some(b'=' | b'>' | b'<')));
                Tok::Op
            }
            b'0'..=b'9' => {
                i += 1;
                if c == b'0' && matches!(b.get(i), Some(b'x' | b'X')) {
                    i += 1;
                    while i < b.len() && b[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                        i += 1;
                    }
                }
                Tok::Num
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'@' => {
                let (st, mut dot) = (i, None);
                i += 1;
                while i < b.len()
                    && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'$' | b'.'))
                {
                    if b[i] == b'.' && dot.is_none() {
                        dot = Some(i);
                    }
                    i += 1;
                }
                match dot {
                    Some(d) => {
                        let prefix = &b[st..d];
                        if is_sql_dotted_pkg(prefix) {
                            classify_sql_word(prefix)
                        } else {
                            Tok::Word
                        }
                    }
                    None => {
                        let word = &b[st..i];
                        if len > 0 && fp[len - 1] == Tok::Semi as u8 && is_sql_stmt_start(word) {
                            Tok::Stmt
                        } else {
                            classify_sql_word(word)
                        }
                    }
                }
            }
            _ => {
                i += 1;
                Tok::Comma
            }
        };
        push!(tok);
    }
    check_sqli_window(&fp[..len], leading_q, eng)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliHit {
    pub fingerprint: &'static str,
    pub severity_score: u32,
}

pub fn detect_sqli(input: &str) -> Option<SqliHit> {
    if input.len() < 4 {
        return None;
    }
    let eng = BuiltinEngine::global();
    for q in [None, Some(b'\''), Some(b'"')] {
        if let Some(qb) = q
            && memchr::memchr(qb, input.as_bytes()).is_none()
        {
            continue;
        }
        if let Some(hit) = scan_sqli_stream(input, q, eng) {
            return Some(hit);
        }
    }
    None
}

fn strip_sql_comments_compact(input: &str) -> String {
    let (b, mut out, mut i) = (input.as_bytes(), String::with_capacity(input.len()), 0);
    while i < b.len() {
        if b.get(i..i + 2) == Some(b"/*")
            && let Some(cl) = input[i + 2..].find("*/")
        {
            if let Some(ab) = input[i + 2..i + 2 + cl].strip_prefix('!') {
                out.push_str(ab.trim_start_matches(|c: char| c.is_ascii_digit()));
            }
            i += cl + 4;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

pub fn detect_sqli_with_comments(folded: &str, decoded: &str) -> Option<SqliHit> {
    detect_sqli(folded).or_else(|| {
        let open = decoded.find("/*")?;
        if !decoded[open + 2..].contains("*/") {
            return None;
        }
        let c = strip_sql_comments_compact(decoded);
        detect_sqli(&c).or_else(|| {
            let l = c.to_ascii_lowercase();
            let hit = l.contains("unionselect")
                || l.contains("unionallselect")
                || l.contains("selectfrom");
            hit.then_some(SqliHit {
                fingerprint: "comment_split_union",
                severity_score: 10,
            })
        })
    })
}

// ---------------------------------------------------------------------------
// 4. Zero-Allocation Linear-Time XSS Scanner
// ---------------------------------------------------------------------------

const DANGEROUS_TAGS: &str = "applet audio base body details embed form frame frameset iframe link math marquee meta object script source style svg video";
const EVENT_HOST_TAGS: &str = "a button div img input p select span table td textarea tr";
const XSS_EVENTS: &str = "onanimationend onanimationstart onbeforetoggle onblur onchange onclick oncontentvisibilityautostatechange oncontextmenu oncopy oncut ondblclick ondrag ondragstart ondrop onerror onfocus onfocusin onhashchange oninput onkeydown onkeypress onkeyup onload onmousedown onmouseenter onmouseleave onmousemove onmouseover onmouseup onpageshow onpaste onpointerdown onpointerenter onpointerover onpopstate onreset onscroll onsubmit ontoggle ontransitionend onwheel";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XssHit {
    pub kind: &'static str,
    pub severity_score: u32,
}

#[inline]
fn is_html_ws(c: u8) -> bool {
    c.is_ascii_whitespace() || c == 0x0b
}

#[inline]
fn matches_before_ci_skip_ws(b: &[u8], end: usize, needle: &[u8]) -> bool {
    let mut i = end;
    let mut k = needle.len();
    while k > 0 {
        while i > 0 && (b[i - 1].is_ascii_whitespace() || b[i - 1].is_ascii_control()) {
            i -= 1;
        }
        if i == 0 || b[i - 1].to_ascii_lowercase() != needle[k - 1] {
            return false;
        }
        i -= 1;
        k -= 1;
    }
    true
}

#[inline]
fn matches_after_ci_skip_ws(b: &[u8], start: usize, needle: &[u8]) -> bool {
    let mut i = start;
    let mut k = 0;
    while k < needle.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i].is_ascii_control()) {
            i += 1;
        }
        if i >= b.len() || b[i].to_ascii_lowercase() != needle[k] {
            return false;
        }
        i += 1;
        k += 1;
    }
    true
}

#[inline]
fn detect_xss_scheme(b: &[u8]) -> Option<&'static str> {
    let lim = b.len().min(MAX_FIELD_BYTES);
    let sub = &b[..lim];
    for colon in memchr::memchr_iter(b':', sub) {
        let mut p = colon;
        while p > 0 && (sub[p - 1].is_ascii_whitespace() || sub[p - 1].is_ascii_control()) {
            p -= 1;
        }
        if p == 0 {
            continue;
        }
        match sub[p - 1].to_ascii_lowercase() {
            b't' => {
                if matches_before_ci_skip_ws(sub, p, b"javascript") {
                    return Some("xss_js_scheme");
                }
                if matches_before_ci_skip_ws(sub, p, b"vbscript")
                    || matches_before_ci_skip_ws(sub, p, b"livescript")
                {
                    return Some("xss_vbs_scheme");
                }
            }
            b'a' if matches_before_ci_skip_ws(sub, p, b"data") => {
                for mime in [
                    &b"text/html"[..],
                    b"image/svg+xml",
                    b"text/javascript",
                    b"application/javascript",
                ] {
                    if matches_after_ci_skip_ws(sub, colon + 1, mime) {
                        return Some("xss_data_uri");
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn has_event_handler(b: &[u8], events: &[&[u8]]) -> bool {
    let mut buf = [0u8; 40];
    for i in 0..b.len().saturating_sub(5) {
        let prev = i == 0 || is_html_ws(b[i - 1]) || b"/\"'`<;".contains(&b[i - 1]);
        if prev && b[i].eq_ignore_ascii_case(&b'o') && b[i + 1].eq_ignore_ascii_case(&b'n') {
            let mut j = i + 2;
            while j < b.len() && j - i < 36 && b[j].is_ascii_alphabetic() {
                j += 1;
            }
            let mut k = j;
            while k < b.len() && is_html_ws(b[k]) {
                k += 1;
            }
            if j - i >= 5
                && b.get(k) == Some(&b'=')
                && lower_buf(&b[i..j], &mut buf).is_some_and(|w| events.binary_search(&w).is_ok())
            {
                return true;
            }
        }
    }
    false
}

pub fn detect_xss(input: &str) -> Option<XssHit> {
    let (b, eng, mut buf) = (input.as_bytes(), BuiltinEngine::global(), [0u8; 40]);
    if b.len() < 4 {
        return None;
    }
    if let Some(kind) = detect_xss_scheme(b) {
        return Some(XssHit {
            kind,
            severity_score: 8,
        });
    }
    let mut pos = 0;
    while let Some(rel) = memchr::memchr(b'<', &b[pos..]) {
        let mut j = pos + rel + 1;
        let closing = b.get(j) == Some(&b'/');
        j += usize::from(closing);
        let st = j;
        while j < b.len() && j - st < 16 && b[j].is_ascii_alphabetic() {
            j += 1;
        }
        if j > st
            && b.get(j)
                .is_some_and(|&c| is_html_ws(c) || b">/(`".contains(&c))
            && let Some(tag) = lower_buf(&b[st..j], &mut buf)
        {
            if eng.dangerous_tags.binary_search(&tag).is_ok() {
                let sc = tag == b"script";
                let kind = if sc {
                    "xss_script_tag"
                } else {
                    "xss_dangerous_tag"
                };
                return Some(XssHit {
                    kind,
                    severity_score: if sc { 10 } else { 8 },
                });
            }
            if !closing
                && eng.event_hosts.binary_search(&tag).is_ok()
                && has_event_handler(&b[j..], &eng.xss_events)
            {
                return Some(XssHit {
                    kind: "xss_tag_event_handler",
                    severity_score: 10,
                });
            }
        }
        pos += rel + 1;
    }
    if memchr::memchr(b'=', b).is_some()
        && memchr::memchr3(b'"', b'\'', b'`', b).is_some()
        && has_event_handler(b, &eng.xss_events)
    {
        return Some(XssHit {
            kind: "xss_attr_event_breakout",
            severity_score: 8,
        });
    }
    if memchr::memchr2(b'(', b'.', b).is_some() && b.iter().any(|c| b"<>\"';".contains(c)) {
        let sinks = [
            b"expression("[..].as_ref(),
            b"document.cookie",
            b"document.domain",
            b"fromcharcode(",
        ];
        if sinks
            .iter()
            .any(|p| b.windows(p.len()).any(|w| w.eq_ignore_ascii_case(p)))
        {
            return Some(XssHit {
                kind: "xss_dom_sink",
                severity_score: 6,
            });
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 5. Built-in OWASP Rules, Custom Virtual-Patch Rules, & Exclusions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Notice,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}
impl Severity {
    pub const fn as_str(self) -> &'static str {
        ["notice", "low", "medium", "high", "critical"][self as usize]
    }
    pub const fn from_score(s: u32) -> Self {
        if s >= 10 {
            Self::Critical
        } else if s >= 6 {
            Self::High
        } else if s >= 4 {
            Self::Medium
        } else {
            Self::Low
        }
    }
}

pub struct BuiltinRule {
    pub id: &'static str,
    pub rs: usize,
    pub score: u32,
    pub pl: u8,
    pub cm: u8,
    pub pat: &'static str,
}
macro_rules! br {
    ($($id:literal, $rs:expr, $sc:expr, $pl:expr, $cm:expr, $pat:literal;)*) => {
        &[$(BuiltinRule { id: $id, rs: $rs, score: $sc, pl: $pl, cm: $cm, pat: $pat }),*]
    };
}
pub const BUILTIN_REGEX_RULES: &[BuiltinRule] = br! {
    "WAF-SQLI-101", 0, 10, 1, 0x1f, r"(?i)\b(union\s+(all\s+)?select|into\s+(outfile|dumpfile)|load_file\s*\()";
    "WAF-SQLI-102", 0, 8, 1, 0x1f, r"(?i)\b(information_schema\.(tables|columns|schemata)|pg_sleep\s*\(|waitfor\s+delay\b|benchmark\s*\(\s*\d+|extractvalue\s*\(|updatexml\s*\()";
    "WAF-LFI-201", 2, 10, 1, 0x1f, r"(?i)(\.\.[/\\]\.\.[/\\]|/etc/(passwd|shadow|hosts|issue)|/proc/self/(environ|cmdline|fd)|[\\/]win\.ini\b|[\\/]boot\.ini\b|web-inf[/\\]web\.xml)";
    "WAF-LFI-202", 2, 6, 1, 0x1f, r"(?i)(^|[^a-z])(php://(filter|input|expect|data)|expect://|phar://|zip://)";
    "WAF-LFI-203", 2, 4, 2, 0x13, r"(\.\./|\.\.\\)";
    "WAF-RCE-301", 3, 10, 1, 0x1f, r"(?i)(;|\|\||&&|\||`|\$\()\s*(/bin/(ba)?sh|/usr/bin/|cmd\.exe|powershell(\.exe)?|whoami\b|id\s*;?\s*$|cat\s+/etc/|wget\s+http|curl\s+http|nc\s+-[a-z]*e\b|python[23]?\s+-c\b|perl\s+-e\b)";
    "WAF-RCE-302", 3, 10, 1, 0x1f, r"(?i)(\$\{ifs\}|/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+|bash\s+-i\s+>&)";
    "WAF-SSRF-401", 4, 10, 1, 0x17, r"(?i)(169\.254\.169\.254|169\.254\.170\.2|fd00:ec2::254|::ffff:169\.254\.169\.254|::ffff:a9fe:a9fe|::ffff:169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|100\.100\.100\.200/latest)";
    "WAF-SSRF-402", 4, 8, 1, 0x16, r"(?i)\b(gopher://|dict://|file:///|ldap://|ldaps://|tftp://|https?://(0x7f[0-9a-f]{6}|2130706433|\[::1\]|\[0:0:0:0:0:0:0:1\]))";
    "WAF-JAVA-501", 5, 10, 1, 0x1f, r"(?i)\$\{\s*(jndi\s*:|(lower|upper|env|sys|java|date)\s*:[^}]*\$\{)";
    "WAF-JAVA-502", 5, 10, 1, 0x1f, r"(?i)(class\.module\.classloader|t\(java\.lang\.(runtime|processbuilder)\)|%\{#[^}]*runtime|ognl\.ognlcontext)";
    "WAF-XXE-601", 6, 10, 1, 0x12, r"(?i)<!entity\s+\S+\s+(system|public)\b|<!doctype\s+\S+\s+\[";
    "WAF-SSTI-602", 6, 10, 1, 0x1f, r"(?i)(\{\{[^}]{0,256}(__class__|__mro__|__subclasses__|__globals__|__builtins__|popen|lipsum|cycler)[^}]{0,128}\}\}|<#assign\s+[^>]*new\(|#set\s*\(\s*\$\w+\s*=)";
    "WAF-XSS-701", 1, 4, 2, 0x1f, r"(?i)(document\.write\s*\(|window\.location\s*=|eval\s*\(|settimeout\s*\(\s*['\x22])";
};

const SCANNER_UAS: &str = "sqlmap|nikto|nuclei|acunetix|nessus|masscan|zgrab|gobuster|dirbuster|wfuzz|thc-hydra|(hydra)|nmap scripting engine|wpscan|burpcollaborator|netsparker|appscan|jaeles|feroxbuster|ffuf";

fn matches_hydra_scanner_ua(ua: &[u8]) -> bool {
    let n = ua.len();
    if n < 5 {
        return false;
    }
    for i in 0..=n - 5 {
        if !ua[i..i + 5].eq_ignore_ascii_case(b"hydra") {
            continue;
        }
        let prev_ok = if i == 0 {
            true
        } else {
            let prev = ua[i - 1];
            let is_sep = matches!(prev, b' ' | b'\t' | b'(' | b';' | b'/' | b',');
            if !is_sep {
                false
            } else {
                // Exclude Ory Hydra OAuth2 clients (e.g. "Ory Hydra/2.2").
                let before = ua[..i].trim_ascii_end();
                !(before.len() >= 3
                    && before[before.len() - 3..].eq_ignore_ascii_case(b"ory")
                    && (before.len() == 3 || !before[before.len() - 4].is_ascii_alphanumeric()))
            }
        };
        let next_ok = if i + 5 == n {
            true
        } else {
            matches!(ua[i + 5], b'/' | b')' | b' ' | b'\t' | b';' | b',')
        };
        if prev_ok && next_ok {
            return true;
        }
    }
    false
}

/// Checks whether a `User-Agent` matches a known offensive scanner signature without
/// false-positiving benign OAuth2/Python clients like `ory-hydra` or `hydra-core`.
#[inline]
pub fn is_scanner_ua(ua: &[u8], eng: &BuiltinEngine) -> bool {
    eng.scanner_ua.is_match(ua) || matches_hydra_scanner_ua(ua)
}
const FAST_KEYWORDS: &str = "..|--|/*|{{|t:|a:| :|&&|union|select|outfile|dumpfile|load_file|information_schema|waitfor|benchmark|extractvalue|updatexml|sleep| or | and | xor | like |rlike|regexp|document.|window.location|settimeout|eval |/etc/|/proc/self|win.ini|boot.ini|web-inf|php://|expect://|phar://|zip://|/dev/tcp/|/bin/|/usr/bin/|cmd.exe|powershell|whoami|169.254.|fd00:ec2|a9fe|metadata.goog|100.100.100.200|gopher://|dict://|file:///|ldap|tftp://|0x7f|2130706433|[::1]|[0:0:|classloader|java.lang.|ognl";
#[cfg(test)]
const SQL_WORDS_INIT: &[(&str, Tok)] = &[
    ("union", Tok::Union),
    ("and or xor like rlike regexp", Tok::Logic),
    ("null true false", Tok::Null),
    (
        "sleep pg_sleep benchmark extractvalue updatexml load_file dbms_pipe utl_http utl_inaddr xp_cmdshell char chr concat group_concat version database current_user system_user session_user ascii substring substr hex unhex md5 sha1 count",
        Tok::Func,
    ),
    (
        "select insert update delete drop alter create truncate exec execute waitfor delay declare having group order where from into outfile dumpfile limit offset case when then else end cast convert information_schema sysobjects syscolumns dual table tables schema schemata shutdown all distinct by not is div mod",
        Tok::Kw,
    ),
];

pub struct BuiltinEngine {
    pub scanner_ua: AhoCorasick,
    pub fast_prefilter: AhoCorasick,
    pub sqli_fp: AhoCorasick,
    pub sqli_fp_pats: Vec<&'static str>,
    pub regex_set: RegexSet,
    dangerous_tags: Vec<&'static [u8]>,
    event_hosts: Vec<&'static [u8]>,
    xss_events: Vec<&'static [u8]>,
}
impl BuiltinEngine {
    pub fn global() -> &'static Self {
        static ENGINE: OnceLock<BuiltinEngine> = OnceLock::new();
        ENGINE.get_or_init(|| {
            let sqli_fp_pats: Vec<_> = SQLI_FP_STR.split_ascii_whitespace().collect();
            let dfa = |ci, mk| {
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(ci)
                    .kind(Some(AhoCorasickKind::DFA))
                    .match_kind(mk)
                    .clone()
            };
            let sorted = |s: &'static str| {
                let mut v: Vec<_> = s.split_ascii_whitespace().map(str::as_bytes).collect();
                v.sort_unstable();
                v
            };
            let pats = BUILTIN_REGEX_RULES.iter().map(|r| r.pat);
            let regex_set = RegexSetBuilder::new(pats)
                .size_limit(2 << 20)
                .dfa_size_limit(2 << 20)
                .build()
                .expect("re");
            let mut fast_pats: Vec<String> = FAST_KEYWORDS.split('|').map(str::to_owned).collect();
            for kw in ["or@", "and@", "xor@", "like@"] {
                fast_pats.push(format!(" {kw}"));
            }
            for pfx in b"0123456789." {
                let ch = *pfx as char;
                for kw in [
                    "or ", "and ", "xor ", "like ", "or@", "and@", "xor@", "like@",
                ] {
                    fast_pats.push(format!("{ch}{kw}"));
                }
            }
            BuiltinEngine {
                scanner_ua: dfa(true, MatchKind::LeftmostFirst)
                    .build(SCANNER_UAS.split('|'))
                    .expect("ua"),
                fast_prefilter: dfa(true, MatchKind::Standard)
                    .build(&fast_pats)
                    .expect("kw"),
                sqli_fp: dfa(false, MatchKind::Standard)
                    .build(&sqli_fp_pats)
                    .expect("sqli"),
                sqli_fp_pats,
                regex_set,
                dangerous_tags: sorted(DANGEROUS_TAGS),
                event_hosts: sorted(EVENT_HOST_TAGS),
                xss_events: sorted(XSS_EVENTS),
            }
        })
    }
}

pub fn parse_rfc3339_unix(raw: &str) -> Result<u64> {
    let dt = chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map_err(|e| anyhow::anyhow!("invalid RFC3339 expiresAt {raw:?}: {e}"))?;
    let ts = dt.timestamp();
    ensure!(ts >= 0, "expiresAt must be after UNIX epoch");
    Ok(ts as u64)
}

pub const DEFAULT_DANGEROUS_UPLOAD_EXTS: &[&str] = &[
    "php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8", "jsp", "jspx", "asp", "aspx",
    "asa", "sh", "bash", "exe", "dll", "bat", "cmd", "ps1", "cgi", "htaccess",
];

pub(crate) fn normalize_upload_exts(
    custom: Option<&[String]>,
) -> std::collections::BTreeSet<String> {
    match custom {
        Some(list) => list
            .iter()
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .collect(),
        None => DEFAULT_DANGEROUS_UPLOAD_EXTS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

const WEB_SCRIPT_DOUBLE_EXTS: &[&str] = &[
    "php", "phtml", "phar", "php3", "php4", "php5", "php7", "php8", "jsp", "jspx", "asp", "aspx",
    "asa", "cgi", "htaccess",
];

const BENIGN_ARCHIVE_SUFFIX_EXTS: &[&str] = &["tar", "gz", "tgz", "bz2", "xz", "zst", "zip", "7z"];

/// Quote-aware `;` parameter splitter for `Content-Type` / `Content-Disposition` headers
/// (prevents `filename="safe;.php"` from splitting inside a quoted string and bypassing WAF).
pub(crate) fn split_header_params(line: &str) -> Vec<&str> {
    let b = line.as_bytes();
    let (mut out, mut start, mut i) = (Vec::new(), 0usize, 0usize);
    let mut quote: Option<u8> = None;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if c == b'"' || c == b'\'' {
            quote = Some(c);
        } else if c == b';' {
            out.push(&line[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    if start <= line.len() {
        out.push(&line[start..]);
    }
    out
}

/// Inspects ALL `filename=` and RFC 5987 `filename*=` parameters on a `Content-Disposition:` line
/// for percent-encoded path traversal, null bytes, trailing dot/space tricks, or executable/double extensions.
pub fn detect_dangerous_multipart_filename(line: &str) -> Option<(String, &'static str)> {
    detect_dangerous_multipart_filename_with_exts(line, None)
}

/// Configurable variant of `detect_dangerous_multipart_filename` honoring a custom lowercase
/// extension denylist (`None` uses `DEFAULT_DANGEROUS_UPLOAD_EXTS`).
pub fn detect_dangerous_multipart_filename_with_exts(
    line: &str,
    custom_exts: Option<&[String]>,
) -> Option<(String, &'static str)> {
    let is_dangerous_ext = |ext: &str| -> bool {
        match custom_exts {
            Some(list) => list.iter().any(|e| e == ext),
            None => DEFAULT_DANGEROUS_UPLOAD_EXTS.contains(&ext),
        }
    };
    let inspect_candidate = |raw_val: &str, rfc5987: bool| -> Option<(String, &'static str)> {
        let trimmed = raw_val.trim();
        let unquoted: Cow<'_, str> = if let Some(rest) = trimmed.strip_prefix('"') {
            // Unescape quoted-pair `\"` / `\\` up to unescaped closing `"`.
            let rb = rest.as_bytes();
            let mut i = 0;
            let mut has_esc = false;
            while i < rb.len() {
                if rb[i] == b'\\' && i + 1 < rb.len() {
                    has_esc = true;
                    i += 2;
                } else if rb[i] == b'"' {
                    break;
                } else {
                    i += 1;
                }
            }
            if !has_esc {
                Cow::Borrowed(&rest[..i])
            } else {
                let mut u = String::with_capacity(i);
                let mut j = 0;
                while j < i {
                    if rb[j] == b'\\' && j + 1 < i {
                        let ch = rest[j + 1..].chars().next().unwrap();
                        u.push(ch);
                        j += 1 + ch.len_utf8();
                    } else {
                        let ch = rest[j..].chars().next().unwrap();
                        u.push(ch);
                        j += ch.len_utf8();
                    }
                }
                Cow::Owned(u)
            }
        } else if let Some(rest) = trimmed.strip_prefix('\'') {
            Cow::Borrowed(rest.split('\'').next().unwrap_or(""))
        } else {
            Cow::Borrowed(trimmed)
        };
        let mut s = unquoted.as_ref();
        if rfc5987 {
            // RFC 5987 syntax: charset'language'value (e.g. UTF-8''shell%2Ephp)
            if let Some(idx) = s.find("''") {
                s = &s[idx + 2..];
            } else {
                let mut parts = s.splitn(3, '\'');
                if let (Some(_cs), Some(_lang), Some(val)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    s = val;
                }
            }
        }
        if s.is_empty() {
            return None;
        }
        let d1 = percent_encoding::percent_decode_str(s).decode_utf8_lossy();
        let d2 = percent_encoding::percent_decode_str(&d1).decode_utf8_lossy();
        for cand in [s, d1.as_ref(), d2.as_ref()] {
            if cand.contains("..")
                || cand.contains('/')
                || cand.contains('\\')
                || cand.contains('\0')
            {
                return Some((cand.to_owned(), "multipart_path_traversal"));
            }
            let cleaned = cand
                .trim_end_matches(|c: char| c == '.' || c.is_ascii_whitespace() || c == ';')
                .to_ascii_lowercase();
            if is_dangerous_ext("htaccess")
                && (cleaned == ".htaccess" || cleaned.ends_with(".htaccess"))
            {
                return Some((cand.to_owned(), "dangerous_upload_extension"));
            }
            let mut parts = cleaned.split('.');
            let _base = parts.next();
            let exts: Vec<&str> = parts
                .map(|ext| {
                    ext.split(';')
                        .next()
                        .unwrap_or("")
                        .trim_matches(|c: char| c.is_ascii_whitespace())
                })
                .filter(|ext| !ext.is_empty())
                .collect();
            if exts.is_empty() {
                continue;
            }
            let last_idx = exts.len() - 1;
            if is_dangerous_ext(exts[last_idx]) {
                return Some((cand.to_owned(), "dangerous_upload_extension"));
            }
            for (idx, &ext) in exts[..last_idx].iter().enumerate() {
                if !is_dangerous_ext(ext) {
                    continue;
                }
                let wrapped_in_archive = exts[idx + 1..]
                    .iter()
                    .all(|s| BENIGN_ARCHIVE_SUFFIX_EXTS.contains(s));
                if wrapped_in_archive && !WEB_SCRIPT_DOUBLE_EXTS.contains(&ext) {
                    continue;
                }
                return Some((cand.to_owned(), "dangerous_upload_extension"));
            }
        }
        None
    };

    for seg in split_header_params(line) {
        let seg = seg.trim();
        if let Some((k, v)) = seg.split_once('=') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("filename") {
                if let Some(hit) = inspect_candidate(v, false) {
                    return Some(hit);
                }
            } else if k.eq_ignore_ascii_case("filename*")
                && let Some(hit) = inspect_candidate(v, true)
            {
                return Some(hit);
            }
        }
    }
    None
}

fn def_custom_score() -> u32 {
    10
}
fn def_sample_percent() -> u8 {
    100
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomRuleSpec {
    pub id: String,
    #[serde(default)]
    pub targets: Vec<String>,
    pub pattern: String,
    #[serde(default = "def_custom_score")]
    pub score: u32,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Per-rule mode override (`observe` runs canary detection under an `enforce` policy; `off` disables).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<super::DefenseMode>,
    /// Deterministic sampling percentage (`0..=100`, default 100) for canary rollouts.
    #[serde(default = "def_sample_percent")]
    pub sample_percent: u8,
    /// Optional RFC3339 UTC expiration timestamp for temporary virtual patches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}
impl Default for CustomRuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            targets: vec![],
            pattern: String::new(),
            score: def_custom_score(),
            severity: Severity::default(),
            case_insensitive: false,
            action: None,
            mode: None,
            sample_percent: def_sample_percent(),
            expires_at: None,
        }
    }
}
impl CustomRuleSpec {
    pub fn validate(&self) -> Result<()> {
        let id_ch = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        let ok_id = !self.id.is_empty() && self.id.len() <= 64 && self.id.bytes().all(id_ch);
        let ok_t = |t: &String| {
            matches!(
                t.as_str(),
                "path" | "query" | "header" | "cookie" | "body" | "all"
            ) || t.starts_with("header:")
                || t.starts_with("arg:")
                || t.starts_with("json:")
                || t.starts_with("form:")
                || t.starts_with("cookie:")
                || t.starts_with("multipart:")
        };
        let ok_a = self
            .action
            .as_deref()
            .is_none_or(|a| matches!(a, "block" | "honeypot" | "tarpit" | "observe"));
        ensure!(
            ok_id
                && self.targets.len() <= 16
                && self.score <= 100
                && self.sample_percent <= 100
                && self.targets.iter().all(ok_t)
                && ok_a,
            "invalid custom rule {:?}",
            self.id
        );
        if let Some(exp) = &self.expires_at {
            parse_rfc3339_unix(exp)?;
        }
        BoundedRegex::compile(&self.pattern, self.case_insensitive)?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct CompiledCustomRule {
    pub spec: CustomRuleSpec,
    pub regex: BoundedRegex,
    pub parsed_action: Option<super::DefenseAction>,
    pub expires_at_unix: Option<u64>,
}
impl CompiledCustomRule {
    pub fn compile(spec: CustomRuleSpec) -> Result<Self> {
        spec.validate()?;
        let regex = BoundedRegex::compile(&spec.pattern, spec.case_insensitive)?;
        let parsed_action = match spec.action.as_deref() {
            Some("block") => Some(super::DefenseAction::Block),
            Some("honeypot") => Some(super::DefenseAction::Honeypot),
            Some("tarpit") => Some(super::DefenseAction::Tarpit),
            Some("observe") => Some(super::DefenseAction::Observe),
            _ => None,
        };
        let expires_at_unix = spec
            .expires_at
            .as_deref()
            .map(parse_rfc3339_unix)
            .transpose()?;
        Ok(Self {
            spec,
            regex,
            parsed_action,
            expires_at_unix,
        })
    }
    #[inline]
    pub fn is_active_at(&self, now_unix: u64, remote_addr: &str, path: &str) -> bool {
        if self.spec.mode == Some(super::DefenseMode::Off) || self.spec.sample_percent == 0 {
            return false;
        }
        if self.expires_at_unix.is_some_and(|exp| now_unix >= exp) {
            return false;
        }
        if self.spec.sample_percent < 100 {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for part in [
                self.spec.id.as_bytes(),
                b":",
                remote_addr.as_bytes(),
                b":",
                path.as_bytes(),
            ] {
                for &b in part {
                    h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
                }
            }
            if (h % 100) >= u64::from(self.spec.sample_percent) {
                return false;
            }
        }
        true
    }
    #[inline]
    pub fn matches_target(&self, kind: FieldKind, target: &str) -> bool {
        self.matches_target_parts(kind, "", target)
    }
    #[inline]
    pub(crate) fn matches_target_parts(&self, kind: FieldKind, prefix: &str, key: &str) -> bool {
        self.spec.targets.is_empty()
            || self
                .spec
                .targets
                .iter()
                .any(|t| t == "all" || t == kind.category() || target_eq_parts(t, prefix, key))
    }
}

#[inline]
pub(crate) fn target_eq_parts(spec: &str, prefix: &str, key: &str) -> bool {
    if prefix.is_empty() {
        spec.eq_ignore_ascii_case(key)
    } else {
        spec.len() == prefix.len() + key.len()
            && spec.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            && spec.as_bytes()[prefix.len()..].eq_ignore_ascii_case(key.as_bytes())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ExclusionSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub rulesets: Vec<String>,
    pub rule_ids: Vec<String>,
    pub skip_body: bool,
    /// Optional RFC3339 UTC expiration timestamp so temporary exclusions auto-expire cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}
impl ExclusionSpec {
    pub fn validate(&self) -> Result<()> {
        let no_ctl = |s: &str| !s.chars().any(char::is_control);
        let p_ok = self
            .path_prefix
            .as_deref()
            .is_none_or(|p| p.starts_with('/') && p.len() <= 512 && no_ctl(p));
        let t_ok = self
            .target
            .as_deref()
            .is_none_or(|t| !t.is_empty() && t.len() <= 256 && no_ctl(t));
        let r_ok = self.rulesets.len() <= 16
            && self.rule_ids.len() <= 32
            && self
                .rulesets
                .iter()
                .all(|r| ALL_RULESETS.contains(&r.as_str()) || r == "*");
        let any = self.path_prefix.is_some()
            || self.target.is_some()
            || !self.rulesets.is_empty()
            || !self.rule_ids.is_empty()
            || self.skip_body;
        ensure!(p_ok && t_ok && r_ok && any, "invalid exclusion");
        if let Some(exp) = &self.expires_at {
            parse_rfc3339_unix(exp)?;
        }
        Ok(())
    }
    #[inline]
    pub fn matches_path(&self, path: &str) -> bool {
        self.path_prefix
            .as_deref()
            .is_none_or(|p| crate::model::path_matches_prefix(path, p))
    }
    #[inline]
    pub fn matches_field(&self, path: &str, kind: FieldKind, target: &str) -> bool {
        self.matches_field_parts(path, kind, "", target)
    }
    #[inline]
    pub(crate) fn matches_field_parts(
        &self,
        path: &str,
        kind: FieldKind,
        prefix: &str,
        key: &str,
    ) -> bool {
        let t_ok = self.target.as_deref().is_none_or(|t| {
            t == "*" || target_eq_parts(t, prefix, key) || t.eq_ignore_ascii_case(kind.category())
        });
        self.matches_path(path) && t_ok
    }
    #[inline]
    pub fn excludes_rule(&self, rs: &str, id: &str) -> bool {
        (self.rulesets.is_empty() && self.rule_ids.is_empty())
            || self.rulesets.iter().any(|r| r == "*" || r == rs)
            || self.rule_ids.iter().any(|x| x == id)
    }
}

#[derive(Clone, Debug)]
pub struct CompiledExclusion {
    pub spec: ExclusionSpec,
    pub expires_at_unix: Option<u64>,
}
impl CompiledExclusion {
    pub fn compile(spec: ExclusionSpec) -> Result<Self> {
        spec.validate()?;
        let expires_at_unix = spec
            .expires_at
            .as_deref()
            .map(parse_rfc3339_unix)
            .transpose()?;
        Ok(Self {
            spec,
            expires_at_unix,
        })
    }
    #[inline]
    pub fn is_active_at(&self, now_unix: u64) -> bool {
        self.expires_at_unix.is_none_or(|exp| now_unix < exp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_inspected_header_o1_matches_canonical_list() {
        for &h in DEFAULT_HEADERS {
            assert!(
                is_default_inspected_header(h),
                "expected default header {h}"
            );
        }
        for other in [
            "host",
            "accept",
            "authorization",
            "x-custom",
            "content-length",
            "cache-control",
            "user-agents",
            "cookies",
        ] {
            assert!(
                !is_default_inspected_header(other),
                "unexpected default header {other}"
            );
        }
    }

    #[test]
    fn fast_scan_request_handles_over_16_and_64_fields_without_shift_overflow() {
        let e = BuiltinEngine::global();
        let mut fields: Vec<(&[u8], CleanMode)> =
            vec![(b"safe-header-value", CleanMode::Header); 70];
        assert!(fast_scan_request(&fields, None, e));
        // Attack placed at index 19 (past old u16 aux_mask limit) with Header aux char `;`.
        fields[19] = (b"x; drop table users", CleanMode::Header);
        assert!(!fast_scan_request(&fields, None, e));
        fields[19] = (b"safe-header-value", CleanMode::Header);
        // Attack placed at index 68 (past u64 aux_mask limit) with Header aux char `;`.
        fields[68] = (b"foo; select 1", CleanMode::Header);
        assert!(!fast_scan_request(&fields, None, e));
    }

    #[test]
    fn header_fast_path_parity_catches_quote_xss_and_semicolon_sqli_without_fp() {
        let e = BuiltinEngine::global();
        // Benign browser UA, Content-Type & RFC header parameters remain strictly clean.
        assert!(is_strictly_clean(
            b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0",
            CleanMode::Header,
            e
        ));
        assert!(is_strictly_clean(
            b"application/json; charset=utf-8",
            CleanMode::Header,
            e
        ));
        assert!(is_strictly_clean(
            b"text/plain; by=proxy; from=edge",
            CleanMode::Header,
            e
        ));
        // Attribute breakout XSS with `"` in Header must NOT bypass fast path.
        assert!(!is_strictly_clean(
            b"https://example.com/\" onerror=alert(1)",
            CleanMode::Header,
            e
        ));
        // Stacked semicolon SQLi `v;D` in Header must NOT bypass fast path.
        assert!(!is_strictly_clean(
            b"https://example.com/; select 1",
            CleanMode::Header,
            e
        ));
        assert!(!is_strictly_clean(
            b"https://example.com/; delete from users",
            CleanMode::Header,
            e
        ));
    }

    #[test]
    fn html_entities_with_arbitrary_leading_zeros_decode_properly() {
        let dec = decode_html_entities(
            "&#000000000000000000000000000000000000000060;script&#000000000000000000000000000000000000000062;",
        );
        assert_eq!(dec.as_ref(), "<script>");
        let hex = decode_html_entities(
            "&#x00000000000000000000000000000000000000003c;img onerror=x&#x00000000000000000000000000000000000000003e;",
        );
        assert_eq!(hex.as_ref(), "<img onerror=x>");
    }

    #[test]
    fn multipart_filename_quote_aware_blocks_semicolon_smuggling() {
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="f"; filename="safe;.php""#)
                .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename(
                r#"form-data; name="f"; filename="foo;../../etc/passwd""#
            )
            .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="f"; filename="a\";.jsp""#)
                .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename(
                r#"form-data; name="f"; filename="report_2026.pdf""#
            )
            .is_none()
        );
    }

    #[test]
    fn xss_scheme_detection_catches_obfuscated_schemes() {
        assert!(detect_xss("javascript:alert(1)").is_some());
        assert!(detect_xss("java\tscript:alert(1)").is_some());
        assert!(detect_xss("vbscript:msgbox(1)").is_some());
        assert!(detect_xss("data:text/html,<svg onload=1>").is_some());
        assert!(detect_xss("data: image/svg+xml;base64,PHN2Zz4=").is_some());
        assert!(detect_xss("https://example.com/path:with:colons").is_none());
    }

    #[test]
    fn fast_sql_word_matcher_matches_sql_words_init_exactly() {
        for &(words, tok) in SQL_WORDS_INIT {
            let expected = matches!(tok, Tok::Kw | Tok::Union | Tok::Func);
            for w in words.split_ascii_whitespace() {
                assert_eq!(
                    classify_sql_word(w.as_bytes()) as u8,
                    tok as u8,
                    "classify_sql_word mismatch for SQL word {w}"
                );
                assert_eq!(
                    classify_sql_word(w.to_ascii_uppercase().as_bytes()) as u8,
                    tok as u8,
                    "uppercase classify_sql_word mismatch for SQL word {w}"
                );
                assert_eq!(
                    matches!(
                        classify_sql_word(w.as_bytes()),
                        Tok::Kw | Tok::Union | Tok::Func
                    ),
                    expected,
                    "parity mismatch for SQL word {w}"
                );
            }
        }
        for benign in ["Intel", "Linux", "charset", "Mozilla", "AppleWebKit"] {
            assert_eq!(classify_sql_word(benign.as_bytes()) as u8, Tok::Word as u8);
            assert!(!is_sql_stmt_start(benign.as_bytes()));
        }
    }

    #[test]
    fn sqli_rolling_window_catches_payloads_past_64_benign_tokens() {
        // Confirm all fingerprints fit comfortably inside SQLI_WINDOW_OVERLAP.
        let eng = BuiltinEngine::global();
        assert!(
            eng.sqli_fp_pats
                .iter()
                .all(|p| p.len() <= SQLI_WINDOW_OVERLAP)
        );
        // >64 benign tokens before OR 1=1-- (previously truncated silently at token 64).
        let comma_padded = format!("1{} OR 1=1--", ",1".repeat(40));
        assert!(detect_sqli(&comma_padded).is_some());

        // Leading single-quote + >64 tokens before OR 1=1-- (defeated old leading-quote pass too).
        let quote_padded = format!("a'{} OR 1=1--", " + 0".repeat(40));
        assert!(detect_sqli(&quote_padded).is_some());

        // >64 benign tokens before stacked `; DROP TABLE` and `' OR 'a'='a'`.
        let stacked_padded = format!("1{}; DROP TABLE users", ",1".repeat(40));
        assert!(detect_sqli(&stacked_padded).is_some());
        let tautology_padded = format!("1{} ' OR 'a'='a'", ",1".repeat(40));
        assert!(detect_sqli(&tautology_padded).is_some());

        // Benign long numeric/word lists remain clean (zero false positives).
        let benign_nums = "1,".repeat(120);
        assert!(detect_sqli(&benign_nums).is_none());
        let benign_words = "item ".repeat(120);
        assert!(detect_sqli(&benign_words).is_none());
    }

    #[test]
    fn header_fast_path_catches_rparen_xor_and_like_sqli() {
        let e = BuiltinEngine::global();
        for payload in [
            b"1)XOR 1=1".as_slice(),
            b"1)LIKE 1=1",
            b"1)xor 1=1",
            b"1)like 1=1",
        ] {
            assert!(
                !is_strictly_clean(payload, CleanMode::Header, e),
                "header fast path missed {:?}",
                String::from_utf8_lossy(payload)
            );
            assert!(
                !fast_scan_request(&[(payload, CleanMode::Header)], None, e),
                "fast_scan_request missed {:?}",
                String::from_utf8_lossy(payload)
            );
            assert!(detect_sqli(std::str::from_utf8(payload).unwrap()).is_some());
        }
    }

    #[test]
    fn scanner_ua_hydra_tightening_and_upload_ext_rules_avoid_benign_fps() {
        let e = BuiltinEngine::global();
        // Legitimate Ory Hydra / Python hydra-core clients must NOT trigger scanner UA.
        for benign_ua in [
            b"ory-hydra/2.2.0".as_slice(),
            b"Ory Hydra/2.2.0",
            b"hydra-core/1.3.2",
            b"python-hydra-client/1.0",
            b"hydrant-agent/1.0",
        ] {
            assert!(
                !is_scanner_ua(benign_ua, e),
                "benign UA false positive: {:?}",
                String::from_utf8_lossy(benign_ua)
            );
        }
        // Offensive THC-Hydra User-Agents must still be detected.
        for bad_ua in [
            b"THC-Hydra/9.4".as_slice(),
            b"Mozilla/4.0 (Hydra)",
            b"hydra/9.5",
            b"Hydra",
        ] {
            assert!(
                is_scanner_ua(bad_ua, e),
                "scanner UA missed: {:?}",
                String::from_utf8_lossy(bad_ua)
            );
            assert!(ua_might_be_scanner(bad_ua));
        }

        // Benign certs & script archives must NOT false-positive, while web shells & executables still block.
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="cert"; filename="client.cer""#)
                .is_none()
        );
        assert!(
            detect_dangerous_multipart_filename(
                r#"form-data; name="pkg"; filename="backup.app.sh.tar.gz""#
            )
            .is_none()
        );
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="f"; filename="shell.php.jpg""#)
                .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="f"; filename="shell.jsp.png""#)
                .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename(r#"form-data; name="f"; filename="script.sh""#)
                .is_some()
        );
        // Custom override allows blocking `.cer` or permitting custom lists.
        let custom = vec!["cer".to_owned(), "php".to_owned()];
        assert!(
            detect_dangerous_multipart_filename_with_exts(
                r#"form-data; name="cert"; filename="client.cer""#,
                Some(&custom)
            )
            .is_some()
        );
        assert!(
            detect_dangerous_multipart_filename_with_exts(
                r#"form-data; name="f"; filename="script.sh""#,
                Some(&custom)
            )
            .is_none()
        );
    }
}
