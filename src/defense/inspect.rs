//! L1 WAF fast-path/slow-path request inspection, streaming JSON/multipart parsers,
//! custom-rule fast prefilter, decoy/canary evaluation, and verdict synthesis.

use super::{
    CompiledDefense, DefenseAction, DefenseMode, DefenseVerdict, RuleHit, TagMask, deception,
    forensic, gossip, kya, persona, shadow, taint,
    waf::{self, BuiltinEngine, CleanMode, FieldKind, RulesetMask, Severity, truncate_utf8},
};
use crate::{body::Inspection, script::RequestData};
use std::{borrow::Cow, io::Read, net::IpAddr, time::Instant};

#[derive(Clone, Copy)]
pub(crate) enum BodyKind {
    Skip,
    Json,
    Form,
    Multipart,
    Raw,
}

#[cold]
#[inline(never)]
fn classify_body_slow(c: &CompiledDefense, ct: &[u8]) -> BodyKind {
    let sw = |p: &[u8]| ct.len() >= p.len() && ct[..p.len()].eq_ignore_ascii_case(p);
    if c.skip_ct_lower.iter().any(|p| sw(p.as_bytes())) {
        return BodyKind::Skip;
    }
    // Classify strictly on the media-type essence before `;` so parameters such as
    // `multipart/form-data; boundary=abc+json` or `application/x-www-form-urlencoded; x=+json`
    // can never be misrouted into JSON parsing.
    let essence = ct.split(|&b| b == b';').next().unwrap_or(ct).trim_ascii();
    if essence.eq_ignore_ascii_case(b"application/json")
        || (essence.len() > 5 && essence[essence.len() - 5..].eq_ignore_ascii_case(b"+json"))
    {
        BodyKind::Json
    } else if essence.eq_ignore_ascii_case(b"application/x-www-form-urlencoded") {
        BodyKind::Form
    } else if essence.eq_ignore_ascii_case(b"multipart/form-data") {
        BodyKind::Multipart
    } else {
        BodyKind::Raw
    }
}

#[inline(always)]
pub(crate) fn classify_body(
    c: &CompiledDefense,
    path: &str,
    ct: &[u8],
    duplicate: bool,
) -> BodyKind {
    if c.body_inspection == Inspection::Off || c.skip_body_for_path(path) {
        return BodyKind::Skip;
    }
    // Ambiguous media types must be inspected as raw bytes, including during read-ahead.
    if duplicate {
        return BodyKind::Raw;
    }
    if c.fast_json_ct
        && ct.len() >= 16
        && ct[..16].eq_ignore_ascii_case(b"application/json")
        && ct
            .get(16)
            .is_none_or(|&b| b == b';' || b.is_ascii_whitespace())
    {
        return BodyKind::Json;
    }
    classify_body_slow(c, ct)
}

struct EvalState<'a> {
    c: &'a CompiledDefense,
    e: &'static BuiltinEngine,
    path: &'a str,
    remote_addr: &'a str,
    now_unix: u64,
    scores: [[u32; 8]; 5],
    custom_scores: Vec<((u8, u16), u32)>,
    custom_act: Option<DefenseAction>,
    canary_observe_hit: bool,
    depth_overflow_hit: bool,
    inspected_bytes: usize,
    hits: Vec<RuleHit>,
    tags: TagMask,
}

const MAX_HITS_PER_REQUEST: usize = 64;
const WINDOW_OVERLAP_BYTES: usize = 512;
const MAX_TOTAL_INSPECTED_BYTES: usize = crate::body::MAX_INSPECT_BYTES * 3;
fn max_decompress_ratio() -> usize {
    static RATIO: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *RATIO.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_WAF_MAX_DECOMPRESS_RATIO", 32usize, 4, 1024)
    })
}
const MIN_RATIO_CHECK_OUTPUT: usize = 4096;

impl<'a> EvalState<'a> {
    #[inline]
    fn excluded_parts(&self, k: FieldKind, pfx: &str, key: &str, rs: &str, id: &str) -> bool {
        !self.c.compiled_exclusions.is_empty()
            && self.c.compiled_exclusions.iter().any(|e| {
                e.is_active_at(self.now_unix)
                    && e.spec.matches_field_parts(self.path, k, pfx, key)
                    && e.spec.excludes_rule(rs, id)
            })
    }
    #[inline]
    fn excluded(&self, k: FieldKind, t: &str, rs: &str, id: &str) -> bool {
        self.excluded_parts(k, "", t, rs, id)
    }
    #[inline]
    fn format_target(pfx: &str, key: &str) -> String {
        if pfx.is_empty() {
            key.to_owned()
        } else {
            let mut s = String::with_capacity(pfx.len() + key.len());
            s.push_str(pfx);
            s.push_str(key);
            s
        }
    }
    fn hit_parts(
        &mut self,
        k: FieldKind,
        rs: usize,
        id: String,
        sc: u32,
        target: (&str, &str),
        s: &str,
    ) {
        if (self.c.ruleset_observe_mask & (1u16 << rs)) != 0 {
            self.canary_observe_hit = true;
        } else {
            self.scores[k.cat_idx()][rs] = self.scores[k.cat_idx()][rs].max(sc);
        }
        self.tags.set_idx(rs);
        if self.hits.len() < MAX_HITS_PER_REQUEST {
            let (ruleset, severity) = (waf::ALL_RULESETS[rs].into(), Severity::from_score(sc));
            let field = Self::format_target(target.0, target.1);
            let sample = forensic::redact_hit_sample_with_extra(
                &field,
                s,
                200,
                &self.c.policy.forensic.extra_redact_headers,
            );
            self.hits.push(RuleHit {
                id,
                ruleset,
                severity,
                score: sc,
                field,
                sample,
            });
        }
    }
    fn hit(&mut self, k: FieldKind, rs: usize, id: String, sc: u32, t: &str, s: &str) {
        self.hit_parts(k, rs, id, sc, ("", t), s);
    }
    fn emit_json_depth_overflow(&mut self) {
        if !self.depth_overflow_hit
            && self.c.policy.waf.paranoia_level >= 2
            && !self.excluded(FieldKind::Json, "json:depth", "scanner", "WAF-EVASION-002")
        {
            self.depth_overflow_hit = true;
            self.tags.insert("json_depth_overflow");
            self.hit(
                FieldKind::Json,
                7,
                "WAF-EVASION-002".into(),
                4,
                "json:depth",
                "json nesting depth exceeded 16",
            );
        }
    }
    #[inline]
    fn inspect(&mut self, k: FieldKind, target: &str, raw: &str, mode: CleanMode, dirty: bool) {
        self.inspect_parts(k, "", target, raw, mode, dirty);
    }
    fn inspect_parts(
        &mut self,
        k: FieldKind,
        pfx: &str,
        key: &str,
        raw: &str,
        mode: CleanMode,
        dirty: bool,
    ) {
        if raw.is_empty() {
            return;
        }
        if raw.len() <= waf::MAX_FIELD_BYTES {
            self.inspected_bytes = self.inspected_bytes.saturating_add(raw.len());
            self.inspect_parts_window(k, pfx, key, raw, mode, dirty);
            return;
        }
        // Scan fields larger than MAX_FIELD_BYTES in overlapping 8 KiB windows (512B overlap
        // catches boundary-straddling payloads), bounded by MAX_TOTAL_INSPECTED_BYTES.
        let cap = raw.len();
        let step = waf::MAX_FIELD_BYTES - WINDOW_OVERLAP_BYTES;
        let mut start = 0usize;
        while start < cap {
            while start < cap && !raw.is_char_boundary(start) {
                start += 1;
            }
            if start >= cap {
                break;
            }
            let slice = truncate_utf8(&raw[start..cap], waf::MAX_FIELD_BYTES);
            if slice.is_empty() {
                break;
            }
            if start > 0 && self.inspected_bytes >= MAX_TOTAL_INSPECTED_BYTES {
                break;
            }
            self.inspected_bytes = self.inspected_bytes.saturating_add(slice.len());
            self.inspect_parts_window(k, pfx, key, slice, mode, false);
            if start + slice.len() >= cap {
                break;
            }
            start = start.saturating_add(step);
        }
    }
    fn inspect_parts_window(
        &mut self,
        k: FieldKind,
        pfx: &str,
        key: &str,
        val: &str,
        mode: CleanMode,
        dirty: bool,
    ) {
        let has_c = !self.c.custom_rules.is_empty();
        if !dirty && !has_c && waf::is_strictly_clean(val.as_bytes(), mode, self.e) {
            return;
        }
        let need_n = !has_c || val.as_bytes().iter().any(|b| b"%&+/\0".contains(b));
        let norm = need_n.then(|| waf::normalize_bounded_fast(val, k.plus_as_space()));
        let dec = norm.as_ref().map_or(val, |n| n.decoded.as_ref());

        // Custom rules match raw & decoded; severity lattice prevents `observe` downgrade (BUG-3),
        // while per-rule `mode: observe` / `samplePercent` / `expiresAt` enable safe canary virtual patching.
        if has_c {
            for (ci, r) in self.c.custom_rules.iter().enumerate() {
                if !r.is_active_at(self.now_unix, self.remote_addr, self.path)
                    || !r.matches_target_parts(k, pfx, key)
                    || self.excluded_parts(k, pfx, key, "custom", &r.spec.id)
                {
                    continue;
                }
                if r.regex.is_match(val) || (dec != val && r.regex.is_match(dec)) {
                    self.tags.insert("custom");
                    if self.hits.len() < MAX_HITS_PER_REQUEST {
                        let field = Self::format_target(pfx, key);
                        let sample = forensic::redact_hit_sample_with_extra(
                            &field,
                            dec,
                            200,
                            &self.c.policy.forensic.extra_redact_headers,
                        );
                        self.hits.push(RuleHit {
                            id: r.spec.id.clone(),
                            ruleset: "custom".into(),
                            severity: r.spec.severity,
                            score: r.spec.score,
                            field,
                            sample,
                        });
                    }
                    if r.spec.mode == Some(DefenseMode::Observe) {
                        self.canary_observe_hit = true;
                        continue;
                    }
                    let ckey = (k.cat_idx() as u8, ci as u16);
                    if let Some(s) = self.custom_scores.iter_mut().find(|(x, _)| *x == ckey) {
                        s.1 = s.1.max(r.spec.score);
                    } else {
                        self.custom_scores.push((ckey, r.spec.score));
                    }
                    if let Some(a) = r.parsed_action {
                        self.custom_act = Some(self.custom_act.map_or(a, |cur| cur.max(a)));
                    }
                }
            }
            if !dirty && waf::is_strictly_clean(val.as_bytes(), mode, self.e) {
                return;
            }
        }
        let norm = norm.unwrap_or_else(|| waf::normalize_bounded_fast(val, k.plus_as_space()));
        let (dec, fld) = (norm.decoded.as_ref(), norm.sql_folded());
        let (rs, pl) = (self.c.enabled_rulesets, self.c.policy.waf.paranoia_level);
        if norm.double_encoded && pl >= 2 {
            self.tags.insert("double_encoding");
            self.hit_parts(k, 2, "WAF-EVASION-001".into(), 4, (pfx, key), val);
        }
        if rs.has_bit(RulesetMask::SQLI)
            && !self.excluded_parts(k, pfx, key, "sqli", "WAF-SQLI-LEX")
            && let Some(h) = waf::detect_sqli_with_comments(fld, dec)
        {
            self.hit_parts(
                k,
                0,
                format!("WAF-SQLI-LEX:{}", h.fingerprint),
                h.severity_score,
                (pfx, key),
                dec,
            );
        }
        if rs.has_bit(RulesetMask::XSS)
            && !self.excluded_parts(k, pfx, key, "xss", "WAF-XSS-LEX")
            && let Some(h) = waf::detect_xss(dec)
        {
            self.hit_parts(
                k,
                1,
                format!("WAF-XSS-LEX:{}", h.kind),
                h.severity_score,
                (pfx, key),
                dec,
            );
        }
        let cb = 1u8 << k.cat_idx();
        for idx in self.e.regex_set.matches(fld) {
            let r = &waf::BUILTIN_REGEX_RULES[idx];
            if r.pl <= pl
                && rs.has_bit(1 << r.rs)
                && (r.cm & cb) != 0
                && !self.excluded_parts(k, pfx, key, waf::ALL_RULESETS[r.rs], r.id)
            {
                self.hit_parts(k, r.rs, r.id.into(), r.score, (pfx, key), dec);
            }
        }
    }
    fn emit_field_overflow(&mut self, k: FieldKind, target: &str, msg: &str) {
        self.tags.insert("hpp_overflow");
        self.emit_proto_anomaly(k, target, 6, msg);
    }
    fn emit_proto_anomaly(&mut self, k: FieldKind, target: &str, score: u32, msg: &str) {
        if !self.excluded(k, target, "scanner", "WAF-PROTO-001") {
            self.hit(k, 7, "WAF-PROTO-001".into(), score, target, msg);
        }
    }
    fn inspect_raw_windowed(&mut self, k: FieldKind, target: &str, txt: &str, dirty: bool) {
        self.inspect_parts(k, "", target, txt, CleanMode::Plain, dirty);
    }
    fn inspect_form(
        &mut self,
        bytes: &[u8],
        k: FieldKind,
        name_pfx: &str,
        val_pfx: &str,
        hpp_hit: bool,
    ) -> bool {
        let mut overflowed = false;
        let mut raw_needed = memchr::memchr(b'=', bytes).is_none()
            || bytes.windows(2).any(|w| w == b"&&")
            || bytes.split(|&b| b == b'&').any(|seg| {
                !seg.is_empty()
                    && match memchr::memchr(b'=', seg) {
                        None | Some(0) => true,
                        Some(_) => false,
                    }
            });
        for (i, (key, val)) in url::form_urlencoded::parse(bytes).enumerate() {
            if i >= waf::max_extracted_fields() {
                overflowed = true;
                raw_needed = true;
                self.tags.insert("hpp_overflow");
                if hpp_hit {
                    self.emit_field_overflow(
                        FieldKind::QueryRaw,
                        "query",
                        "parameter count exceeded 128",
                    );
                } else {
                    self.emit_field_overflow(
                        FieldKind::BodyRaw,
                        "body:form",
                        "form parameter count exceeded 128",
                    );
                }
                break;
            }
            // Inspect BOTH parameter keys (prevents no-`=` / empty-value form body bypass, R3-CRIT-3) and values.
            if !key.is_empty() {
                self.inspect_parts(k, name_pfx, &key, &key, CleanMode::Plain, false);
            }
            if !val.is_empty() {
                self.inspect_parts(k, val_pfx, &key, &val, CleanMode::Plain, false);
            }
        }
        if overflowed && !hpp_hit {
            let cap = bytes.len().min(crate::body::MAX_INSPECT_BYTES);
            let txt = String::from_utf8_lossy(&bytes[..cap]);
            // Use `FieldKind::FormArg` (same `body` category, `plus_as_space() == true`)
            // so `+`-encoded form payloads past field 128 decode spaces before SQLi/XSS lexing.
            self.inspect_raw_windowed(FieldKind::FormArg, "body", &txt, false);
        }
        raw_needed
    }
    /// Zero-DOM streaming JSON WAF inspector: borrows keys & string values directly from
    /// input bytes without allocating `serde_json::Value` maps/strings, while also inspecting
    /// duplicate JSON object keys (closing duplicate-key shadowing bypasses).
    /// Returns `(parsed_ok, field_overflow)`.
    fn inspect_json_stream(&mut self, bytes: &[u8]) -> (bool, bool) {
        use serde::de::{
            Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor,
        };
        struct KeyCow<'de>(Cow<'de, str>);
        impl<'de> Deserialize<'de> for KeyCow<'de> {
            fn deserialize<D: Deserializer<'de>>(de: D) -> std::result::Result<Self, D::Error> {
                struct KV;
                impl<'de> Visitor<'de> for KV {
                    type Value = KeyCow<'de>;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("json key")
                    }
                    fn visit_borrowed_str<E: serde::de::Error>(
                        self,
                        v: &'de str,
                    ) -> std::result::Result<Self::Value, E> {
                        Ok(KeyCow(Cow::Borrowed(v)))
                    }
                    fn visit_str<E: serde::de::Error>(
                        self,
                        v: &str,
                    ) -> std::result::Result<Self::Value, E> {
                        Ok(KeyCow(Cow::Owned(v.to_owned())))
                    }
                    fn visit_string<E: serde::de::Error>(
                        self,
                        v: String,
                    ) -> std::result::Result<Self::Value, E> {
                        Ok(KeyCow(Cow::Owned(v)))
                    }
                }
                de.deserialize_str(KV)
            }
        }
        struct Seed<'s, 'a> {
            st: &'s mut EvalState<'a>,
            ptr: &'s mut String,
            depth: usize,
            seen: &'s mut usize,
            overflowed: &'s mut bool,
        }
        impl<'de> DeserializeSeed<'de> for Seed<'_, '_> {
            type Value = ();
            fn deserialize<D: Deserializer<'de>>(self, de: D) -> std::result::Result<(), D::Error> {
                if self.depth > waf::MAX_JSON_DEPTH {
                    self.st.emit_json_depth_overflow();
                    let _ = IgnoredAny::deserialize(de)?;
                    return Ok(());
                }
                if *self.seen >= waf::max_extracted_fields() {
                    *self.overflowed = true;
                    let _ = IgnoredAny::deserialize(de)?;
                    return Ok(());
                }
                de.deserialize_any(self)
            }
        }
        impl<'de> Visitor<'de> for Seed<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any json value")
            }
            fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_unit<E>(self) -> std::result::Result<(), E> {
                Ok(())
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                s: &'de str,
            ) -> std::result::Result<(), E> {
                self.visit_str(s)
            }
            fn visit_str<E>(self, s: &str) -> std::result::Result<(), E> {
                if !s.is_empty() {
                    if *self.seen >= waf::max_extracted_fields() {
                        *self.overflowed = true;
                        return Ok(());
                    }
                    *self.seen += 1;
                    if self.ptr.is_empty() {
                        self.st.inspect_parts(
                            FieldKind::Json,
                            "",
                            "json:/",
                            s,
                            CleanMode::Plain,
                            false,
                        );
                    } else {
                        self.st.inspect_parts(
                            FieldKind::Json,
                            "json:",
                            self.ptr,
                            s,
                            CleanMode::Plain,
                            false,
                        );
                    }
                }
                Ok(())
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> std::result::Result<(), M::Error> {
                while let Some(KeyCow(k)) = map.next_key::<KeyCow<'de>>()? {
                    if *self.seen >= waf::max_extracted_fields() {
                        *self.overflowed = true;
                        let _ = map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let sv = self.ptr.len();
                    self.ptr.push('/');
                    if memchr::memchr2(b'~', b'/', k.as_bytes()).is_none() {
                        self.ptr.push_str(&k);
                    } else {
                        for ch in k.chars() {
                            match ch {
                                '~' => self.ptr.push_str("~0"),
                                '/' => self.ptr.push_str("~1"),
                                _ => self.ptr.push(ch),
                            }
                        }
                    }
                    if !k.is_empty() {
                        *self.seen += 1;
                        self.st.inspect_parts(
                            FieldKind::Json,
                            "json_key:",
                            self.ptr,
                            &k,
                            CleanMode::Plain,
                            false,
                        );
                    }
                    map.next_value_seed(Seed {
                        st: self.st,
                        ptr: self.ptr,
                        depth: self.depth + 1,
                        seen: self.seen,
                        overflowed: self.overflowed,
                    })?;
                    self.ptr.truncate(sv);
                }
                Ok(())
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> std::result::Result<(), S::Error> {
                let mut i = 0usize;
                while let Some(()) = if *self.seen >= waf::max_extracted_fields() {
                    let elem = seq.next_element::<IgnoredAny>()?;
                    if elem.is_some() {
                        *self.overflowed = true;
                    }
                    elem.map(|_| ())
                } else {
                    let sv = self.ptr.len();
                    let _ = std::fmt::Write::write_fmt(self.ptr, format_args!("/{i}"));
                    let res = seq.next_element_seed(Seed {
                        st: self.st,
                        ptr: self.ptr,
                        depth: self.depth + 1,
                        seen: self.seen,
                        overflowed: self.overflowed,
                    })?;
                    self.ptr.truncate(sv);
                    res
                } {
                    i += 1;
                }
                Ok(())
            }
        }
        let saved_scores = self.scores;
        let saved_custom = if self.custom_scores.is_empty() {
            None
        } else {
            Some(self.custom_scores.clone())
        };
        let saved_act = self.custom_act;
        let saved_canary = self.canary_observe_hit;
        let saved_depth = self.depth_overflow_hit;
        let saved_hits_len = self.hits.len();
        let saved_tags = self.tags;
        let mut ptr = String::new();
        let mut seen = 0usize;
        let mut overflowed = false;
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let ok = Seed {
            st: self,
            ptr: &mut ptr,
            depth: 0,
            seen: &mut seen,
            overflowed: &mut overflowed,
        }
        .deserialize(&mut de)
        .is_ok()
            && de.end().is_ok();
        if !ok {
            self.scores = saved_scores;
            match saved_custom {
                Some(prev) => self.custom_scores = prev,
                None => self.custom_scores.clear(),
            }
            self.custom_act = saved_act;
            self.canary_observe_hit = saved_canary;
            self.depth_overflow_hit = saved_depth;
            self.hits.truncate(saved_hits_len);
            self.tags = saved_tags;
            return (false, false);
        }
        (true, overflowed)
    }
}

/// Zero-allocation, single-pass RFC 8259 structural validator for the `CleanMode::Json` fast path.
/// Returning `true` guarantees `serde_json` parses `bytes` cleanly (`parsed_ok == true`),
/// nesting depth `< MAX_JSON_DEPTH` (`deep == false`), and non-empty string count
/// `< MAX_EXTRACTED_FIELDS` (`field_overflow == false`), so `evaluate_slow_waf` will NEVER fall
/// back to `BodyRaw` (where unescaped `"` would act as SQL string delimiters).
#[inline]
fn is_valid_shallow_json(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > waf::MAX_FIELD_BYTES {
        return false;
    }
    debug_assert!(!bytes.iter().any(|&b| b == b'\\' || b < 0x20));
    if !bytes.is_ascii() && std::str::from_utf8(bytes).is_err() {
        return false;
    }
    #[derive(Clone, Copy)]
    enum St {
        Value,
        Key,
        After,
    }
    let mut stack = [0u8; waf::MAX_JSON_DEPTH];
    let mut depth = 0usize;
    let mut non_empty_strings = 0usize;
    let mut i = 0usize;
    let mut st = St::Value;
    let len = bytes.len();

    macro_rules! skip_sp {
        () => {
            while i < len && bytes[i] == b' ' {
                i += 1;
            }
        };
    }
    macro_rules! scan_str {
        () => {{
            i += 1;
            let start = i;
            // Caller already verified via CleanMode::Json NEON scan that `bytes` has no `\`
            // and no control bytes < 0x20, so SIMD `memchr` finds the closing quote directly.
            let Some(rel) = memchr::memchr(b'"', &bytes[i..]) else {
                return false;
            };
            i += rel;
            if i > start {
                non_empty_strings += 1;
                if non_empty_strings >= waf::max_extracted_fields() {
                    return false;
                }
            }
            i += 1;
        }};
    }

    loop {
        skip_sp!();
        match st {
            St::Key => {
                if i >= len || bytes[i] != b'"' {
                    return false;
                }
                scan_str!();
                skip_sp!();
                if i >= len || bytes[i] != b':' {
                    return false;
                }
                i += 1;
                st = St::Value;
            }
            St::Value => {
                if i >= len {
                    return false;
                }
                match bytes[i] {
                    b'{' => {
                        if depth >= waf::MAX_JSON_DEPTH {
                            return false;
                        }
                        i += 1;
                        skip_sp!();
                        if i < len && bytes[i] == b'}' {
                            i += 1;
                            st = St::After;
                        } else {
                            stack[depth] = b'{';
                            depth += 1;
                            st = St::Key;
                        }
                    }
                    b'[' => {
                        if depth >= waf::MAX_JSON_DEPTH {
                            return false;
                        }
                        i += 1;
                        skip_sp!();
                        if i < len && bytes[i] == b']' {
                            i += 1;
                            st = St::After;
                        } else {
                            stack[depth] = b'[';
                            depth += 1;
                            st = St::Value;
                        }
                    }
                    b'"' => {
                        scan_str!();
                        st = St::After;
                    }
                    b't' => {
                        if bytes.get(i..i + 4) != Some(b"true") {
                            return false;
                        }
                        i += 4;
                        st = St::After;
                    }
                    b'f' => {
                        if bytes.get(i..i + 5) != Some(b"false") {
                            return false;
                        }
                        i += 5;
                        st = St::After;
                    }
                    b'n' => {
                        if bytes.get(i..i + 4) != Some(b"null") {
                            return false;
                        }
                        i += 4;
                        st = St::After;
                    }
                    b'-' | b'0'..=b'9' => {
                        if bytes[i] == b'-' {
                            i += 1;
                            if i >= len {
                                return false;
                            }
                        }
                        let int_start = i;
                        if bytes[i] == b'0' {
                            i += 1;
                        } else if (b'1'..=b'9').contains(&bytes[i]) {
                            i += 1;
                            while i < len && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                        } else {
                            return false;
                        }
                        if i - int_start > 18 {
                            return false;
                        }
                        if i < len && bytes[i] == b'.' {
                            i += 1;
                            let frac_start = i;
                            while i < len && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                            if i == frac_start || i - frac_start > 18 {
                                return false;
                            }
                        }
                        if i < len && matches!(bytes[i], b'e' | b'E') {
                            i += 1;
                            if i < len && matches!(bytes[i], b'+' | b'-') {
                                i += 1;
                            }
                            let exp_start = i;
                            while i < len && bytes[i].is_ascii_digit() {
                                i += 1;
                            }
                            if i == exp_start || i - exp_start > 2 {
                                return false;
                            }
                        }
                        st = St::After;
                    }
                    _ => return false,
                }
            }
            St::After => {
                if depth == 0 {
                    return i == len;
                }
                if i >= len {
                    return false;
                }
                let top = stack[depth - 1];
                match (top, bytes[i]) {
                    (b'{', b',') => {
                        i += 1;
                        st = St::Key;
                    }
                    (b'{', b'}') => {
                        i += 1;
                        depth -= 1;
                    }
                    (b'[', b',') => {
                        i += 1;
                        st = St::Value;
                    }
                    (b'[', b']') => {
                        i += 1;
                        depth -= 1;
                    }
                    _ => return false,
                }
            }
        }
    }
}

#[inline]
fn json_exceeds_depth(bytes: &[u8]) -> bool {
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > waf::MAX_JSON_DEPTH {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Decodes JSON `\uXXXX` (including UTF-16 surrogate pairs) and basic string escapes in a
/// bounded raw JSON buffer so deeply nested (>16) or field-overflowed (>128) JSON payloads
/// cannot smuggle escaped attack signatures past raw fallback inspection.
fn decode_json_raw_escapes(src: &str) -> Cow<'_, str> {
    if !src.as_bytes().contains(&b'\\') {
        return Cow::Borrowed(src);
    }
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(bytes.len().min(crate::body::MAX_INSPECT_BYTES));
    let mut i = 0usize;
    let parse_hex4 = |s: &[u8]| -> Option<u16> {
        if s.len() < 4 {
            return None;
        }
        let mut val = 0u16;
        for &b in &s[..4] {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return None,
            };
            val = (val << 4) | d;
        }
        Some(val)
    };
    while i < bytes.len() && out.len() < crate::body::MAX_INSPECT_BYTES {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'u' => {
                    if let Some(code) = parse_hex4(&bytes[i + 2..]) {
                        if (0xD800..=0xDBFF).contains(&code)
                            && i + 12 <= bytes.len()
                            && bytes[i + 6] == b'\\'
                            && bytes[i + 7] == b'u'
                            && let Some(low) = parse_hex4(&bytes[i + 8..])
                            && (0xDC00..=0xDFFF).contains(&low)
                        {
                            let cp =
                                0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                                i += 12;
                                continue;
                            }
                        }
                        if let Some(ch) = char::from_u32(u32::from(code)) {
                            out.push(ch);
                            i += 6;
                            continue;
                        }
                    }
                    out.push('\\');
                    i += 1;
                }
                b'"' => {
                    out.push('"');
                    i += 2;
                }
                b'\\' => {
                    out.push('\\');
                    i += 2;
                }
                b'/' => {
                    out.push('/');
                    i += 2;
                }
                b'n' => {
                    out.push('\n');
                    i += 2;
                }
                b'r' => {
                    out.push('\r');
                    i += 2;
                }
                b't' => {
                    out.push('\t');
                    i += 2;
                }
                _ => {
                    out.push('\\');
                    i += 1;
                }
            }
        } else {
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Cow::Owned(out)
}

fn extract_multipart_boundary(ct: &str) -> (Option<&str>, bool) {
    let mut found: Option<&str> = None;
    let mut duplicate = false;
    for seg in waf::split_header_params(ct).into_iter().skip(1) {
        let Some((k, v)) = seg.trim().split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let v = v.trim().trim_matches('"');
            if found.is_some() {
                duplicate = true;
            } else if !v.is_empty() && v.len() <= 128 {
                found = Some(v);
            } else {
                duplicate = true;
            }
        }
    }
    (found, duplicate)
}

fn parse_cd_meta(cd_line: &str) -> (String, bool) {
    let mut name = String::new();
    let mut has_filename = false;
    for seg in waf::split_header_params(cd_line).into_iter().skip(1) {
        let s = seg.trim();
        let Some((k, v)) = s.split_once('=') else {
            continue;
        };
        let kl = k.trim();
        if kl.eq_ignore_ascii_case("filename") || kl.eq_ignore_ascii_case("filename*") {
            if !v.trim().trim_matches('"').is_empty() {
                has_filename = true;
            }
        } else if kl.eq_ignore_ascii_case("name") && name.is_empty() {
            name = v.trim().trim_matches('"').to_owned();
        }
    }
    (name, has_filename)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestEncoding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Stacked,
    Unsupported,
}

enum DecompressOutcome {
    Ok(Vec<u8>),
    RatioExceeded(Vec<u8>),
    Malformed(Vec<u8>),
}

fn read_bounded_decompressed(
    reader: &mut impl Read,
    compressed_len: usize,
    out_cap: usize,
    body_complete: bool,
) -> DecompressOutcome {
    let mut out = Vec::with_capacity(compressed_len.min(out_cap));
    let mut buf = [0u8; 4096];
    let ratio_limit = compressed_len.saturating_mul(max_decompress_ratio());
    loop {
        let want = (out_cap + 1).saturating_sub(out.len()).min(buf.len());
        if want == 0 {
            break;
        }
        match reader.read(&mut buf[..want]) {
            Ok(0) => return DecompressOutcome::Ok(out),
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= MIN_RATIO_CHECK_OUTPUT && out.len() > ratio_limit {
                    out.truncate(out_cap);
                    return DecompressOutcome::RatioExceeded(out);
                }
                if out.len() > out_cap {
                    out.truncate(out_cap);
                    return DecompressOutcome::Ok(out);
                }
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::UnexpectedEof
                    && !body_complete
                    && !out.is_empty() =>
            {
                return DecompressOutcome::Ok(out);
            }
            Err(_) => {
                out.truncate(out_cap);
                return DecompressOutcome::Malformed(out);
            }
        }
    }
    out.truncate(out_cap);
    DecompressOutcome::Ok(out)
}

fn decompress_request_body(
    enc: RequestEncoding,
    bytes: &[u8],
    out_cap: usize,
    body_complete: bool,
) -> DecompressOutcome {
    match enc {
        RequestEncoding::Gzip => {
            let mut dec = flate2::read::MultiGzDecoder::new(bytes);
            read_bounded_decompressed(&mut dec, bytes.len(), out_cap, body_complete)
        }
        RequestEncoding::Deflate => {
            let mut zdec = flate2::read::ZlibDecoder::new(bytes);
            match read_bounded_decompressed(&mut zdec, bytes.len(), out_cap, body_complete) {
                DecompressOutcome::Malformed(out) if out.is_empty() => {
                    let mut raw = flate2::read::DeflateDecoder::new(bytes);
                    read_bounded_decompressed(&mut raw, bytes.len(), out_cap, body_complete)
                }
                other => other,
            }
        }
        RequestEncoding::Brotli => {
            let mut dec = brotli::Decompressor::new(bytes, 4096);
            read_bounded_decompressed(&mut dec, bytes.len(), out_cap, body_complete)
        }
        RequestEncoding::Identity | RequestEncoding::Stacked | RequestEncoding::Unsupported => {
            DecompressOutcome::Ok(Vec::new())
        }
    }
}

fn inspect_multipart_body(
    st: &mut EvalState<'_>,
    c: &CompiledDefense,
    ct_header: &str,
    bytes: &[u8],
) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Preamble,
        Headers,
        Body,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LastHeader {
        None,
        Cd,
        Ct,
    }
    let lim = bytes.len().min(crate::body::MAX_INSPECT_BYTES);
    let text = String::from_utf8_lossy(&bytes[..lim]);
    let (boundary, duplicate_boundary) = extract_multipart_boundary(ct_header);
    if duplicate_boundary {
        st.emit_proto_anomaly(
            FieldKind::BodyRaw,
            "body:multipart",
            10,
            "duplicate or ambiguous multipart boundary parameter",
        );
    }
    let unsafe_boundary = duplicate_boundary || boundary.is_none();
    let delim = boundary.map(|b| format!("--{b}"));
    struct MultipartAcc<'a> {
        chk_rce: bool,
        custom_upload_exts: Option<&'a [String]>,
        unsafe_boundary: bool,
        cd_headers: Vec<String>,
        ct_headers: Vec<String>,
        other_header_count: usize,
        last_header: LastHeader,
        body_buf: String,
        body_dirty: bool,
        part_body_counted: bool,
        part_name: String,
        part_is_file: bool,
        inspected_items: usize,
        overflowed: bool,
    }
    impl MultipartAcc<'_> {
        fn flush_headers(&mut self, st: &mut EvalState<'_>) {
            let cd_count = self.cd_headers.len();
            let mut any_file = false;
            for h in self.cd_headers.drain(..) {
                let (nm, is_file) = parse_cd_meta(&h);
                if !nm.is_empty() {
                    self.part_name = nm;
                }
                any_file |= is_file;
                // Always check dangerous upload filenames on EVERY Content-Disposition line
                // (untruncated up to MAX_INSPECT_BYTES) even past MAX_EXTRACTED_FIELDS or
                // after arbitrary dummy Content-Type headers.
                if self.chk_rce
                    && let Some((fname, _reason)) =
                        waf::detect_dangerous_multipart_filename_with_exts(
                            &h,
                            self.custom_upload_exts,
                        )
                    && !st.excluded(
                        FieldKind::BodyRaw,
                        "body:multipart_filename",
                        "rce",
                        "WAF-UPLOAD-001",
                    )
                {
                    st.tags.insert("upload");
                    st.hit(
                        FieldKind::BodyRaw,
                        3,
                        "WAF-UPLOAD-001".into(),
                        10,
                        "body:multipart_filename",
                        &fname,
                    );
                }
                if self.inspected_items >= waf::max_extracted_fields() {
                    self.overflowed = true;
                    continue;
                }
                self.inspected_items += 1;
                if !self.part_name.is_empty() {
                    st.inspect(
                        FieldKind::FormArg,
                        &format!("multipart_name:{}", self.part_name),
                        &self.part_name,
                        CleanMode::Plain,
                        false,
                    );
                }
                st.inspect(
                    FieldKind::BodyRaw,
                    "body:multipart_header",
                    &h,
                    CleanMode::Header,
                    false,
                );
            }
            // Only skip body inspection on unambiguous file-upload parts (`filename=...`);
            // non-file form fields are ALWAYS inspected even with a spoofed binary Content-Type,
            // and duplicate Content-Disposition headers on one part fail safe (do not skip).
            if cd_count > 1 || self.unsafe_boundary {
                self.overflowed = true;
                self.part_is_file = false;
            } else {
                self.part_is_file = any_file;
            }
            for h in self.ct_headers.drain(..) {
                if self.inspected_items >= waf::max_extracted_fields() {
                    self.overflowed = true;
                    continue;
                }
                self.inspected_items += 1;
                st.inspect(
                    FieldKind::BodyRaw,
                    "body:multipart_header",
                    truncate_utf8(&h, 1024),
                    CleanMode::Header,
                    false,
                );
            }
            self.other_header_count = 0;
            self.last_header = LastHeader::None;
        }
        fn flush_body_chunk(&mut self, st: &mut EvalState<'_>, is_final: bool) {
            if self.part_is_file || self.body_buf.is_empty() {
                return;
            }
            let slice = if is_final {
                self.body_buf.trim_end_matches(['\r', '\n'])
            } else {
                self.body_buf.as_str()
            };
            if !slice.is_empty() {
                if !self.part_body_counted {
                    if self.inspected_items >= waf::max_extracted_fields() {
                        self.overflowed = true;
                    } else {
                        self.inspected_items += 1;
                        self.part_body_counted = true;
                    }
                }
                if self.part_body_counted {
                    let tgt = if self.part_name.is_empty() {
                        Cow::Borrowed("multipart:field")
                    } else {
                        Cow::Owned(format!("multipart:{}", self.part_name))
                    };
                    st.inspect(FieldKind::FormArg, &tgt, slice, CleanMode::Plain, false);
                }
            }
            if is_final {
                self.body_buf.clear();
            } else if self.body_buf.len() > WINDOW_OVERLAP_BYTES {
                let mut keep_start = self.body_buf.len() - WINDOW_OVERLAP_BYTES;
                while keep_start < self.body_buf.len()
                    && !self.body_buf.is_char_boundary(keep_start)
                {
                    keep_start += 1;
                }
                self.body_buf.drain(..keep_start);
            }
            self.body_dirty = false;
        }
        fn flush_body(&mut self, st: &mut EvalState<'_>) {
            if self.body_dirty {
                self.flush_body_chunk(st, true);
            }
            self.body_buf.clear();
            self.body_dirty = false;
            self.part_body_counted = false;
        }
        fn flush(&mut self, state: State, st: &mut EvalState<'_>) {
            match state {
                State::Headers => self.flush_headers(st),
                State::Body => self.flush_body(st),
                State::Preamble => {}
            }
        }
    }

    let mut state = State::Preamble;
    let mut acc = MultipartAcc {
        chk_rce: c.enabled_rulesets.has_bit(1 << 3),
        custom_upload_exts: c.dangerous_upload_exts.as_deref(),
        unsafe_boundary,
        cd_headers: Vec::new(),
        ct_headers: Vec::new(),
        other_header_count: 0,
        last_header: LastHeader::None,
        body_buf: String::new(),
        body_dirty: false,
        part_body_counted: false,
        part_name: String::new(),
        part_is_file: false,
        inspected_items: 0,
        overflowed: duplicate_boundary,
    };

    let is_cd_header = |line: &str| {
        let lb = line.as_bytes();
        lb.len() >= 20 && lb[..20].eq_ignore_ascii_case(b"content-disposition:")
    };
    let is_ct_header = |line: &str| {
        let lb = line.as_bytes();
        lb.len() >= 13 && lb[..13].eq_ignore_ascii_case(b"content-type:")
    };

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        // RFC 2046 §5.1.1: boundary lines allow only optional linear whitespace (or `--` + LWSP
        // for the closing delimiter), preventing `--<boundary>--bypass` inside a field value from
        // prematurely closing the multipart parser and hiding later parts.
        let boundary_hit = match &delim {
            Some(d) => line.strip_prefix(d.as_str()).and_then(|rest| {
                let lwsp = |s: &str| s.bytes().all(|b| matches!(b, b' ' | b'\t'));
                if lwsp(rest) {
                    Some(false)
                } else if rest.strip_prefix("--").is_some_and(lwsp) {
                    Some(true)
                } else {
                    None
                }
            }),
            None if line.starts_with("--") && line.len() >= 4 => {
                Some(line.ends_with("--") && line.len() >= 6)
            }
            None => None,
        };
        if let Some(is_closing) = boundary_hit {
            acc.flush(state, st);
            acc.part_name.clear();
            acc.part_is_file = false;
            acc.part_body_counted = false;
            acc.body_dirty = false;
            acc.other_header_count = 0;
            acc.last_header = LastHeader::None;
            if is_closing {
                state = State::Preamble;
                if boundary.is_some() {
                    break;
                }
                continue;
            }
            state = State::Headers;
            continue;
        }
        match state {
            State::Preamble => {
                // Fallback for malformed multipart lacking a valid leading boundary line.
                if is_cd_header(line) {
                    acc.cd_headers.push(line.to_owned());
                    acc.last_header = LastHeader::Cd;
                    state = State::Headers;
                }
            }
            State::Headers => {
                if line.is_empty() {
                    if acc.cd_headers.is_empty()
                        && acc.ct_headers.is_empty()
                        && acc.other_header_count == 0
                    {
                        continue;
                    }
                    acc.flush_headers(st);
                    state = State::Body;
                } else if line.starts_with([' ', '\t']) {
                    // RFC 5322 folded header continuation: never truncate Content-Disposition
                    // (bounded by MAX_INSPECT_BYTES) so >8 KiB folded padding cannot hide filename=.
                    match acc.last_header {
                        LastHeader::Cd => {
                            if let Some(last) = acc.cd_headers.last_mut() {
                                last.push(' ');
                                last.push_str(line.trim_start());
                            }
                        }
                        LastHeader::Ct => {
                            if let Some(last) = acc.ct_headers.last_mut()
                                && last.len() < waf::MAX_FIELD_BYTES
                            {
                                last.push(' ');
                                let rem = waf::MAX_FIELD_BYTES - last.len();
                                last.push_str(truncate_utf8(line.trim_start(), rem));
                            }
                        }
                        LastHeader::None => {}
                    }
                } else if is_cd_header(line) {
                    if acc.other_header_count + acc.cd_headers.len() + acc.ct_headers.len() >= 16 {
                        acc.overflowed = true;
                    }
                    // Never evict or truncate Content-Disposition regardless of preceding headers.
                    acc.cd_headers.push(line.to_owned());
                    acc.last_header = LastHeader::Cd;
                } else if is_ct_header(line) {
                    if acc.other_header_count + acc.cd_headers.len() + acc.ct_headers.len() >= 16 {
                        acc.overflowed = true;
                    }
                    if acc.ct_headers.len() < 16 {
                        acc.ct_headers
                            .push(truncate_utf8(line, waf::MAX_FIELD_BYTES).to_owned());
                        acc.last_header = LastHeader::Ct;
                    } else {
                        acc.other_header_count += 1;
                        acc.last_header = LastHeader::None;
                    }
                } else {
                    if acc.other_header_count + acc.cd_headers.len() + acc.ct_headers.len() >= 16 {
                        acc.overflowed = true;
                    }
                    acc.other_header_count += 1;
                    acc.last_header = LastHeader::None;
                }
            }
            State::Body => {
                if !acc.part_is_file {
                    if !acc.body_buf.is_empty() {
                        acc.body_buf.push('\n');
                    }
                    acc.body_buf.push_str(line);
                    acc.body_dirty = true;
                    if acc.body_buf.len() >= waf::MAX_FIELD_BYTES {
                        acc.flush_body_chunk(st, false);
                    }
                }
            }
        }
    }
    acc.flush(state, st);
    if acc.overflowed {
        st.emit_field_overflow(
            FieldKind::BodyRaw,
            "body:multipart",
            "multipart field count exceeded 128",
        );
        st.inspect_raw_windowed(FieldKind::BodyRaw, "body", &text, false);
    }
}

#[cold]
#[inline(never)]
pub(crate) fn evaluate_slow_waf(
    c: &CompiledDefense,
    req: &RequestData,
    raw_uri: Option<&str>,
    now_unix: u64,
    v: &mut DefenseVerdict,
) -> (u32, Option<DefenseAction>, bool) {
    let (e, has_c) = (BuiltinEngine::global(), !c.custom_rules.is_empty());
    let mut st = EvalState {
        c,
        e,
        path: &req.path,
        remote_addr: &req.remote_addr,
        now_unix,
        scores: [[0; 8]; 5],
        custom_scores: Vec::new(),
        custom_act: None,
        canary_observe_hit: false,
        depth_overflow_hit: false,
        inspected_bytes: 0,
        hits: Vec::new(),
        tags: v.tags,
    };
    if let Some(raw) = raw_uri {
        let rp = raw.split_once('?').map_or(raw, |(p, _)| p);
        if !rp.is_empty() && rp != req.path {
            st.inspect(FieldKind::RawUri, "raw_uri", rp, CleanMode::Plain, false);
        }
    }
    st.inspect(FieldKind::Path, "path", &req.path, CleanMode::Plain, false);
    if !req.query.is_empty()
        && (has_c || !waf::is_strictly_clean(req.query.as_bytes(), CleanMode::Query, e))
    {
        let raw_needed = st.inspect_form(
            req.query.as_bytes(),
            FieldKind::QueryArg,
            "arg_name:",
            "arg:",
            true,
        );
        let custom_targets_raw_query = has_c
            && c.custom_rules
                .iter()
                .any(|r| r.spec.targets.iter().any(|t| t == "query"));
        if raw_needed || custom_targets_raw_query {
            st.inspect_raw_windowed(
                FieldKind::QueryRaw,
                "query",
                &req.query,
                !has_c && raw_needed,
            );
        }
    }
    let (mut ct_hdr, mut ct_count, chk_scan, mut saw_host_hdr, mut req_enc, mut unsupported_enc) = (
        None::<Cow<'_, str>>,
        0u8,
        c.enabled_rulesets.has_bit(RulesetMask::SCANNER),
        false,
        RequestEncoding::Identity,
        None::<String>,
    );
    req.headers.visit_all_lossy(|name, val| {
        if name == "content-type" {
            ct_count = ct_count.saturating_add(1);
            ct_hdr = Some(val.clone());
        } else if name == "content-encoding" {
            for tok in val.as_ref().split(',') {
                let t = tok.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("identity") {
                    continue;
                }
                let parsed = if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
                    RequestEncoding::Gzip
                } else if t.eq_ignore_ascii_case("deflate") {
                    RequestEncoding::Deflate
                } else if t.eq_ignore_ascii_case("br") {
                    RequestEncoding::Brotli
                } else {
                    if unsupported_enc.is_none() {
                        unsupported_enc = Some(truncate_utf8(t, 32).to_owned());
                    }
                    RequestEncoding::Unsupported
                };
                req_enc = match req_enc {
                    RequestEncoding::Identity => parsed,
                    _ => RequestEncoding::Stacked,
                };
            }
        } else if name == "host" {
            saw_host_hdr = true;
        }
        let val = val.as_ref();
        if val.is_empty() {
            return;
        }
        let ua_hit = name == "user-agent"
            && chk_scan
            && waf::ua_might_be_scanner(val.as_bytes())
            && waf::is_scanner_ua(val.as_bytes(), e);
        if ua_hit
            && !st.excluded(
                FieldKind::Header,
                "header:user-agent",
                "scanner",
                "WAF-SCANNER-001",
            )
        {
            st.hit(
                FieldKind::Header,
                7,
                "WAF-SCANNER-001".into(),
                6,
                "header:user-agent",
                val,
            );
        }
        if !waf::is_default_inspected_header(name)
            && !c.extra_headers_lower.iter().any(|h| h == name)
        {
            return;
        }
        if name == "cookie" {
            if has_c || !waf::is_strictly_clean(val.as_bytes(), CleanMode::Cookie, e) {
                let mut cookie_overflow = false;
                for (seen, part) in val.split(';').enumerate() {
                    if seen >= waf::max_extracted_fields() {
                        cookie_overflow = true;
                        break;
                    }
                    let trimmed = part.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some((ck, cv)) = trimmed.split_once('=') {
                        let ckt = ck.trim();
                        let cvt = cv.trim();
                        if !ckt.is_empty() {
                            st.inspect_parts(
                                FieldKind::Cookie,
                                "cookie_name:",
                                ckt,
                                ckt,
                                CleanMode::Plain,
                                false,
                            );
                        }
                        if !cvt.is_empty() {
                            st.inspect_parts(
                                FieldKind::Cookie,
                                "cookie:",
                                ckt,
                                cvt,
                                CleanMode::Plain,
                                false,
                            );
                        }
                    } else {
                        st.inspect_parts(
                            FieldKind::Cookie,
                            "cookie:",
                            "",
                            trimmed,
                            CleanMode::Plain,
                            false,
                        );
                    }
                }
                if cookie_overflow {
                    st.emit_field_overflow(
                        FieldKind::Cookie,
                        "cookie",
                        "cookie count exceeded 128",
                    );
                    st.inspect_raw_windowed(FieldKind::Cookie, "cookie", val, false);
                }
            }
        } else {
            st.inspect_parts(
                FieldKind::Header,
                "header:",
                name,
                val,
                CleanMode::Header,
                false,
            );
        }
    });
    if !saw_host_hdr && !req.host.is_empty() && c.extra_headers_lower.iter().any(|h| h == "host") {
        st.inspect_parts(
            FieldKind::Header,
            "header:",
            "host",
            &req.host,
            CleanMode::Header,
            false,
        );
    }
    if let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        let ct_str = ct_hdr.as_deref().unwrap_or("");
        let ct = ct_str.trim_ascii_start().as_bytes();
        let dup_ct = ct_count > 1 || req.headers.count_raw_all("content-type") > 1;
        let kind = classify_body(c, &req.path, ct, dup_ct);
        if !matches!(kind, BodyKind::Skip) {
            let out_cap = match c.body_inspection {
                Inspection::Prefix(n) | Inspection::Full(n) => {
                    n.min(crate::body::MAX_INSPECT_BYTES)
                }
                Inspection::Off => 0,
            };
            let decoded_buf: Option<Vec<u8>> = match req_enc {
                RequestEncoding::Identity => None,
                RequestEncoding::Stacked => {
                    st.emit_proto_anomaly(
                        FieldKind::BodyRaw,
                        "body:content-encoding",
                        20,
                        "stacked content-encoding is disallowed for body inspection",
                    );
                    None
                }
                RequestEncoding::Unsupported => {
                    let msg = format!(
                        "unsupported content-encoding: {}",
                        unsupported_enc.as_deref().unwrap_or("unknown")
                    );
                    st.emit_proto_anomaly(FieldKind::BodyRaw, "body:content-encoding", 20, &msg);
                    None
                }
                RequestEncoding::Gzip | RequestEncoding::Deflate | RequestEncoding::Brotli => {
                    match decompress_request_body(req_enc, &body.bytes, out_cap, body.complete) {
                        DecompressOutcome::Ok(buf) => Some(buf),
                        DecompressOutcome::RatioExceeded(buf) => {
                            st.emit_proto_anomaly(
                                FieldKind::BodyRaw,
                                "body:content-encoding",
                                20,
                                "compressed request body exceeded decompression ratio limit",
                            );
                            (!buf.is_empty()).then_some(buf)
                        }
                        DecompressOutcome::Malformed(buf) => {
                            st.emit_proto_anomaly(
                                FieldKind::BodyRaw,
                                "body:content-encoding",
                                20,
                                "malformed compressed request body",
                            );
                            (!buf.is_empty()).then_some(buf)
                        }
                    }
                }
            };
            let inspect_bytes: &[u8] = match &decoded_buf {
                Some(buf) => buf.as_slice(),
                None => &body.bytes,
            };
            if !inspect_bytes.is_empty() {
                match kind {
                    BodyKind::Skip => {}
                    BodyKind::Json => {
                        let deep = json_exceeds_depth(inspect_bytes);
                        if deep {
                            st.emit_json_depth_overflow();
                        }
                        if has_c
                            || deep
                            || !waf::is_strictly_clean(inspect_bytes, CleanMode::Json, e)
                            || !is_valid_shallow_json(inspect_bytes)
                        {
                            let (parsed_ok, field_overflow) = st.inspect_json_stream(inspect_bytes);
                            if field_overflow {
                                st.emit_field_overflow(
                                    FieldKind::Json,
                                    "json:fields",
                                    "json extracted field count exceeded 128",
                                );
                            }
                            if !parsed_ok || deep || field_overflow {
                                let cap = inspect_bytes.len().min(crate::body::MAX_INSPECT_BYTES);
                                let txt = String::from_utf8_lossy(&inspect_bytes[..cap]);
                                let decoded_txt = decode_json_raw_escapes(&txt);
                                st.inspect_raw_windowed(
                                    FieldKind::BodyRaw,
                                    "body",
                                    &decoded_txt,
                                    !has_c && !parsed_ok,
                                );
                            }
                        }
                    }
                    BodyKind::Form
                        if has_c || !waf::is_strictly_clean(inspect_bytes, CleanMode::Query, e) =>
                    {
                        st.inspect_form(
                            inspect_bytes,
                            FieldKind::FormArg,
                            "form_name:",
                            "form:",
                            false,
                        );
                    }
                    BodyKind::Multipart => {
                        inspect_multipart_body(&mut st, c, ct_str, inspect_bytes);
                    }
                    BodyKind::Raw => {
                        let cap = inspect_bytes.len().min(crate::body::MAX_INSPECT_BYTES);
                        let txt = String::from_utf8_lossy(&inspect_bytes[..cap]);
                        st.inspect_raw_windowed(FieldKind::BodyRaw, "body", &txt, false);
                    }
                    _ => {}
                }
            }
        }
    }
    let sc = st
        .scores
        .iter()
        .flatten()
        .copied()
        .chain(st.custom_scores.iter().map(|(_, s)| *s))
        .fold(0u32, u32::saturating_add);
    v.tags = st.tags;
    if !st.hits.is_empty() {
        v.details_mut().hits.extend(st.hits);
    }
    (sc, st.custom_act, st.canary_observe_hit)
}

enum CustomMatcher {
    Empty,
    Single(regex::Regex),
    Set(regex::RegexSet),
}

impl CustomMatcher {
    #[inline]
    fn is_match(&self, s: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::Single(re) => re.is_match(s),
            Self::Set(set) => set.is_match(s),
        }
    }
}

/// Compiled fast-path prefilter for `waf.custom_rules` so benign requests stay on
/// `fast_check_clean` instead of unconditionally dropping to `evaluate_slow_waf`.
pub(crate) struct CustomFastPrefilter {
    matcher: CustomMatcher,
    /// Bitmask of targeted `FieldKind::cat_idx()` categories (0=path, 1=query, 2=header, 3=cookie, 4=body).
    category_mask: u8,
    /// Bitmask of compound categories (1=query, 3=cookie, 4=body) targeted by an anchored/boundary rule
    /// that must fall back to field-splitting when that compound field is non-empty.
    compound_anchored_mask: u8,
}

impl CustomFastPrefilter {
    fn has_anchor_or_boundary(pat: &str) -> bool {
        let b = pat.as_bytes();
        let (mut i, mut in_class) = (0usize, false);
        while i < b.len() {
            if in_class {
                match b[i] {
                    b'\\' => {
                        i = (i + 2).min(b.len());
                        continue;
                    }
                    b'[' => {
                        // POSIX class `[:alpha:]` stays balanced; any other `[` inside a class
                        // (e.g. `[[]foo$` or nested intersection `[a&&[b]]`) conservatively falls
                        // back so character-class tracking can never hide a trailing anchor.
                        if b.get(i + 1) == Some(&b':')
                            && let Some(rel) = b[i + 2..].windows(2).position(|w| w == b":]")
                        {
                            i += 4 + rel;
                            continue;
                        }
                        return true;
                    }
                    b']' => {
                        in_class = false;
                        i += 1;
                        continue;
                    }
                    _ => {
                        i += 1;
                        continue;
                    }
                }
            }
            match b[i] {
                b'\\' => {
                    if let Some(&next) = b.get(i + 1) {
                        if matches!(next, b'A' | b'z' | b'Z' | b'b' | b'B' | b'Q') {
                            return true;
                        }
                        i += 2;
                        continue;
                    }
                }
                b'(' if b.get(i + 1) == Some(&b'?') => {
                    // Conservatively treat any verbose-mode (`(?x)`, `(?ix)`, `(?x:...)`) flag
                    // group as anchored/boundary so `# ... [` comments can never confuse class tracking.
                    let mut j = i + 2;
                    while j < b.len() && !matches!(b[j], b':' | b')') {
                        if b[j] == b'x' {
                            return true;
                        }
                        j += 1;
                    }
                }
                b'[' => {
                    in_class = true;
                    i += 1;
                    if b.get(i) == Some(&b'^') {
                        i += 1;
                    }
                    if b.get(i) == Some(&b']') {
                        i += 1;
                    }
                    continue;
                }
                b'^' | b'$' => return true,
                _ => {}
            }
            i += 1;
        }
        in_class
    }

    fn rule_category_mask(targets: &[String]) -> u8 {
        if targets.is_empty() {
            return 0x1f;
        }
        let mut mask = 0u8;
        for t in targets {
            if t == "all" {
                return 0x1f;
            } else if t == "path" {
                mask |= 1 << 0;
            } else if t == "query" || t.starts_with("arg:") {
                mask |= 1 << 1;
            } else if t == "header" || t.starts_with("header:") {
                mask |= 1 << 2;
            } else if t == "cookie" || t.starts_with("cookie:") {
                mask |= 1 << 3;
            } else if t == "body"
                || t.starts_with("json:")
                || t.starts_with("form:")
                || t.starts_with("multipart:")
            {
                mask |= 1 << 4;
            } else {
                mask |= 0x1f;
            }
        }
        mask
    }

    pub(crate) fn build(rules: &[waf::CompiledCustomRule]) -> Option<Self> {
        if rules.is_empty() {
            return None;
        }
        let mut pats = Vec::with_capacity(rules.len());
        let mut category_mask = 0u8;
        let mut compound_anchored_mask = 0u8;
        for r in rules {
            if r.spec.mode == Some(DefenseMode::Off) || r.spec.sample_percent == 0 {
                continue;
            }
            let cm = Self::rule_category_mask(&r.spec.targets);
            category_mask |= cm;
            if Self::has_anchor_or_boundary(&r.spec.pattern) {
                compound_anchored_mask |= cm & ((1 << 1) | (1 << 3) | (1 << 4));
            }
            if r.spec.case_insensitive {
                pats.push(format!("(?i){}", r.spec.pattern));
            } else {
                pats.push(r.spec.pattern.clone());
            }
        }
        if pats.is_empty() {
            return Some(Self {
                matcher: CustomMatcher::Empty,
                category_mask: 0,
                compound_anchored_mask: 0,
            });
        }
        let matcher = if pats.len() == 1 {
            let re = regex::RegexBuilder::new(&pats[0])
                .size_limit(2 << 20)
                .dfa_size_limit(2 << 20)
                .build()
                .ok()?;
            if re.is_match("") {
                return None;
            }
            CustomMatcher::Single(re)
        } else {
            let regex_set = regex::RegexSetBuilder::new(&pats)
                .size_limit(2 << 20)
                .dfa_size_limit(2 << 20)
                .build()
                .ok()?;
            if regex_set.is_match("") {
                return None;
            }
            CustomMatcher::Set(regex_set)
        };
        Some(Self {
            matcher,
            category_mask,
            compound_anchored_mask,
        })
    }

    #[inline(never)]
    fn check_clean(&self, slice: &[(&[u8], CleanMode)], cats: &[u8]) -> bool {
        if self.category_mask == 0 {
            return true;
        }
        for i in 0..slice.len() {
            let cat = cats[i];
            if (self.category_mask & cat) == 0 {
                continue;
            }
            if (self.compound_anchored_mask & cat) != 0 {
                return false;
            }
            let (bytes, mode) = slice[i];
            // CleanMode::Header allows '&' and CleanMode::Query allows '&#' (semicolon-less HTML
            // entities on QueryRaw) which may decode on the slow path; fields > MAX_FIELD_BYTES
            // use truncation/windowing on the slow path.
            if bytes.len() > waf::MAX_FIELD_BYTES
                || (mode == CleanMode::Header && memchr::memchr(b'&', bytes).is_some())
                || (mode == CleanMode::Query && memchr::memchr(b'#', bytes).is_some())
            {
                return false;
            }
            let Ok(s) = std::str::from_utf8(bytes) else {
                return false;
            };
            if self.matcher.is_match(s) {
                return false;
            }
        }
        true
    }
}

#[inline]
fn has_canary_cookie_candidate(c: &CompiledDefense, req: &RequestData) -> bool {
    !c.canary_cookie_names.is_empty()
        && req
            .headers
            .iter_all("cookie")
            .any(|v| v.contains(c.effective_canary_prefix()))
}

#[inline]
fn policy_watermark_parts(c: &CompiledDefense) -> (&str, &memchr::memmem::Finder<'_>) {
    match (&c.custom_watermark_prefix, &c.custom_watermark_finder) {
        (Some(pfx), Some(f)) => (pfx.as_str(), f),
        _ => (persona::watermark_prefix(), persona::watermark_finder()),
    }
}

#[inline]
fn body_has_percent_encoded_prefix_byte(slice: &[u8], pfx: &[u8]) -> bool {
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pos in memchr::memchr_iter(b'%', slice) {
        if pos + 2 < slice.len()
            && let (Some(hi), Some(lo)) = (hex_val(slice[pos + 1]), hex_val(slice[pos + 2]))
        {
            let b = (hi << 4) | lo;
            if pfx.contains(&b) {
                return true;
            }
        }
    }
    false
}

fn parse_single_content_encoding(req: &RequestData) -> RequestEncoding {
    let mut enc = RequestEncoding::Identity;
    for raw in req.headers.iter_all("content-encoding") {
        for tok in raw.split(',') {
            let t = tok.trim();
            if t.is_empty() || t.eq_ignore_ascii_case("identity") {
                continue;
            }
            let parsed = if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
                RequestEncoding::Gzip
            } else if t.eq_ignore_ascii_case("deflate") {
                RequestEncoding::Deflate
            } else if t.eq_ignore_ascii_case("br") {
                RequestEncoding::Brotli
            } else {
                RequestEncoding::Unsupported
            };
            enc = match enc {
                RequestEncoding::Identity => parsed,
                _ => RequestEncoding::Stacked,
            };
        }
    }
    enc
}

#[inline]
fn query_has_watermark_candidate(
    query: &str,
    prefix_len: usize,
    finder: &memchr::memmem::Finder<'_>,
) -> bool {
    if persona::bytes_contain_prefix_with_finder(query.as_bytes(), prefix_len, finder) {
        return true;
    }
    if query.as_bytes().contains(&b'%') && query.len() <= 8192 {
        let decoded = percent_encoding::percent_decode_str(query).decode_utf8_lossy();
        return persona::bytes_contain_prefix_with_finder(decoded.as_bytes(), prefix_len, finder);
    }
    false
}

#[inline]
fn has_watermark_candidate_req(c: &CompiledDefense, req: &RequestData) -> bool {
    if !c.has_watermarked_decoys {
        return false;
    }
    let (pfx, finder) = policy_watermark_parts(c);
    let pfx_len = pfx.len();
    if query_has_watermark_candidate(&req.path, pfx_len, finder)
        || query_has_watermark_candidate(&req.query, pfx_len, finder)
    {
        return true;
    }
    let mut found = false;
    let mut has_compressed_body = false;
    req.headers.visit_all(|name, val| {
        if name == "content-encoding"
            && !val.trim().is_empty()
            && !val.trim().eq_ignore_ascii_case("identity")
        {
            has_compressed_body = true;
        }
        if !found
            && (persona::bytes_contain_prefix_with_finder(val.as_bytes(), pfx_len, finder)
                || (matches!(name, "authorization" | "proxy-authorization")
                    && persona::basic_auth_contains_watermark(val, pfx_len, finder)))
        {
            found = true;
        }
    });
    if found {
        return true;
    }
    if let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        if has_compressed_body {
            return true;
        }
        let cap = body.bytes.len().min(crate::body::max_inspect_bytes());
        let slice = &body.bytes[..cap];
        if persona::bytes_contain_prefix_with_finder(slice, pfx_len, finder)
            || (slice.len() <= 65_536
                && body_has_percent_encoded_prefix_byte(slice, pfx.as_bytes()))
            || slice.windows(2).any(|w| w == b"\\u")
        {
            return true;
        }
    }
    false
}

#[inline]
fn has_watermark_candidate_http(c: &CompiledDefense, headers: &http::HeaderMap) -> bool {
    let (pfx, finder) = policy_watermark_parts(c);
    let pfx_len = pfx.len();
    headers.iter().any(|(name, v)| {
        persona::bytes_contain_prefix_with_finder(v.as_bytes(), pfx_len, finder)
            || ((*name == http::header::AUTHORIZATION
                || *name == http::header::PROXY_AUTHORIZATION)
                && v.to_str()
                    .is_ok_and(|s| persona::basic_auth_contains_watermark(s, pfx_len, finder)))
    })
}

fn find_watermark_in_json_value(
    val: &serde_json::Value,
    cluster_key: &[u8; 32],
    pfx: &str,
    finder: &memchr::memmem::Finder<'_>,
    now_unix: u64,
    max_age_secs: u64,
    depth: usize,
) -> Option<persona::WatermarkMatch> {
    if depth >= 16 {
        return None;
    }
    match val {
        serde_json::Value::String(s) => {
            if persona::bytes_contain_prefix_with_finder(s.as_bytes(), pfx.len(), finder) {
                persona::find_verified_watermark_with_prefix(
                    cluster_key,
                    pfx,
                    finder,
                    s,
                    now_unix,
                    max_age_secs,
                )
            } else {
                None
            }
        }
        serde_json::Value::Array(items) => items.iter().take(64).find_map(|item| {
            find_watermark_in_json_value(
                item,
                cluster_key,
                pfx,
                finder,
                now_unix,
                max_age_secs,
                depth + 1,
            )
        }),
        serde_json::Value::Object(map) => map.iter().take(64).find_map(|(k, v)| {
            if persona::bytes_contain_prefix_with_finder(k.as_bytes(), pfx.len(), finder)
                && let Some(m) = persona::find_verified_watermark_with_prefix(
                    cluster_key,
                    pfx,
                    finder,
                    k,
                    now_unix,
                    max_age_secs,
                )
            {
                return Some(m);
            }
            find_watermark_in_json_value(
                v,
                cluster_key,
                pfx,
                finder,
                now_unix,
                max_age_secs,
                depth + 1,
            )
        }),
        _ => None,
    }
}

#[cold]
#[inline(never)]
fn find_request_watermark(
    c: &CompiledDefense,
    cluster_key: &[u8; 32],
    req: &RequestData,
    now_unix: u64,
    max_age_secs: u64,
) -> Option<(String, persona::WatermarkMatch)> {
    let (pfx, finder) = policy_watermark_parts(c);
    let pfx_len = pfx.len();
    for (field, raw_val) in [("path", req.path.as_str()), ("query", req.query.as_str())] {
        if persona::bytes_contain_prefix_with_finder(raw_val.as_bytes(), pfx_len, finder)
            && let Some(m) = persona::find_verified_watermark_with_prefix(
                cluster_key,
                pfx,
                finder,
                raw_val,
                now_unix,
                max_age_secs,
            )
        {
            return Some((field.into(), m));
        }
        if raw_val.as_bytes().contains(&b'%') && raw_val.len() <= 8192 {
            let decoded = percent_encoding::percent_decode_str(raw_val).decode_utf8_lossy();
            if persona::bytes_contain_prefix_with_finder(decoded.as_bytes(), pfx_len, finder)
                && let Some(m) = persona::find_verified_watermark_with_prefix(
                    cluster_key,
                    pfx,
                    finder,
                    decoded.as_ref(),
                    now_unix,
                    max_age_secs,
                )
            {
                return Some((field.into(), m));
            }
        }
    }
    let mut hdr_hit: Option<(String, persona::WatermarkMatch)> = None;
    req.headers.visit_all(|name, val| {
        if hdr_hit.is_some() {
            return;
        }
        if persona::bytes_contain_prefix_with_finder(val.as_bytes(), pfx_len, finder)
            && let Some(m) = persona::find_verified_watermark_with_prefix(
                cluster_key,
                pfx,
                finder,
                val,
                now_unix,
                max_age_secs,
            )
        {
            hdr_hit = Some((format!("header:{name}"), m));
        } else if matches!(name, "authorization" | "proxy-authorization")
            && let Some(m) = persona::find_verified_watermark_in_basic_auth(
                cluster_key,
                pfx,
                finder,
                val,
                now_unix,
                max_age_secs,
            )
        {
            hdr_hit = Some((format!("header:{name}:basic"), m));
        }
    });
    if hdr_hit.is_some() {
        return hdr_hit;
    }
    if let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        let out_cap = match c.body_inspection {
            Inspection::Prefix(n) | Inspection::Full(n) => n.min(crate::body::max_inspect_bytes()),
            Inspection::Off => crate::body::max_inspect_bytes().min(65_536),
        };
        let enc = parse_single_content_encoding(req);
        let decompressed: Option<Vec<u8>> = match enc {
            RequestEncoding::Gzip | RequestEncoding::Deflate | RequestEncoding::Brotli => {
                match decompress_request_body(enc, &body.bytes, out_cap, body.complete) {
                    DecompressOutcome::Ok(buf)
                    | DecompressOutcome::RatioExceeded(buf)
                    | DecompressOutcome::Malformed(buf) => (!buf.is_empty()).then_some(buf),
                }
            }
            _ => None,
        };
        let raw_cap = body.bytes.len().min(crate::body::max_inspect_bytes());
        let slices: [&[u8]; 2] = [
            &body.bytes[..raw_cap],
            decompressed.as_deref().unwrap_or(&[]),
        ];
        for slice in slices {
            if slice.is_empty() {
                continue;
            }
            if persona::bytes_contain_prefix_with_finder(slice, pfx_len, finder) {
                let text = String::from_utf8_lossy(slice);
                if let Some(m) = persona::find_verified_watermark_with_prefix(
                    cluster_key,
                    pfx,
                    finder,
                    text.as_ref(),
                    now_unix,
                    max_age_secs,
                ) {
                    return Some(("body".into(), m));
                }
            }
            // Also inspect percent-decoded form bodies and JSON-unescaped string payloads.
            if slice.len() <= 65_536 && body_has_percent_encoded_prefix_byte(slice, pfx.as_bytes())
            {
                let decoded = percent_encoding::percent_decode(slice).decode_utf8_lossy();
                if persona::bytes_contain_prefix_with_finder(decoded.as_bytes(), pfx_len, finder)
                    && let Some(m) = persona::find_verified_watermark_with_prefix(
                        cluster_key,
                        pfx,
                        finder,
                        decoded.as_ref(),
                        now_unix,
                        max_age_secs,
                    )
                {
                    return Some(("body".into(), m));
                }
            }
            if slice.windows(2).any(|w| w == b"\\u")
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(slice)
                && let Some(m) = find_watermark_in_json_value(
                    &val,
                    cluster_key,
                    pfx,
                    finder,
                    now_unix,
                    max_age_secs,
                    0,
                )
            {
                return Some(("body".into(), m));
            }
        }
    }
    None
}

#[inline]
pub(crate) fn fast_check_clean(
    c: &CompiledDefense,
    req: &RequestData,
    raw_uri: Option<&str>,
) -> bool {
    if req.headers.has_any_non_utf8() {
        return false;
    }
    if !c.custom_rules.is_empty() && c.custom_prefilter.is_none() {
        return false;
    }
    const FAST_CHECK_MAX_FIELDS: usize = 32;
    let mut fields: [std::mem::MaybeUninit<(&[u8], CleanMode)>; FAST_CHECK_MAX_FIELDS] =
        [const { std::mem::MaybeUninit::uninit() }; FAST_CHECK_MAX_FIELDS];
    let mut cats = [0u8; FAST_CHECK_MAX_FIELDS];
    let (mut nf, mut ovf) = (0usize, false);
    macro_rules! push_f {
        ($b:expr, $m:expr, $cat:expr) => {
            if nf < FAST_CHECK_MAX_FIELDS {
                fields[nf].write(($b, $m));
                cats[nf] = $cat;
                nf += 1;
            } else {
                ovf = true;
            }
        };
    }
    let pb = req.path.as_bytes();
    push_f!(pb, CleanMode::Plain, 1 << 0);
    if let Some(raw) = raw_uri {
        let rb = raw.as_bytes();
        let same = rb.len() >= pb.len()
            && &rb[..pb.len()] == pb
            && rb.get(pb.len()).is_none_or(|&x| x == b'?');
        if !same {
            let rp = raw.split_once('?').map_or(raw, |(p, _)| p);
            if !rp.is_empty() {
                push_f!(rp.as_bytes(), CleanMode::Plain, 1 << 0);
            }
        }
    }
    if !req.query.is_empty() {
        push_f!(req.query.as_bytes(), CleanMode::Query, 1 << 1);
    }
    let (mut ct_hdr, mut ua_chk, mut saw_host_hdr): (Option<&str>, Option<&[u8]>, bool) =
        (None, None, false);
    let (chk_s, has_ex, has_canary) = (
        c.enabled_rulesets.has_bit(RulesetMask::SCANNER),
        !c.extra_headers_lower.is_empty(),
        !c.canary_cookie_names.is_empty(),
    );
    req.headers.visit_all(|name, val| {
        let nb = name.as_bytes();
        if nb.len() == 4 && name == "host" {
            saw_host_hdr = true;
        }
        if val.is_empty() {
            if nb.len() == 12 && name == "content-type" {
                if ct_hdr.is_some() {
                    ovf = true;
                }
                ct_hdr = Some(val);
            }
            return;
        }
        let m = match (nb.len(), nb.first().copied().unwrap_or(0)) {
            (6, b'c') if name == "cookie" => {
                if has_canary && val.contains(c.effective_canary_prefix()) {
                    ovf = true;
                }
                Some((CleanMode::Cookie, 1u8 << 3))
            }
            (7, b'r') if name == "referer" => Some((CleanMode::Header, 1u8 << 2)),
            (10, b'u') if name == "user-agent" => {
                if chk_s {
                    if ua_chk.is_some() {
                        ovf = true;
                    }
                    ua_chk = Some(val.as_bytes());
                }
                Some((CleanMode::Header, 1u8 << 2))
            }
            (12, b'c') if name == "content-type" => {
                if ct_hdr.is_some() {
                    ovf = true;
                }
                ct_hdr = Some(val);
                Some((CleanMode::Header, 1u8 << 2))
            }
            (16, b'c') if name == "content-encoding" => {
                if !val.trim().eq_ignore_ascii_case("identity") {
                    ovf = true;
                }
                None
            }
            _ if waf::is_default_inspected_header(name)
                || (has_ex && c.extra_headers_lower.iter().any(|h| h == name)) =>
            {
                Some((CleanMode::Header, 1u8 << 2))
            }
            _ => None,
        };
        if let Some((cm, cat)) = m {
            push_f!(val.as_bytes(), cm, cat);
        }
    });
    if !saw_host_hdr
        && !req.host.is_empty()
        && has_ex
        && c.extra_headers_lower.iter().any(|h| h == "host")
    {
        push_f!(req.host.as_bytes(), CleanMode::Header, 1 << 2);
    }
    let mut json_body_check: Option<&[u8]> = None;
    if !ovf
        && let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        match classify_body(
            c,
            &req.path,
            ct_hdr.unwrap_or("").trim_ascii_start().as_bytes(),
            false,
        ) {
            BodyKind::Skip => {}
            BodyKind::Json => {
                json_body_check = Some(&body.bytes);
                push_f!(&body.bytes, CleanMode::Json, 1 << 4);
            }
            BodyKind::Form => push_f!(&body.bytes, CleanMode::Query, 1 << 4),
            BodyKind::Multipart => return false,
            BodyKind::Raw => push_f!(&body.bytes, CleanMode::Plain, 1 << 4),
        }
    }
    if ovf {
        return false;
    }
    let slice =
        unsafe { std::slice::from_raw_parts(fields.as_ptr().cast::<(&[u8], CleanMode)>(), nf) };
    if !waf::fast_scan_request(slice, ua_chk, BuiltinEngine::global()) {
        return false;
    }
    if let Some(jb) = json_body_check
        && !is_valid_shallow_json(jb)
    {
        return false;
    }
    if let Some(cp) = &c.custom_prefilter {
        return cp.check_clean(slice, &cats[..nf]);
    }
    true
}

#[cold]
#[inline(never)]
pub(crate) fn extract_taint_discriminator(c: &CompiledDefense, req: &RequestData) -> (u64, bool) {
    match c.policy.taint.key_mode {
        taint::TaintKeyMode::Ip => (0, false),
        taint::TaintKeyMode::IpUa => (
            req.headers
                .get("user-agent")
                .filter(|s| !s.is_empty())
                .map_or(taint::DISC_MISSING_HEADER, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::IpHeader => (
            c.key_header_lower
                .as_deref()
                .and_then(|h| req.headers.get(h))
                .filter(|s| !s.is_empty())
                .map_or(taint::DISC_MISSING_HEADER, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::Cookie => {
            if let Some(ck) = c.policy.taint.key_cookie.as_deref() {
                for raw in req.headers.iter_all("cookie") {
                    for part in raw.split(';') {
                        if let Some((k, v)) = part.trim().split_once('=')
                            && k.trim() == ck
                        {
                            let val = v.trim();
                            if !val.is_empty() {
                                return (taint::discriminator_hash(val), true);
                            }
                        }
                    }
                }
            }
            (0, false)
        }
    }
}

/// Bitflags produced during `plain::select`'s single-pass request header scan
/// so `try_fast_allow_http` can skip redundant `HeaderMap` iteration on clean requests.
pub(crate) const WAF_PRE_FALLBACK: u8 = 1 << 0;
pub(crate) const WAF_PRE_HAS_INSPECTED: u8 = 1 << 1;
pub(crate) const WAF_PRE_HAS_COOKIE: u8 = 1 << 2;
pub(crate) const WAF_PRE_HAS_HOST: u8 = 1 << 3;
pub(crate) const WAF_PRE_HAS_WATERMARK: u8 = 1 << 4;
pub(crate) const WAF_PRE_HAS_KYA: u8 = 1 << 5;

#[inline(always)]
pub(crate) fn scan_http_header_flag(name: &http::HeaderName, value: &http::HeaderValue) -> u8 {
    let Ok(val) = value.to_str() else {
        return WAF_PRE_FALLBACK;
    };
    let mut flags = 0u8;
    if persona::bytes_contain_watermark_prefix(val.as_bytes())
        || ((*name == http::header::AUTHORIZATION || *name == http::header::PROXY_AUTHORIZATION)
            && persona::basic_auth_contains_watermark(
                val,
                persona::watermark_prefix().len(),
                persona::watermark_finder(),
            ))
    {
        flags |= WAF_PRE_HAS_WATERMARK;
    }
    let s = name.as_str();
    let nb = s.as_bytes();
    if nb.len() >= 8 && &nb[..8] == b"x-rgnix-" {
        return flags | WAF_PRE_FALLBACK;
    }
    if s == kya::KYA_HEADER_SIGNATURE {
        flags |= WAF_PRE_HAS_KYA;
    }
    if *name == http::header::HOST {
        return flags | WAF_PRE_HAS_HOST;
    }
    if *name == http::header::COOKIE {
        return flags | WAF_PRE_HAS_COOKIE | WAF_PRE_HAS_INSPECTED;
    }
    if *name == http::header::CONTENT_ENCODING {
        return if val.is_empty() || val.trim().eq_ignore_ascii_case("identity") {
            flags
        } else {
            flags | WAF_PRE_FALLBACK
        };
    }
    if waf::is_default_inspected_header(s) {
        flags | WAF_PRE_HAS_INSPECTED
    } else {
        flags
    }
}

/// Zero-copy borrowed HTTP request view for L1 WAF fast-path evaluation in `plain.rs`
/// (zero `String` allocations, zero `HeaderMap::clone`, direct `IpAddr` without format/parse).
pub(crate) struct HttpDefenseView<'a> {
    pub path: &'a str,
    pub raw_uri: Option<&'a str>,
    pub query: &'a str,
    pub host: &'a str,
    pub remote_ip: IpAddr,
    pub headers: &'a http::HeaderMap,
    pub pre_scan: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FastDefenseOutcome {
    /// Guaranteed semantically identical to full `evaluate()` returning `DefenseAction::Allow`
    /// with zero hits, zero taint mutations, zero forensic events, and zero redirects/decoys.
    CleanAllow,
    /// Suspicious prefilter hit, decoy/canary candidate, tainted IP, non-UTF-8/spoofed header,
    /// or overflow -> caller must fall back to full `serve_full` evaluation.
    FallbackSlow,
}

#[inline]
fn has_canary_cookie_candidate_http(c: &CompiledDefense, headers: &http::HeaderMap) -> bool {
    !c.canary_cookie_names.is_empty()
        && headers.get_all(http::header::COOKIE).iter().any(|v| {
            v.to_str()
                .map_or(true, |s| s.contains(c.effective_canary_prefix()))
        })
}

#[cold]
#[inline(never)]
pub(crate) fn extract_taint_discriminator_http(
    c: &CompiledDefense,
    headers: &http::HeaderMap,
) -> (u64, bool) {
    let last_utf8 = |name: &str| -> Option<&str> {
        let mut last = None;
        for v in headers.get_all(name) {
            if let Ok(s) = v.to_str() {
                last = Some(s);
            }
        }
        last.filter(|s| !s.is_empty())
    };
    match c.policy.taint.key_mode {
        taint::TaintKeyMode::Ip => (0, false),
        taint::TaintKeyMode::IpUa => (
            last_utf8("user-agent").map_or(taint::DISC_MISSING_HEADER, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::IpHeader => (
            c.key_header_lower
                .as_deref()
                .and_then(last_utf8)
                .map_or(taint::DISC_MISSING_HEADER, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::Cookie => {
            if let Some(ck) = c.policy.taint.key_cookie.as_deref() {
                let needle = ck.as_bytes();
                for h in headers.get_all(http::header::COOKIE) {
                    for part in h.as_bytes().split(|&b| b == b';') {
                        let trimmed = part.trim_ascii();
                        if let Some(eq) = trimmed.iter().position(|&b| b == b'=')
                            && trimmed[..eq].trim_ascii_end() == needle
                            && let Ok(val) =
                                std::str::from_utf8(trimmed[eq + 1..].trim_ascii_start())
                            && !val.is_empty()
                        {
                            return (taint::discriminator_hash(val), true);
                        }
                    }
                }
            }
            (0, false)
        }
    }
}

#[inline]
pub(crate) fn fast_check_clean_http(c: &CompiledDefense, view: &HttpDefenseView<'_>) -> bool {
    if !c.custom_rules.is_empty() && c.custom_prefilter.is_none() {
        return false;
    }
    if let Some(pre) = view.pre_scan
        && (pre & WAF_PRE_FALLBACK) != 0
    {
        return false;
    }
    const FAST_CHECK_MAX_FIELDS: usize = 32;
    let mut fields: [std::mem::MaybeUninit<(&[u8], CleanMode)>; FAST_CHECK_MAX_FIELDS] =
        [const { std::mem::MaybeUninit::uninit() }; FAST_CHECK_MAX_FIELDS];
    let mut cats = [0u8; FAST_CHECK_MAX_FIELDS];
    let (mut nf, mut ovf) = (0usize, false);
    macro_rules! push_f {
        ($b:expr, $m:expr, $cat:expr) => {
            if nf < FAST_CHECK_MAX_FIELDS {
                fields[nf].write(($b, $m));
                cats[nf] = $cat;
                nf += 1;
            } else {
                ovf = true;
            }
        };
    }
    let pb = view.path.as_bytes();
    push_f!(pb, CleanMode::Plain, 1 << 0);
    if let Some(raw) = view.raw_uri {
        let rb = raw.as_bytes();
        let same = rb.len() >= pb.len()
            && &rb[..pb.len()] == pb
            && rb.get(pb.len()).is_none_or(|&x| x == b'?');
        if !same {
            let rp = raw.split_once('?').map_or(raw, |(p, _)| p);
            if !rp.is_empty() {
                push_f!(rp.as_bytes(), CleanMode::Plain, 1 << 0);
            }
        }
    }
    if !view.query.is_empty() {
        push_f!(view.query.as_bytes(), CleanMode::Query, 1 << 1);
    }
    let (mut ct_hdr, mut ua_chk, mut saw_host_hdr): (Option<&str>, Option<&[u8]>, bool) = (
        None,
        None,
        view.pre_scan.is_some_and(|p| (p & WAF_PRE_HAS_HOST) != 0),
    );
    let (chk_s, has_ex, has_canary) = (
        c.enabled_rulesets.has_bit(RulesetMask::SCANNER),
        !c.extra_headers_lower.is_empty(),
        !c.canary_cookie_names.is_empty(),
    );
    let skip_headers = !has_ex
        && view
            .pre_scan
            .is_some_and(|p| (p & WAF_PRE_HAS_INSPECTED) == 0);
    if !skip_headers {
        for (hname, hval) in view.headers.iter() {
            let Ok(val) = hval.to_str() else {
                return false;
            };
            let name = hname.as_str();
            let nb = name.as_bytes();
            // Any spoofed internal `x-rgnix-*` header must go through `serve_full` stripping first.
            if nb.len() >= 8 && &nb[..8] == b"x-rgnix-" {
                return false;
            }
            if nb.len() == 4 && name == "host" {
                saw_host_hdr = true;
            }
            if val.is_empty() {
                if nb.len() == 12 && name == "content-type" {
                    if ct_hdr.is_some() {
                        return false;
                    }
                    ct_hdr = Some(val);
                }
                continue;
            }
            let m = match (nb.len(), nb.first().copied().unwrap_or(0)) {
                (6, b'c') if name == "cookie" => {
                    if has_canary && val.contains(c.effective_canary_prefix()) {
                        return false;
                    }
                    Some((CleanMode::Cookie, 1u8 << 3))
                }
                (7, b'r') if name == "referer" => Some((CleanMode::Header, 1u8 << 2)),
                (10, b'u') if name == "user-agent" => {
                    if chk_s {
                        if ua_chk.is_some() {
                            return false;
                        }
                        ua_chk = Some(val.as_bytes());
                    }
                    Some((CleanMode::Header, 1u8 << 2))
                }
                (12, b'c') if name == "content-type" => {
                    if ct_hdr.is_some() {
                        return false;
                    }
                    ct_hdr = Some(val);
                    Some((CleanMode::Header, 1u8 << 2))
                }
                (16, b'c') if name == "content-encoding" => {
                    if !val.trim().eq_ignore_ascii_case("identity") {
                        return false;
                    }
                    None
                }
                _ if waf::is_default_inspected_header(name)
                    || (has_ex && c.extra_headers_lower.iter().any(|h| h == name)) =>
                {
                    Some((CleanMode::Header, 1u8 << 2))
                }
                _ => None,
            };
            if let Some((cm, cat)) = m {
                push_f!(val.as_bytes(), cm, cat);
            }
        }
    }
    if !saw_host_hdr
        && !view.host.is_empty()
        && has_ex
        && c.extra_headers_lower.iter().any(|h| h == "host")
    {
        push_f!(view.host.as_bytes(), CleanMode::Header, 1 << 2);
    }
    if ovf {
        return false;
    }
    let slice =
        unsafe { std::slice::from_raw_parts(fields.as_ptr().cast::<(&[u8], CleanMode)>(), nf) };
    if !waf::fast_scan_request(slice, ua_chk, BuiltinEngine::global()) {
        return false;
    }
    if let Some(cp) = &c.custom_prefilter {
        return cp.check_clean(slice, &cats[..nf]);
    }
    true
}

/// Zero-copy URI/Header fast-path gate for `plain.rs`.
/// Returns `CleanAllow` ONLY when full `evaluate()` is guaranteed to return `Allow` with zero side effects.
#[inline(always)]
pub(crate) fn try_fast_allow_http(
    c: &CompiledDefense,
    route_hash: u64,
    view: &HttpDefenseView<'_>,
    tt: &taint::TaintTable,
    now: Instant,
) -> FastDefenseOutcome {
    let (mode, scope) = (c.policy.mode, c.policy.taint.scope);
    if mode == DefenseMode::Off {
        return FastDefenseOutcome::CleanAllow;
    }
    if !c.bypass_cidrs.is_empty() && c.is_bypass_ip(view.remote_ip) {
        return FastDefenseOutcome::CleanAllow;
    }
    if let Some(scanner) = &c.compiled_scanner_allowlist {
        if scanner.matches_ip(view.remote_ip) {
            return FastDefenseOutcome::FallbackSlow;
        }
        if view.headers.contains_key(scanner.header_lower.as_str()) {
            return FastDefenseOutcome::FallbackSlow;
        }
    }
    if c.compiled_kya.is_some() {
        let has_kya = view.pre_scan.map_or_else(
            || view.headers.contains_key(kya::KYA_HEADER_SIGNATURE),
            |p| (p & WAF_PRE_HAS_KYA) != 0,
        );
        if has_kya {
            return FastDefenseOutcome::FallbackSlow;
        }
    }
    if c.has_watermarked_decoys {
        let (pfx, finder) = policy_watermark_parts(c);
        if query_has_watermark_candidate(view.path, pfx.len(), finder)
            || query_has_watermark_candidate(view.query, pfx.len(), finder)
            || view
                .raw_uri
                .is_some_and(|u| query_has_watermark_candidate(u, pfx.len(), finder))
        {
            return FastDefenseOutcome::FallbackSlow;
        }
        let has_wm = if c.custom_watermark_finder.is_some() {
            has_watermark_candidate_http(c, view.headers)
        } else {
            view.pre_scan.map_or_else(
                || has_watermark_candidate_http(c, view.headers),
                |p| (p & WAF_PRE_HAS_WATERMARK) != 0,
            )
        };
        if has_wm {
            return FastDefenseOutcome::FallbackSlow;
        }
    }
    let inh = c.policy.taint.inherit_gateway_taint;
    if c.policy.taint.enabled && !tt.is_empty_for(scope, inh) {
        let rh = if scope == taint::TaintScope::Route {
            route_hash
        } else {
            0
        };
        let rec = if c.has_composite_taint_key {
            let (disc, cookie_only) = extract_taint_discriminator_http(c, view.headers);
            tt.lookup_composite(Some(view.remote_ip), disc, cookie_only, rh, scope, inh, now)
        } else {
            tt.lookup(view.remote_ip, rh, scope, inh, now)
        };
        if rec.is_some() {
            return FastDefenseOutcome::FallbackSlow;
        }
    }
    let pre_has_cookie = view.pre_scan.map(|p| (p & WAF_PRE_HAS_COOKIE) != 0);
    if c.decoy_index
        .might_match_http(view.path, view.query, view.headers, pre_has_cookie)
    {
        return FastDefenseOutcome::FallbackSlow;
    }
    if view.pre_scan.is_some_and(|p| (p & WAF_PRE_FALLBACK) != 0) {
        return FastDefenseOutcome::FallbackSlow;
    }
    let has_waf = !c.enabled_rulesets.is_empty() || !c.custom_rules.is_empty();
    if !has_waf {
        if pre_has_cookie != Some(false) && has_canary_cookie_candidate_http(c, view.headers) {
            return FastDefenseOutcome::FallbackSlow;
        }
        return FastDefenseOutcome::CleanAllow;
    }
    if fast_check_clean_http(c, view) {
        FastDefenseOutcome::CleanAllow
    } else {
        FastDefenseOutcome::FallbackSlow
    }
}

/// Optional runtime state passed by the live proxy data plane for stateful shadow writes
/// and KYA anti-replay nonce tracking.
#[derive(Clone, Copy, Default)]
pub struct DefenseEvalRuntime<'a> {
    pub shadow_writes: Option<&'a shadow::ShadowWriteStore>,
    pub kya_nonces: Option<&'a kya::KyaNonceCache>,
}

/// Evaluates L1 defense (zero heap allocations & 32-byte register return on clean requests).
pub fn evaluate(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
    now: Instant,
) -> DefenseVerdict {
    evaluate_inner(c, rid, req, raw, tt, None, now, 0)
}

/// Evaluates L1 defense with live runtime stores (`ShadowWriteStore` and `KyaNonceCache`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_with_runtime(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
    runtime: DefenseEvalRuntime<'_>,
    now: Instant,
) -> DefenseVerdict {
    evaluate_inner(c, rid, req, raw, tt, Some(runtime), now, 0)
}

/// Evaluates L1 defense at an explicit Unix timestamp (for deterministic `expiresAt` & canary tests).
pub fn evaluate_at(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
    now: Instant,
    now_unix: u64,
) -> DefenseVerdict {
    evaluate_inner(c, rid, req, raw, tt, None, now, now_unix.max(1))
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn evaluate_inner(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
    runtime: Option<DefenseEvalRuntime<'_>>,
    now: Instant,
    now_unix: u64,
) -> DefenseVerdict {
    let (mode, scope) = (c.policy.mode, c.policy.taint.scope);
    let clean = || DefenseVerdict {
        mode,
        taint_scope: scope,
        ..Default::default()
    };
    if mode == DefenseMode::Off {
        return clean();
    }
    let mut ip_cache: Option<Option<IpAddr>> = None;
    if !c.bypass_cidrs.is_empty() {
        let ip = taint::parse_ip_fast(&req.remote_addr);
        ip_cache = Some(ip);
        if ip.is_some_and(|ip| c.is_bypass_ip(ip)) {
            return clean();
        }
    }
    if let Some(scanner) = &c.compiled_scanner_allowlist {
        let ip = *ip_cache.get_or_insert_with(|| taint::parse_ip_fast(&req.remote_addr));
        let ip_ok = ip.is_some_and(|a| scanner.matches_ip(a));
        let tok_ok = !ip_ok
            && req
                .headers
                .get(&scanner.header_lower)
                .is_some_and(|v| scanner.matches_token(v));
        if ip_ok || tok_ok {
            let mut v = clean();
            v.tags.insert("scanner_allowlist");
            return v;
        }
    }
    if let Some(kya_cfg) = &c.compiled_kya
        && req.headers.contains_key(kya::KYA_HEADER_SIGNATURE)
    {
        let ts = if now_unix == 0 {
            gossip::now_unix_secs()
        } else {
            now_unix
        };
        if let Some(verified) = kya::verify_kya_request(
            kya_cfg,
            req,
            raw,
            runtime.and_then(|r| r.kya_nonces),
            now,
            ts,
        ) {
            let mut v = clean();
            v.tags.insert("kya_verified");
            v.details_mut().kya_principal = Some(verified.principal);
            return v;
        }
    }
    let inh = c.policy.taint.inherit_gateway_taint;
    let rec = if c.policy.taint.enabled && !tt.is_empty_for(scope, inh) {
        let ip = *ip_cache.get_or_insert_with(|| taint::parse_ip_fast(&req.remote_addr));
        let rh = if scope == taint::TaintScope::Route {
            taint::route_hash(rid)
        } else {
            0
        };
        if c.has_composite_taint_key {
            let (disc, cookie_only) = extract_taint_discriminator(c, req);
            tt.lookup_composite(ip, disc, cookie_only, rh, scope, inh, now)
        } else {
            ip.and_then(|ip| tt.lookup(ip, rh, scope, inh, now))
        }
    } else {
        None
    };
    let decoy = c
        .decoy_index
        .might_match_req(&req.path, &req.query, &req.headers);
    let wm_cand = has_watermark_candidate_req(c, req);
    let has_waf = !c.enabled_rulesets.is_empty() || !c.custom_rules.is_empty();
    if !decoy && !has_waf && rec.is_none() && !has_canary_cookie_candidate(c, req) && !wm_cand {
        return clean();
    }
    // Note: fast_check_clean already checks `cookie` headers for `CANARY_PREFIX` during its
    // single linear header scan, avoiding a duplicate `HeaderMap` hash lookup on every request.
    let fc = !decoy && !wm_cand && has_waf && fast_check_clean(c, req, raw);
    if fc && rec.is_none() {
        return clean();
    }
    evaluate_slow(
        c, rid, req, raw, tt, runtime, now, now_unix, ip_cache, rec, decoy, wm_cand, fc,
    )
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn evaluate_slow(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
    runtime: Option<DefenseEvalRuntime<'_>>,
    now: Instant,
    now_unix_hint: u64,
    mut ip_cache: Option<Option<IpAddr>>,
    rec: Option<taint::TaintRecord>,
    decoy: bool,
    wm_cand: bool,
    already_clean: bool,
) -> DefenseVerdict {
    use deception::DecoyAction as DecA;
    use taint::{TaintLevel as TL, TaintScope as TS};
    let mut now_unix_cache = now_unix_hint;
    let mut get_now_unix = || {
        if now_unix_cache == 0 {
            now_unix_cache = gossip::now_unix_secs();
        }
        now_unix_cache
    };
    let (mode, scope) = (c.policy.mode, c.policy.taint.scope);
    let mut v = DefenseVerdict {
        mode,
        taint_scope: scope,
        ..Default::default()
    };
    if let Some(r) = rec {
        (v.taint_level, v.taint_boost) = (r.level, r.score.min(50));
        if r.level >= TL::Trapped {
            v.was_trapped = true;
            v.tags.insert("trapped");
        }
    }
    let (mut d_act, mut d_pts) = (None, 0u32);
    if decoy {
        // Evaluate ALL matching decoys and take the highest-severity match (never letting an
        // alphabetically earlier weaker route decoy shadow a locked Gateway decoy or canary).
        let mut best: Option<&deception::DecoySpec> = None;
        let mut extra_canary: Option<&str> = None;
        let mut any_capture = false;
        let mut max_pts = 0u32;
        for d in &c.effective_decoys {
            if d.matches(&req.path, &req.query, &req.headers) {
                any_capture |= d.capture_credentials;
                max_pts = max_pts.max(d.taint_points);
                if extra_canary.is_none()
                    && let Some(ck) = d.canary_cookie.as_deref()
                {
                    extra_canary = Some(ck);
                }
                let rank = (
                    d.action,
                    d.taint_points,
                    d.canary_cookie.is_some(),
                    d.capture_credentials,
                );
                let replace = best.is_none_or(|cur| {
                    rank > (
                        cur.action,
                        cur.taint_points,
                        cur.canary_cookie.is_some(),
                        cur.capture_credentials,
                    )
                });
                if replace {
                    best = Some(d);
                }
            }
        }
        if let Some(d) = best {
            v.capture_credentials = any_capture;
            v.tags.insert("decoy");
            match d.kind {
                deception::DecoyKind::SyntheticMcp => v.tags.insert("mcp_trap"),
                deception::DecoyKind::SyntheticGraphql => v.tags.insert("graphql_trap"),
                deception::DecoyKind::NearMissGate => v.tags.insert("near_miss"),
                deception::DecoyKind::Template if !d.near_miss_steps.is_empty() => {
                    v.tags.insert("near_miss");
                }
                deception::DecoyKind::Template => {}
            }
            let det = v.details_mut();
            det.decoy_name = Some(d.name.clone());
            let sample = truncate_utf8(&req.path, 256).into();
            det.hits.push(RuleHit {
                id: format!("DECOY-{}", d.name),
                ruleset: "decoy".into(),
                severity: Severity::Critical,
                score: max_pts,
                field: "path".into(),
                sample,
            });
            if matches!(
                d.action,
                DecA::Decoy | DecA::DecoyAndTaint | DecA::TarpitAndTaint
            ) {
                let ts = get_now_unix();
                let req_body = req.body.as_ref().map(|b| b.bytes.as_ref());
                let render_ctx = persona::DecoyRenderContext {
                    host: &req.host,
                    seed: &req.remote_addr,
                    method: &req.method,
                    query: &req.query,
                    req_body,
                    persona: &c.policy.deception.persona,
                    labyrinth_paths: &c.labyrinth_paths,
                    now_unix: ts,
                };
                let mut reply = d.build_reply_with_ctx(tt.cluster_key(), &render_ctx);
                if d.canary_cookie.is_none()
                    && let Some(cname) = extra_canary
                {
                    let token = gossip::sign_canary_token_with_prefix(
                        tt.cluster_key(),
                        cname,
                        ts,
                        c.effective_canary_prefix(),
                    );
                    let hdr = format!("{cname}={token}; Path=/; HttpOnly; SameSite=Lax");
                    reply.headers.push(("set-cookie".into(), hdr, true));
                }
                det.decoy_reply = Some(reply);
                det.decoy_delay_ms = c.policy.deception.timing.sample_delay_ms();
            }
            (d_pts, d_act) = (max_pts, Some(d.action));
        } else if c.policy.deception.labyrinth.matches_path(&req.path) {
            let lab = &c.policy.deception.labyrinth;
            let ts = get_now_unix();
            let render_ctx = persona::DecoyRenderContext {
                host: &req.host,
                seed: &req.remote_addr,
                method: &req.method,
                query: &req.query,
                req_body: req.body.as_ref().map(|b| b.bytes.as_ref()),
                persona: &c.policy.deception.persona,
                labyrinth_paths: &c.labyrinth_paths,
                now_unix: ts,
            };
            let out = shadow::render_labyrinth_reply_with_ctx(lab, &render_ctx, tt.cluster_key());
            v.tags.insert("decoy");
            v.tags.insert("labyrinth");
            let det = v.details_mut();
            det.decoy_name = Some("labyrinth".into());
            det.hits.push(RuleHit {
                id: format!("DECOY-LABYRINTH-P{}", out.page),
                ruleset: "decoy".into(),
                severity: Severity::Critical,
                score: lab.taint_points,
                field: "path".into(),
                sample: truncate_utf8(&req.path, 256).into(),
            });
            det.decoy_reply = Some(out.reply);
            det.decoy_delay_ms = c.policy.deception.timing.sample_delay_ms();
            // Once already trapped inside the labyrinth, refresh TTL without inflating score into Banned (403).
            d_pts = if v.was_trapped { 0 } else { lab.taint_points };
            d_act = Some(if out.engage_tarpit {
                DecA::TarpitAndTaint
            } else {
                DecA::DecoyAndTaint
            });
        }
    }
    // Stateless HMAC-signed canary cookie tripwire: tracks attacker across proxy/IP hops
    // and checks ALL cookie instances (prevents duplicate-cookie shadowing bypass, SEC-5).
    let mut canary_triggered = false;
    if d_act.is_none() && has_canary_cookie_candidate(c, req) {
        let now_unix = get_now_unix();
        let max_age = c.taint_ttl.as_secs().max(3600);
        for cname in &c.canary_cookie_names {
            let mut matched_val: Option<String> = None;
            if req.headers.any_cookie(cname, |val| {
                let candidate = val.trim_matches('"');
                if gossip::verify_canary_token_with_prefix(
                    tt.cluster_key(),
                    cname,
                    candidate,
                    now_unix,
                    max_age,
                    c.effective_canary_prefix(),
                ) {
                    matched_val = Some(truncate_utf8(candidate, 64).into());
                    true
                } else {
                    false
                }
            }) {
                canary_triggered = true;
                v.was_trapped = true;
                v.tags.insert("canary");
                v.tags.insert("trapped");
                let det = v.details_mut();
                det.hits.push(RuleHit {
                    id: "DECOY-CANARY-TRIPWIRE".into(),
                    ruleset: "decoy".into(),
                    severity: Severity::Critical,
                    score: c.policy.taint.trap_score.max(15),
                    field: format!("cookie:{cname}"),
                    sample: matched_val.unwrap_or_default(),
                });
                break;
            }
        }
    }
    // Cross-IP / cookieless watermarked body-credential replay tripwire.
    if d_act.is_none() && !canary_triggered && wm_cand {
        let now_unix = get_now_unix();
        let max_age = c.taint_ttl.as_secs().max(86_400);
        if let Some((field, wm)) =
            find_request_watermark(c, tt.cluster_key(), req, now_unix, max_age)
        {
            canary_triggered = true;
            v.was_trapped = true;
            v.tags.insert("canary");
            v.tags.insert("canary_replay");
            v.tags.insert("trapped");
            let det = v.details_mut();
            det.hits.push(RuleHit {
                id: "DECOY-WATERMARK-REPLAY".into(),
                ruleset: "decoy".into(),
                severity: Severity::Critical,
                score: c.policy.taint.trap_score.max(15),
                field,
                sample: truncate_utf8(&wm.token, 64).into(),
            });
        }
    }
    let has_waf = !c.enabled_rulesets.is_empty() || !c.custom_rules.is_empty();
    // If decoy/canary did not match (e.g. decoy matched on query arg candidate only), still try
    // the NEON fast-path before paying full slow-path WAF normalization and `SystemTime::now()`.
    let clean_now = already_clean
        || (d_act.is_none() && !canary_triggered && has_waf && fast_check_clean(c, req, raw));
    let run_waf = d_act.is_none() && !clean_now && has_waf;
    let (w_sc, c_act, canary_obs) = if run_waf {
        let now_unix = get_now_unix();
        evaluate_slow_waf(c, req, raw, now_unix, &mut v)
    } else {
        (0, None, false)
    };
    v.request_score = w_sc.saturating_add(d_pts);
    v.effective_score = v.request_score.saturating_add(v.taint_boost);
    if let Some(det) = v.details.as_mut()
        && let Some(f) = det.hits.first()
    {
        det.primary_field = Some(f.field.clone());
        det.primary_sample = forensic::redact_sample_with_extra(
            Some(f.field.as_str()),
            Some(f.sample.as_str()),
            v.capture_credentials,
            &c.policy.forensic.extra_redact_headers,
        );
    }
    // In-gateway simulated writes (Shadow CRUD) for trapped actors so origin never sees writes.
    let mut shadow_write_absorbed = false;
    if d_act.is_none()
        && v.was_trapped
        && v.taint_level != TL::Banned
        && !c.policy.deception.shadow_writes.is_empty()
        && let Some(rule) = c.policy.deception.shadow_writes.iter().find(|r| {
            r.matches_path_or_item(&req.path)
                && (r.matches_write_method(&req.method)
                    || (req.method.eq_ignore_ascii_case("GET") && r.allow_get_readback))
        })
    {
        let canon_addr = taint::parse_ip_fast(&req.remote_addr)
            .map(|ip| crate::identity::canonical_ip(ip).to_string())
            .unwrap_or_else(|| req.remote_addr.clone());
        let actor_key = if c.has_composite_taint_key {
            let (disc, cookie_only) = extract_taint_discriminator(c, req);
            if cookie_only {
                format!("ck:{disc:x}")
            } else {
                format!("{canon_addr}:{disc:x}")
            }
        } else {
            canon_addr
        };
        if rule.matches_write_method(&req.method) {
            let ts = get_now_unix();
            let req_body = req.body.as_ref().map(|b| b.bytes.as_ref());
            let reply = if let Some(store) = runtime.and_then(|r| r.shadow_writes) {
                store.absorb_write_with_persona(
                    rule,
                    rid,
                    &actor_key,
                    &req.method,
                    &req.path,
                    &req.host,
                    req_body,
                    &c.policy.deception.persona,
                    tt.cluster_key(),
                    now,
                    ts,
                )
            } else {
                let fallback_store =
                    shadow::ShadowWriteStore::new(64, std::time::Duration::from_secs(60));
                fallback_store.absorb_write_with_persona(
                    rule,
                    rid,
                    &actor_key,
                    &req.method,
                    &req.path,
                    &req.host,
                    req_body,
                    &c.policy.deception.persona,
                    tt.cluster_key(),
                    now,
                    ts,
                )
            };
            v.tags.insert("shadow_write");
            v.tags.insert("decoy");
            let det = v.details_mut();
            det.decoy_name = Some(format!("shadow-{}", rule.name));
            let sample = truncate_utf8(&req.path, 256).to_owned();
            if det.primary_field.is_none() {
                det.primary_field = Some("path".into());
                det.primary_sample = Some(sample.clone());
            }
            det.hits.push(RuleHit {
                id: format!("SHADOW-WRITE-{}", rule.name),
                ruleset: "decoy".into(),
                severity: Severity::High,
                score: 0,
                field: "path".into(),
                sample,
            });
            det.decoy_reply = Some(reply);
            det.decoy_delay_ms = c.policy.deception.timing.sample_delay_ms();
            shadow_write_absorbed = true;
        } else if req.method.eq_ignore_ascii_case("GET")
            && rule.allow_get_readback
            && let Some(store) = runtime.and_then(|r| r.shadow_writes)
            && let Some(reply) =
                store.readback_for_rule(Some(rule), rid, &actor_key, &req.path, now)
        {
            v.tags.insert("shadow_write");
            v.tags.insert("decoy");
            let det = v.details_mut();
            det.decoy_name = Some(format!("shadow-readback-{}", rule.name));
            if det.primary_field.is_none() {
                det.primary_field = Some("path".into());
                det.primary_sample = Some(truncate_utf8(&req.path, 256).into());
            }
            det.decoy_reply = Some(reply);
            det.decoy_delay_ms = c.policy.deception.timing.sample_delay_ms();
            shadow_write_absorbed = true;
        }
    }
    let th = &c.policy.waf.thresholds;
    let dec = if shadow_write_absorbed {
        DefenseAction::Decoy
    } else if let Some(da) = d_act {
        match da {
            DecA::Decoy | DecA::DecoyAndTaint => DefenseAction::Decoy,
            DecA::TarpitAndTaint => DefenseAction::Tarpit,
            DecA::HoneypotAndTaint => DefenseAction::Honeypot,
            DecA::Ban => DefenseAction::Block,
        }
    } else {
        // Trapped (not Banned) clean request stays Honeypot, never jumps to Block (BUG-5a).
        let sa = if v.taint_level == TL::Banned
            || (th.block > 0 && v.request_score > 0 && v.effective_score >= th.block)
        {
            DefenseAction::Block
        } else if v.was_trapped || (th.honeypot > 0 && v.effective_score >= th.honeypot) {
            if c.honeypot_backend_key.is_some() {
                DefenseAction::Honeypot
            } else if c.policy.deception.tarpit.enabled {
                DefenseAction::Tarpit
            } else {
                DefenseAction::Block
            }
        } else if th.forensic_mirror > 0 && v.effective_score >= th.forensic_mirror {
            DefenseAction::ForensicMirror
        } else if canary_obs {
            DefenseAction::Observe
        } else {
            DefenseAction::Allow
        };
        c_act.map_or(sa, |ca| sa.max(ca))
    };
    v.action = dec;
    v.effective_action = match mode {
        DefenseMode::Enforce => dec,
        DefenseMode::Observe if dec != DefenseAction::Allow => DefenseAction::Observe,
        _ => DefenseAction::Allow,
    };
    let write_t = mode == DefenseMode::Enforce
        && c.policy.taint.enabled
        && d_act != Some(DecA::Decoy)
        && (v.request_score > 0 || d_act.is_some() || canary_triggered || shadow_write_absorbed);
    if write_t {
        let ip = *ip_cache.get_or_insert_with(|| taint::parse_ip_fast(&req.remote_addr));
        let (disc, cookie_only) = if c.has_composite_taint_key {
            extract_taint_discriminator(c, req)
        } else {
            (0, false)
        };
        let ml = if (shadow_write_absorbed && d_act.is_none() && v.request_score == 0)
            || (canary_triggered && d_act.is_none() && dec != DefenseAction::Block)
        {
            TL::Trapped
        } else {
            match d_act {
                Some(DecA::Ban) => TL::Banned,
                Some(_) => TL::Trapped,
                None if dec == DefenseAction::Block => TL::Banned,
                None if dec == DefenseAction::Honeypot => TL::Trapped,
                None => TL::Suspicious,
            }
        };
        let rsn = if canary_triggered {
            "canary_tripwire".to_owned()
        } else {
            v.decoy_name
                .as_deref()
                .or_else(|| v.hits.first().map(|h| h.ruleset.as_str()))
                .unwrap_or("defense")
                .to_owned()
        };
        let rh = if scope == TS::Route {
            taint::route_hash(rid)
        } else {
            0
        };
        let t = &c.policy.taint;
        let add_pts = if canary_triggered && v.request_score == 0 {
            t.trap_score.max(15)
        } else {
            v.request_score
        };
        let ruleset_bits = v.tags.ruleset_bits();
        let u = if c.has_composite_taint_key {
            tt.record_composite_with_rulesets(
                ip,
                disc,
                cookie_only,
                rh,
                scope,
                add_pts,
                ml,
                t.trap_score,
                t.ban_score,
                c.taint_ttl,
                &rsn,
                ruleset_bits,
                t.multi_class_trap_threshold,
                now,
            )
        } else if let Some(ip_addr) = ip {
            tt.record_composite_with_rulesets(
                Some(ip_addr),
                0,
                false,
                rh,
                scope,
                add_pts,
                ml,
                t.trap_score,
                t.ban_score,
                c.taint_ttl,
                &rsn,
                ruleset_bits,
                t.multi_class_trap_threshold,
                now,
            )
        } else {
            taint::TaintUpdate::default()
        };
        if u.multi_class_escalated {
            v.tags.insert("multi_class");
            v.tags.insert("trapped");
        }
        (v.taint_level, v.taint_evicted) = (u.level, u.evicted);
        if u.should_emit_xdp_ban
            && t.xdp_ban.enabled
            && scope == TS::Gateway
            && !ip.is_some_and(|addr| c.is_no_xdp_ban_ip(addr))
        {
            v.should_emit_xdp_ban = true;
            v.details_mut().xdp_ban_reason = Some(format!("defense:{rsn}"));
        }
    }
    v.forensic_triggered = !v.hits.is_empty() || v.action != DefenseAction::Allow;
    v
}
