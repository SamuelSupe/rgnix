//! Redacted forensic event ring buffer, token-bucket limiter, and OTLP log record builder.

use super::{DefenseVerdict, deception::BackendObjectRef, waf::truncate_utf8};
use crate::script::RequestData;
use anyhow::{Result, ensure};
#[cfg(feature = "otlp")]
use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value::Value},
    logs::v1::{LogRecord, SeverityNumber},
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "otlp")]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    borrow::Cow,
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::Instant,
};

pub const DEFAULT_FORENSIC_RING_CAPACITY: usize = 512;

fn is_sensitive_header(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    const PATS: &[&str] = &[
        "auth",
        "cookie",
        "token",
        "secret",
        "api-key",
        "api_key",
        "apikey",
        "access_key",
        "access-key",
        "password",
        "passwd",
        "credential",
        "private-key",
        "private_key",
        "session",
        "jwt",
    ];
    PATS.iter().any(|p| l.contains(p))
}

fn is_sensitive_query_key_with_extra(raw_key: &str, extra_redact: &[String]) -> bool {
    if is_sensitive_header_with_extra(raw_key, extra_redact) {
        return true;
    }
    if !raw_key.as_bytes().iter().any(|&b| b == b'%' || b == b'+') {
        return false;
    }
    let d1 = url::form_urlencoded::parse(raw_key.as_bytes())
        .next()
        .map(|(k, _)| k)
        .unwrap_or_default();
    if is_sensitive_header_with_extra(d1.as_ref(), extra_redact) {
        return true;
    }
    if d1.contains('%') {
        let d2 = percent_encoding::percent_decode_str(d1.as_ref()).decode_utf8_lossy();
        if is_sensitive_header_with_extra(d2.as_ref(), extra_redact) {
            return true;
        }
    }
    false
}

fn redact_query_limited_with_extra(
    query: &str,
    capture_credentials: bool,
    limit: usize,
    extra_redact: &[String],
) -> String {
    if query.is_empty() || capture_credentials {
        return truncate_utf8(query, limit).into();
    }
    let mut out = String::with_capacity(query.len().min(limit));
    for seg in query.split('&') {
        if !out.is_empty() {
            if out.len() >= limit {
                break;
            }
            out.push('&');
        }
        if let Some((k, _)) = seg.split_once('=')
            && is_sensitive_query_key_with_extra(k, extra_redact)
        {
            let rem = limit.saturating_sub(out.len());
            let redacted = format!("{k}=[REDACTED]");
            out.push_str(truncate_utf8(&redacted, rem));
        } else {
            let rem = limit.saturating_sub(out.len());
            out.push_str(truncate_utf8(seg, rem));
        }
        if out.len() >= limit {
            break;
        }
    }
    out
}

fn redact_query_with_extra(
    query: &str,
    capture_credentials: bool,
    extra_redact: &[String],
) -> String {
    redact_query_limited_with_extra(query, capture_credentials, 1024, extra_redact)
}

fn is_sensitive_body_or_credential_field_with_extra(field: &str, extra_redact: &[String]) -> bool {
    if field == "cookie" || field.starts_with("cookie:") {
        return true;
    }
    if let Some(hdr) = field.strip_prefix("header:") {
        return is_sensitive_header_with_extra(hdr, extra_redact);
    }
    if let Some(arg) = field
        .strip_prefix("arg:")
        .or_else(|| field.strip_prefix("arg_name:"))
    {
        return is_sensitive_query_key_with_extra(arg, extra_redact);
    }
    matches!(
        field,
        "body" | "body:form" | "body:multipart" | "body:multipart_header"
    ) || field.starts_with("json:/")
        || field.starts_with("json_key:/")
        || field.starts_with("form:")
        || field.starts_with("form_name:")
        || field.starts_with("multipart:")
        || field.starts_with("multipart_name:")
}

fn scrub_sensitive_text_with_extra<'a>(input: &'a str, extra_redact: &[String]) -> Cow<'a, str> {
    static RE_JSON: OnceLock<regex::Regex> = OnceLock::new();
    static RE_KV: OnceLock<regex::Regex> = OnceLock::new();
    static RE_AUTH: OnceLock<regex::Regex> = OnceLock::new();
    static RE_XML: OnceLock<regex::Regex> = OnceLock::new();

    let re_json = RE_JSON.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)("(?:[^"\\]*(?:auth|cookie|token|secret|api[-_]?key|access[-_]?key|passw(?:or)?d|credential|private[-_]?key|session|jwt)[^"\\]*)"\s*:\s*)(?:"(?:\\.|[^"\\])*"|[^\s,}\]]+)"#,
        )
        .expect("valid json scrub regex")
    });
    let re_kv = RE_KV.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)\b([a-z0-9_.%-]*(?:auth|cookie|token|secret|api[-_]?key|access[-_]?key|passw(?:or)?d|credential|private[-_]?key|session|jwt)[a-z0-9_.%-]*)\s*([:=])\s*([^&\r\n;,}"']+)"#,
        )
        .expect("valid kv scrub regex")
    });
    let re_auth = RE_AUTH.get_or_init(|| {
        regex::Regex::new(
            r"(?i)\b(bearer|basic|digest|dpop|token|aws4-hmac-sha256)\s+[A-Za-z0-9._~+/=,:-]+",
        )
        .expect("valid auth scrub regex")
    });
    let re_xml = RE_XML.get_or_init(|| {
        regex::Regex::new(
            r"(?i)(<[a-z0-9_:-]*(?:auth|cookie|token|secret|api[-_]?key|access[-_]?key|passw(?:or)?d|credential|private[-_]?key|session|jwt)[a-z0-9_:-]*(?:\s+[^>]*)?>)([^<]+)(</[a-z0-9_:-]+>)",
        )
        .expect("valid xml scrub regex")
    });

    let s1 = re_json.replace_all(input, r#"${1}"[REDACTED]""#);
    let s2 = re_kv.replace_all(s1.as_ref(), "${1}${2}[REDACTED]");
    let s3 = re_auth.replace_all(s2.as_ref(), "${1} [REDACTED]");
    let s4 = re_xml.replace_all(s3.as_ref(), "${1}[REDACTED]${3}");
    let mut cur: Cow<'a, str> = if matches!(s4, Cow::Borrowed(_))
        && matches!(s3, Cow::Borrowed(_))
        && matches!(s2, Cow::Borrowed(_))
        && matches!(s1, Cow::Borrowed(_))
    {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(s4.into_owned())
    };
    if !extra_redact.is_empty() {
        let alts: Vec<String> = extra_redact
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(regex::escape)
            .collect();
        if !alts.is_empty() {
            let group = alts.join("|");
            if let Ok(re_ej) = regex::Regex::new(&format!(
                r#"(?i)("(?:[^"\\]*(?:{group})[^"\\]*)"\s*:\s*)(?:"(?:\\.|[^"\\])*"|[^\s,}}\]]+)"#
            )) && let Cow::Owned(next) = re_ej.replace_all(cur.as_ref(), r#"${1}"[REDACTED]""#)
            {
                cur = Cow::Owned(next);
            }
            if let Ok(re_ekv) = regex::Regex::new(&format!(
                r#"(?i)\b([a-z0-9_.%-]*(?:{group})[a-z0-9_.%-]*)\s*([:=])\s*([^&\r\n;,}}"']+)"#
            )) && let Cow::Owned(next) = re_ekv.replace_all(cur.as_ref(), "${1}${2}[REDACTED]")
            {
                cur = Cow::Owned(next);
            }
            if let Ok(re_exml) = regex::Regex::new(&format!(
                r"(?i)(<[a-z0-9_:-]*(?:{group})[a-z0-9_:-]*(?:\s+[^>]*)?>)([^<]+)(</[a-z0-9_:-]+>)"
            )) && let Cow::Owned(next) = re_exml.replace_all(cur.as_ref(), "${1}[REDACTED]${3}")
            {
                cur = Cow::Owned(next);
            }
        }
    }
    cur
}

pub(crate) fn redact_hit_sample_with_extra(
    field: &str,
    sample: &str,
    max_len: usize,
    extra_redact: &[String],
) -> String {
    if is_sensitive_body_or_credential_field_with_extra(field, extra_redact) {
        return "[REDACTED]".into();
    }
    if field == "query" {
        return redact_query_limited_with_extra(sample, false, max_len, extra_redact);
    }
    if field.starts_with("header:") {
        let scrubbed = if let Some((prefix, q)) = sample.split_once('?') {
            let rq = redact_query_limited_with_extra(q, false, max_len, extra_redact);
            Cow::Owned(format!("{prefix}?{rq}"))
        } else {
            Cow::Borrowed(sample)
        };
        let cleaned = scrub_sensitive_text_with_extra(scrubbed.as_ref(), extra_redact);
        return truncate_utf8(cleaned.as_ref(), max_len).into();
    }
    truncate_utf8(sample, max_len).into()
}

pub(crate) fn redact_sample_with_extra(
    field: Option<&str>,
    sample: Option<&str>,
    capture_credentials: bool,
    extra_redact: &[String],
) -> Option<String> {
    let s = sample?;
    if capture_credentials {
        return Some(truncate_utf8(s, 512).into());
    }
    match field {
        Some(f) => Some(redact_hit_sample_with_extra(f, s, 512, extra_redact)),
        None => {
            let cleaned = scrub_sensitive_text_with_extra(s, extra_redact);
            Some(truncate_utf8(cleaned.as_ref(), 512).into())
        }
    }
}

fn redact_json_value(val: &mut serde_json::Value, extra_redact: &[String], depth: usize) {
    if depth >= 32 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_header_with_extra(k, extra_redact) {
                    *v = serde_json::Value::String("[REDACTED]".into());
                } else {
                    redact_json_value(v, extra_redact, depth + 1);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items.iter_mut() {
                redact_json_value(item, extra_redact, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_ct_boundary(ct: &str) -> Option<String> {
    for seg in super::waf::split_header_params(ct).into_iter().skip(1) {
        if let Some((k, v)) = seg.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let b = v.trim().trim_matches('"');
            if !b.is_empty() && b.len() <= 70 {
                return Some(format!("--{b}"));
            }
        }
    }
    None
}

fn redact_multipart_preview(
    text: &str,
    boundary_marker: Option<&str>,
    extra_redact: &[String],
    max_bytes: usize,
) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    let mut in_headers = false;
    let mut redact_part = false;
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let is_boundary = match boundary_marker {
            Some(marker) => line.strip_prefix(marker).is_some_and(|rest| {
                let r = rest.trim_end_matches([' ', '\t']);
                r.is_empty() || r == "--"
            }),
            None => line.starts_with("--") && line.len() >= 4,
        };
        if is_boundary {
            in_headers = true;
            redact_part = false;
            if !out.is_empty() {
                out.push('\n');
            }
            let rem = max_bytes.saturating_sub(out.len());
            out.push_str(truncate_utf8(line, rem));
        } else if in_headers {
            if line.is_empty() {
                in_headers = false;
            } else if line.len() >= 20
                && line.as_bytes()[..20].eq_ignore_ascii_case(b"content-disposition:")
            {
                for seg in super::waf::split_header_params(line).into_iter().skip(1) {
                    if let Some((k, v)) = seg.trim().split_once('=')
                        && k.trim().eq_ignore_ascii_case("name")
                        && is_sensitive_header_with_extra(v.trim().trim_matches('"'), extra_redact)
                    {
                        redact_part = true;
                    }
                }
            }
            if !out.is_empty() {
                out.push('\n');
            }
            let rem = max_bytes.saturating_sub(out.len());
            let cleaned = scrub_sensitive_text_with_extra(line, extra_redact);
            out.push_str(truncate_utf8(cleaned.as_ref(), rem));
        } else {
            if !out.is_empty() {
                out.push('\n');
            }
            let rem = max_bytes.saturating_sub(out.len());
            if redact_part {
                out.push_str(truncate_utf8("[REDACTED]", rem));
            } else {
                let cleaned = scrub_sensitive_text_with_extra(line, extra_redact);
                out.push_str(truncate_utf8(cleaned.as_ref(), rem));
            }
        }
        if out.len() >= max_bytes {
            break;
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicEvent {
    pub timestamp: String,
    pub route: String,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    pub mode: String,
    pub action: String,
    pub effective_action: String,
    pub score: u32,
    pub request_score: u32,
    pub taint_scope: String,
    pub taint_level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_preview: Option<String>,
}

/// Bounded in-memory ring buffer storing recent redacted forensic events for instant CLI/MCP/Admin inspection.
pub struct ForensicRing {
    capacity: usize,
    events: Mutex<VecDeque<ForensicEvent>>,
}
impl Default for ForensicRing {
    fn default() -> Self {
        Self::new(DEFAULT_FORENSIC_RING_CAPACITY)
    }
}
impl ForensicRing {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(16, 65_536);
        Self {
            capacity: cap,
            events: Mutex::new(VecDeque::with_capacity(cap.min(256))),
        }
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn push(&self, event: ForensicEvent) {
        let mut g = self.events.lock().unwrap_or_else(|e| e.into_inner());
        while g.len() >= self.capacity {
            g.pop_front();
        }
        g.push_back(event);
    }
    pub fn query(
        &self,
        limit: usize,
        route: Option<&str>,
        action: Option<&str>,
        ip: Option<&str>,
    ) -> Vec<ForensicEvent> {
        let cap = limit.clamp(1, self.capacity);
        let ip_filter_net: Option<ipnet::IpNet> = ip.and_then(|raw| {
            let trimmed = raw.trim();
            trimmed
                .parse::<ipnet::IpNet>()
                .map(crate::identity::canonical_net)
                .ok()
                .or_else(|| {
                    trimmed
                        .parse::<std::net::IpAddr>()
                        .ok()
                        .map(|a| ipnet::IpNet::from(crate::identity::canonical_ip(a)))
                })
        });
        let g = self.events.lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .rev()
            .filter(|e| route.is_none_or(|r| e.route == r))
            .filter(|e| action.is_none_or(|a| e.action == a || e.effective_action == a))
            .filter(|e| match (ip, ip_filter_net) {
                (None, _) => true,
                (Some(_), Some(net)) => e
                    .client_ip
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(crate::identity::canonical_ip)
                    .is_some_and(|ev_ip| net.contains(&ev_ip)),
                (Some(raw), None) => e.client_ip == raw,
            })
            .take(cap)
            .cloned()
            .collect()
    }
    pub fn len(&self) -> usize {
        self.events.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn is_sensitive_header_with_extra(name: &str, extra: &[String]) -> bool {
    if is_sensitive_header(name) {
        return true;
    }
    if extra.is_empty() {
        return false;
    }
    let l = name.to_ascii_lowercase();
    extra
        .iter()
        .any(|pat| !pat.is_empty() && l.contains(&pat.to_ascii_lowercase()))
}

fn format_headers_redacted(
    req: &RequestData,
    capture_credentials: bool,
    extra_redact: &[String],
) -> Option<String> {
    let mut out = String::new();
    for (n, val) in req.headers.iter() {
        let red = !capture_credentials && is_sensitive_header_with_extra(n, extra_redact);
        let r = if red { "[REDACTED]" } else { val };
        if out.len() + n.len() + r.len() + 4 > 4096 {
            break;
        }
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(n);
        out.push_str(": ");
        out.push_str(r);
    }
    (!out.is_empty()).then_some(out)
}

fn body_preview(
    req: &RequestData,
    max_bytes: usize,
    capture_credentials: bool,
    extra_redact: &[String],
) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let b = req.body.as_ref().filter(|b| !b.bytes.is_empty())?;
    if capture_credentials {
        let raw = String::from_utf8_lossy(&b.bytes[..b.bytes.len().min(max_bytes)]);
        return Some(truncate_utf8(raw.as_ref(), max_bytes).into());
    }
    let ct_raw = req
        .headers
        .get("content-type")
        .unwrap_or("")
        .trim_ascii_start();
    let ct = ct_raw.to_ascii_lowercase();
    let cap = b.bytes.len().min(crate::body::max_inspect_bytes());
    let slice = &b.bytes[..cap];
    if ct.starts_with("application/x-www-form-urlencoded") {
        let s = String::from_utf8_lossy(slice);
        return Some(redact_query_limited_with_extra(
            s.as_ref(),
            false,
            max_bytes,
            extra_redact,
        ));
    }
    if (ct.starts_with("application/json")
        || ct.contains("+json")
        || matches!(slice.trim_ascii_start().first(), Some(b'{' | b'[')))
        && let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(slice)
    {
        redact_json_value(&mut val, extra_redact, 0);
        if let Ok(ser) = serde_json::to_string(&val) {
            return Some(truncate_utf8(&ser, max_bytes).into());
        }
    }
    if ct.starts_with("multipart/form-data") {
        let s = String::from_utf8_lossy(slice);
        let boundary = extract_ct_boundary(ct_raw);
        return Some(redact_multipart_preview(
            s.as_ref(),
            boundary.as_deref(),
            extra_redact,
            max_bytes,
        ));
    }
    let s = String::from_utf8_lossy(&slice[..slice.len().min(max_bytes.saturating_mul(2))]);
    let scrubbed = scrub_sensitive_text_with_extra(s.as_ref(), extra_redact);
    Some(truncate_utf8(scrubbed.as_ref(), max_bytes).into())
}

pub fn build_forensic_event(
    route_id: &str,
    req: &RequestData,
    v: &DefenseVerdict,
    pol: &ForensicPolicy,
) -> ForensicEvent {
    let secs = crate::controls::now_unix_secs();
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let headers = pol
        .capture_headers
        .then(|| format_headers_redacted(req, v.capture_credentials, &pol.extra_redact_headers))
        .flatten();
    let body_preview = body_preview(
        req,
        pol.max_body_preview_bytes,
        v.capture_credentials,
        &pol.extra_redact_headers,
    );
    let sample = redact_sample_with_extra(
        v.primary_field.as_deref(),
        v.primary_sample.as_deref(),
        v.capture_credentials,
        &pol.extra_redact_headers,
    );
    ForensicEvent {
        timestamp,
        route: route_id.into(),
        client_ip: req.remote_addr.clone(),
        method: req.method.clone(),
        host: req.host.clone(),
        path: truncate_utf8(&req.path, 2048).into(),
        query: redact_query_with_extra(
            &req.query,
            v.capture_credentials,
            &pol.extra_redact_headers,
        ),
        mode: v.mode.as_str().into(),
        action: v.action.as_str().into(),
        effective_action: v.effective_action.as_str().into(),
        score: v.effective_score,
        request_score: v.request_score,
        taint_scope: v.taint_scope.as_str().into(),
        taint_level: v.taint_level.as_str().into(),
        rules: v.hits.iter().map(|h| h.id.clone()).collect(),
        tags: v
            .tags_csv()
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        decoy: v.decoy_name.clone(),
        matched_field: v
            .primary_field
            .as_deref()
            .map(|s| truncate_utf8(s, 256).into()),
        sample,
        headers,
        body_preview,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ForensicPolicy {
    pub otlp_enabled: bool,
    pub max_events_per_second: u32,
    pub max_body_preview_bytes: usize,
    pub capture_headers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirror_backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mirror_backend_ref: Option<BackendObjectRef>,
    /// Additional header name substrings to redact in captured forensic events (e.g. `x-ssn`, `x-card-`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_redact_headers: Vec<String>,
}
impl Default for ForensicPolicy {
    fn default() -> Self {
        Self {
            otlp_enabled: true,
            max_events_per_second: 100,
            max_body_preview_bytes: 0,
            capture_headers: true,
            mirror_backend: None,
            mirror_backend_ref: None,
            extra_redact_headers: Vec::new(),
        }
    }
}
impl ForensicPolicy {
    pub fn validate(&self) -> Result<()> {
        let mb = self.mirror_backend.as_deref();
        let mb_ok =
            mb.is_none_or(|b| !b.is_empty() && b.len() <= 256 && !b.chars().any(char::is_control));
        ensure!(
            (1..=10_000).contains(&self.max_events_per_second)
                && self.max_body_preview_bytes <= 8192
                && mb_ok
                && self.extra_redact_headers.len() <= 64
                && self.extra_redact_headers.iter().all(|h| {
                    let t = h.trim();
                    !t.is_empty() && t.len() <= 128 && t.bytes().all(|b| b.is_ascii_graphic())
                }),
            "invalid forensic policy"
        );
        if let Some(r) = &self.mirror_backend_ref {
            r.validate()?;
        }
        Ok(())
    }
}

pub struct ForensicLimiter(Mutex<(Instant, f64)>);
impl Default for ForensicLimiter {
    fn default() -> Self {
        Self::new(100)
    }
}
impl ForensicLimiter {
    pub fn new(max_eps: u32) -> Self {
        Self(Mutex::new((Instant::now(), f64::from(max_eps.max(1)))))
    }
    pub fn allow(&self, max_eps: u32) -> bool {
        let (rate, now) = (f64::from(max_eps.max(1)), Instant::now());
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = (g.1 + now.duration_since(g.0).as_secs_f64() * rate).min(rate * 2.0);
        g.0 = now;
        if g.1 >= 1.0 {
            g.1 -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(feature = "otlp")]
pub fn build_forensic_log(
    route_id: &str,
    req: &RequestData,
    v: &DefenseVerdict,
    pol: &ForensicPolicy,
    trace: Option<&crate::otlp::trace::Trace>,
) -> LogRecord {
    let kv = |k: &str, val: Value| KeyValue {
        key: k.into(),
        value: Some(AnyValue { value: Some(val) }),
        ..Default::default()
    };
    let kvs = |k: &str, s: &str| kv(k, Value::StringValue(s.into()));
    let (rules, tags) = (v.rule_ids_csv(), v.tags_csv());
    let base = [
        ("rgnix.event", "rgnix.defense.hit"),
        ("rgnix.route.id", route_id),
        ("client.address", &req.remote_addr),
        ("http.request.method", &req.method),
        ("server.address", &req.host),
        ("url.path", truncate_utf8(&req.path, 2048)),
        ("rgnix.defense.mode", v.mode.as_str()),
        ("rgnix.defense.action", v.action.as_str()),
        (
            "rgnix.defense.effective_action",
            v.effective_action.as_str(),
        ),
        ("rgnix.defense.taint_scope", v.taint_scope.as_str()),
        ("rgnix.defense.taint_level", v.taint_level.as_str()),
        ("rgnix.defense.rules", &rules),
        ("rgnix.defense.tags", &tags),
    ];
    let mut attrs: Vec<_> = base.into_iter().map(|(k, s)| kvs(k, s)).collect();
    attrs.push(kv(
        "rgnix.defense.score",
        Value::IntValue(i64::from(v.effective_score)),
    ));
    attrs.push(kv(
        "rgnix.defense.request_score",
        Value::IntValue(i64::from(v.request_score)),
    ));
    let redacted_query = (!req.query.is_empty()).then(|| {
        redact_query_with_extra(&req.query, v.capture_credentials, &pol.extra_redact_headers)
    });
    let redacted_sample = redact_sample_with_extra(
        v.primary_field.as_deref(),
        v.primary_sample.as_deref(),
        v.capture_credentials,
        &pol.extra_redact_headers,
    );
    let opt_s = [
        ("url.query", redacted_query.as_deref()),
        (
            "rgnix.defense.matched_field",
            v.primary_field.as_deref().map(|s| truncate_utf8(s, 256)),
        ),
        ("rgnix.defense.sample", redacted_sample.as_deref()),
        ("rgnix.defense.decoy", v.decoy_name.as_deref()),
    ];
    for (k, val) in opt_s {
        if let Some(s) = val {
            attrs.push(kvs(k, s));
        }
    }
    if pol.capture_headers
        && let Some(out) =
            format_headers_redacted(req, v.capture_credentials, &pol.extra_redact_headers)
    {
        attrs.push(kvs("rgnix.defense.headers", &out));
    }
    if let Some(preview) = body_preview(
        req,
        pol.max_body_preview_bytes,
        v.capture_credentials,
        &pol.extra_redact_headers,
    ) {
        attrs.push(kvs("rgnix.defense.body_preview", &preview));
    }
    let err = v.effective_action.is_intervening();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(u64::MAX as u128) as u64;
    LogRecord {
        time_unix_nano: now,
        observed_time_unix_nano: now,
        severity_number: (if err {
            SeverityNumber::Error
        } else {
            SeverityNumber::Warn
        }) as i32,
        severity_text: (if err { "ERROR" } else { "WARN" }).into(),
        body: Some(AnyValue {
            value: Some(Value::StringValue("Defense hit".into())),
        }),
        attributes: attrs,
        trace_id: trace.map_or_else(Vec::new, |t| t.trace_id.to_vec()),
        span_id: trace.map_or_else(Vec::new, |t| t.span_id.to_vec()),
        flags: trace.map_or(0, |t| u32::from(t.sampled)),
        ..Default::default()
    }
}
