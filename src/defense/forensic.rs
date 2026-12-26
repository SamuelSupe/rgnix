//! Redacted forensic event ring buffer, token-bucket limiter, and OTLP log record builder.

use super::{DefenseVerdict, deception::BackendObjectRef, waf::truncate_utf8};
use crate::script::RequestData;
use anyhow::{Result, ensure};
use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, KeyValue, any_value::Value},
    logs::v1::{LogRecord, SeverityNumber},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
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

fn redact_query(query: &str, capture_credentials: bool) -> String {
    if query.is_empty() || capture_credentials {
        return truncate_utf8(query, 1024).into();
    }
    let mut out = String::with_capacity(query.len().min(1024));
    for seg in query.split('&') {
        if !out.is_empty() {
            if out.len() >= 1024 {
                break;
            }
            out.push('&');
        }
        if let Some((k, _)) = seg.split_once('=')
            && is_sensitive_header(k)
        {
            let rem = 1024usize.saturating_sub(out.len());
            let redacted = format!("{k}=[REDACTED]");
            out.push_str(truncate_utf8(&redacted, rem));
        } else {
            let rem = 1024usize.saturating_sub(out.len());
            out.push_str(truncate_utf8(seg, rem));
        }
        if out.len() >= 1024 {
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
        let cap = capacity.clamp(16, 4096);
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
        let g = self.events.lock().unwrap_or_else(|e| e.into_inner());
        g.iter()
            .rev()
            .filter(|e| route.is_none_or(|r| e.route == r))
            .filter(|e| action.is_none_or(|a| e.action == a || e.effective_action == a))
            .filter(|e| ip.is_none_or(|x| e.client_ip == x))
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

fn format_headers_redacted(req: &RequestData, capture_credentials: bool) -> Option<String> {
    let mut out = String::new();
    for (n, val) in req.headers.iter() {
        let red = !capture_credentials && is_sensitive_header(n);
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

fn body_preview(req: &RequestData, max_bytes: usize) -> Option<String> {
    (max_bytes > 0)
        .then(|| req.body.as_ref().filter(|b| !b.bytes.is_empty()))
        .flatten()
        .map(|b| String::from_utf8_lossy(&b.bytes[..b.bytes.len().min(max_bytes)]).into_owned())
}

pub fn build_forensic_event(
    route_id: &str,
    req: &RequestData,
    v: &DefenseVerdict,
    pol: &ForensicPolicy,
) -> ForensicEvent {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp(secs as i64, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let headers = pol
        .capture_headers
        .then(|| format_headers_redacted(req, v.capture_credentials))
        .flatten();
    let body_preview = body_preview(req, pol.max_body_preview_bytes);
    ForensicEvent {
        timestamp,
        route: route_id.into(),
        client_ip: req.remote_addr.clone(),
        method: req.method.clone(),
        host: req.host.clone(),
        path: truncate_utf8(&req.path, 2048).into(),
        query: redact_query(&req.query, v.capture_credentials),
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
        sample: v
            .primary_sample
            .as_deref()
            .map(|s| truncate_utf8(s, 512).into()),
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
}
impl Default for ForensicPolicy {
    fn default() -> Self {
        Self {
            otlp_enabled: true,
            max_events_per_second: 100,
            max_body_preview_bytes: 2048,
            capture_headers: true,
            mirror_backend: None,
            mirror_backend_ref: None,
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
                && mb_ok,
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
    let redacted_query =
        (!req.query.is_empty()).then(|| redact_query(&req.query, v.capture_credentials));
    let opt_s = [
        ("url.query", redacted_query.as_deref()),
        (
            "rgnix.defense.matched_field",
            v.primary_field.as_deref().map(|s| truncate_utf8(s, 256)),
        ),
        (
            "rgnix.defense.sample",
            v.primary_sample.as_deref().map(|s| truncate_utf8(s, 512)),
        ),
        ("rgnix.defense.decoy", v.decoy_name.as_deref()),
    ];
    for (k, val) in opt_s {
        if let Some(s) = val {
            attrs.push(kvs(k, s));
        }
    }
    if pol.capture_headers
        && let Some(out) = format_headers_redacted(req, v.capture_credentials)
    {
        attrs.push(kvs("rgnix.defense.headers", &out));
    }
    if let Some(preview) = body_preview(req, pol.max_body_preview_bytes) {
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
