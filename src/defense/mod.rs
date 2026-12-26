//! Unified L1 Fast-Path WAF + Active Honeypot Defense Engine (`src/defense/`).

pub mod cli;
pub mod deception;
pub mod gossip;
pub mod taint;
pub mod waf;
pub use waf as rules;

use crate::{body::Inspection, script::RequestData};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    ops::Deref,
    sync::Arc,
    time::{Duration, Instant},
};
use waf::{BuiltinEngine, CleanMode, FieldKind, RulesetMask, Severity, truncate_utf8};

pub const DEFENSE_HEADER_PREFIX: &str = "x-rgnix-defense-";
pub const DEFENSE_PROTECTED_HEADERS: &[&str] = &[
    "x-rgnix-defense-action",
    "x-rgnix-defense-score",
    "x-rgnix-defense-tags",
    "x-rgnix-defense-trapped",
    "x-rgnix-defense-mirror",
];

pub fn merge_body_inspection(a: Inspection, b: Inspection) -> Inspection {
    match (a, b) {
        (Inspection::Off, x) | (x, Inspection::Off) => x,
        (Inspection::Prefix(x), Inspection::Prefix(y)) => Inspection::Prefix(x.max(y)),
        // A full limit rejects larger requests, even if another consumer wants more bytes.
        (Inspection::Full(x), Inspection::Full(y)) => Inspection::Full(x.min(y)),
        (Inspection::Full(x), _) | (_, Inspection::Full(x)) => Inspection::Full(x),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefenseMode {
    #[default]
    Off = 0,
    Observe = 1,
    Enforce = 2,
}
impl DefenseMode {
    pub const fn as_str(self) -> &'static str {
        ["off", "observe", "enforce"][self as usize]
    }
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "observe" => Ok(Self::Observe),
            "enforce" => Ok(Self::Enforce),
            other => anyhow::bail!("invalid defense mode {other:?}"),
        }
    }
}

/// Severity lattice: `Allow < Observe < ForensicMirror < Decoy < Tarpit < Honeypot < Block`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseAction {
    #[default]
    Allow = 0,
    Observe = 1,
    ForensicMirror = 2,
    Decoy = 3,
    Tarpit = 4,
    Honeypot = 5,
    Block = 6,
}
impl DefenseAction {
    pub const fn as_str(self) -> &'static str {
        [
            "allow",
            "observe",
            "forensic_mirror",
            "decoy",
            "tarpit",
            "honeypot",
            "block",
        ][self as usize]
    }
    pub const fn is_intervening(self) -> bool {
        (self as u8) >= (Self::Decoy as u8)
    }
}

/// Zero-allocation 16-bit tag bitmask for verdicts & L2 RGL `sec.has_tag(...)`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct TagMask(u16);
const TAG_NAMES: &[&str] = &[
    "sqli",
    "xss",
    "path-traversal",
    "rce",
    "ssrf",
    "java-rce",
    "xxe-ssti",
    "scanner",
    "custom",
    "decoy",
    "trapped",
    "double_encoding",
    "hpp_overflow",
    "canary",
    "json_depth_overflow",
    "upload",
];
impl TagMask {
    #[inline]
    fn bit(tag: &str) -> Option<u16> {
        TAG_NAMES.iter().position(|&t| t == tag).map(|i| 1u16 << i)
    }
    #[inline]
    pub fn set_idx(&mut self, i: usize) {
        self.0 |= 1u16 << i;
    }
    #[inline]
    pub fn insert(&mut self, tag: &str) {
        if let Some(b) = Self::bit(tag) {
            self.0 |= b;
        }
    }
    #[inline]
    pub fn contains(&self, tag: &str) -> bool {
        Self::bit(tag).is_some_and(|b| (self.0 & b) != 0)
    }
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }
    fn iter(&self) -> impl Iterator<Item = &'static str> {
        let bits = self.0;
        TAG_NAMES
            .iter()
            .enumerate()
            .filter_map(move |(i, &n)| ((bits & (1 << i)) != 0).then_some(n))
    }
    pub fn to_vec(&self) -> Vec<&'static str> {
        self.iter().collect()
    }
    pub fn csv(&self) -> String {
        if self.0 == 0 {
            String::new()
        } else {
            self.iter().collect::<Vec<_>>().join(",")
        }
    }
}
impl std::fmt::Debug for TagMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

pub mod forensic {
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
            let mb_ok = mb.is_none_or(|b| {
                !b.is_empty() && b.len() <= 256 && !b.chars().any(char::is_control)
            });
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct XdpBanPolicy {
    pub enabled: bool,
    pub ttl: String,
}
impl Default for XdpBanPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl: "15m".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseFeedbackPolicy {
    pub enabled: bool,
    pub window_secs: u64,
    pub not_found_threshold: u32,
    pub auth_fail_threshold: u32,
    pub taint_points: u32,
}
impl Default for ResponseFeedbackPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            window_secs: 60,
            not_found_threshold: 20,
            auth_fail_threshold: 10,
            taint_points: 5,
        }
    }
}
impl ResponseFeedbackPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (5..=3600).contains(&self.window_secs)
                && (1..=100).contains(&self.taint_points)
                && self.not_found_threshold <= 10_000
                && self.auth_fail_threshold <= 10_000,
            "invalid taint.responseFeedback configuration"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TaintPolicy {
    pub enabled: bool,
    pub scope: taint::TaintScope,
    pub inherit_gateway_taint: bool,
    pub key_mode: taint::TaintKeyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_cookie: Option<String>,
    pub ttl: String,
    pub trap_score: u32,
    pub ban_score: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub no_xdp_ban_cidrs: Vec<String>,
    pub xdp_ban: XdpBanPolicy,
    pub response_feedback: ResponseFeedbackPolicy,
}
impl Default for TaintPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: taint::TaintScope::Gateway,
            inherit_gateway_taint: false,
            key_mode: taint::TaintKeyMode::Ip,
            key_header: None,
            key_cookie: None,
            ttl: "30m".into(),
            trap_score: 10,
            ban_score: 25,
            no_xdp_ban_cidrs: vec![],
            xdp_ban: Default::default(),
            response_feedback: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct WafBodyInspect {
    pub mode: String,
    pub max_bytes: usize,
    pub skip_content_types: Vec<String>,
}
impl Default for WafBodyInspect {
    fn default() -> Self {
        let skip = [
            "image/",
            "video/",
            "audio/",
            "application/octet-stream",
            "application/grpc",
        ];
        Self {
            mode: "prefix".into(),
            max_bytes: 65_536,
            skip_content_types: skip.into_iter().map(str::to_owned).collect(),
        }
    }
}
impl WafBodyInspect {
    pub fn mode_rank(&self) -> Result<u8> {
        match self.mode.to_ascii_lowercase().as_str() {
            "off" => Ok(0),
            "prefix" => Ok(1),
            "full" => Ok(2),
            o => anyhow::bail!("invalid bodyInspect.mode {o:?}"),
        }
    }
    pub fn to_inspection(&self) -> Result<Inspection> {
        let r = self.mode_rank()?;
        if r == 0 {
            return Ok(Inspection::Off);
        }
        ensure!(
            (1..=crate::body::MAX_INSPECT_BYTES).contains(&self.max_bytes),
            "bodyInspect.maxBytes out of range"
        );
        Ok(if r == 1 {
            Inspection::Prefix(self.max_bytes)
        } else {
            Inspection::Full(self.max_bytes)
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct AnomalyThresholds {
    pub forensic_mirror: u32,
    pub honeypot: u32,
    pub block: u32,
}
impl Default for AnomalyThresholds {
    fn default() -> Self {
        Self {
            forensic_mirror: 5,
            honeypot: 10,
            block: 20,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct WafPolicy {
    pub paranoia_level: u8,
    pub body_inspect: WafBodyInspect,
    pub rulesets: Vec<String>,
    /// Optional per-ruleset mode overrides (e.g. `{"sqli": "observe"}`) for canary rollout without downgrading the policy.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ruleset_modes: BTreeMap<String, DefenseMode>,
    pub extra_headers: Vec<String>,
    /// Optional custom denylist of dangerous multipart upload extensions (lowercase, without leading `.`).
    /// When omitted (`None`), uses `waf::DEFAULT_DANGEROUS_UPLOAD_EXTS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dangerous_upload_exts: Option<Vec<String>>,
    pub custom_rules: Vec<waf::CustomRuleSpec>,
    pub exclusions: Vec<waf::ExclusionSpec>,
    pub thresholds: AnomalyThresholds,
}
impl Default for WafPolicy {
    fn default() -> Self {
        Self {
            paranoia_level: 1,
            body_inspect: Default::default(),
            rulesets: vec![],
            ruleset_modes: BTreeMap::new(),
            extra_headers: vec![],
            dangerous_upload_exts: None,
            custom_rules: vec![],
            exclusions: vec![],
            thresholds: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DefensePolicy {
    pub mode: DefenseMode,
    pub locked: bool,
    pub allow_route_exclusions: bool,
    pub allow_route_taint_isolation: bool,
    pub bypass_cidrs: Vec<String>,
    pub taint: TaintPolicy,
    pub waf: WafPolicy,
    pub deception: deception::DeceptionPolicy,
    pub forensic: forensic::ForensicPolicy,
}
impl Default for DefensePolicy {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Off,
            locked: false,
            allow_route_exclusions: true,
            allow_route_taint_isolation: true,
            bypass_cidrs: vec![],
            taint: Default::default(),
            waf: Default::default(),
            deception: Default::default(),
            forensic: Default::default(),
        }
    }
}

fn lock_u32(name: &str, gw: u32, rt: u32, def: u32) -> Result<u32> {
    if gw == 0 {
        return Ok(rt);
    }
    ensure!(
        rt > 0 && (rt <= gw || rt == def),
        "PolicyLocked: route {name} ({rt}) weakens locked Gateway ({gw})"
    );
    Ok(gw.min(rt))
}

fn merge_keyed<T: Clone + PartialEq>(
    locked: bool,
    lbl: &str,
    gw: &[T],
    rt: &[T],
    key: impl Fn(&T) -> &str,
) -> Result<Vec<T>> {
    let mut map: BTreeMap<String, T> = gw.iter().map(|x| (key(x).to_owned(), x.clone())).collect();
    for x in rt {
        let k = key(x);
        ensure!(
            !locked || !map.get(k).is_some_and(|g| g != x),
            "PolicyLocked: cannot overwrite locked {lbl} {k:?}"
        );
        map.insert(k.to_owned(), x.clone());
    }
    Ok(map.into_values().collect())
}

fn validate_cidr_list(cidrs: &[String], label: &str) -> Result<()> {
    ensure!(cidrs.len() <= 64, "{label} max 64");
    for raw in cidrs {
        let net: IpNet = raw
            .parse()
            .with_context(|| format!("invalid {label} {raw:?}"))?;
        ensure!(net.prefix_len() > 0, "catch-all {label} {raw:?}");
    }
    Ok(())
}

fn extend_unique_strings(dst: &mut Vec<String>, extra: &[String], case_insensitive: bool) {
    for item in extra {
        let exists = dst.iter().any(|x| {
            if case_insensitive {
                x.eq_ignore_ascii_case(item)
            } else {
                x == item
            }
        });
        if !exists {
            dst.push(item.clone());
        }
    }
}

fn union_sorted_strings(a: &[String], b: &[String]) -> Vec<String> {
    a.iter()
        .chain(b)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn check_locked_backend(
    gw_name: &Option<String>,
    gw_ref: &Option<deception::BackendObjectRef>,
    rt_name: &Option<String>,
    rt_ref: &Option<deception::BackendObjectRef>,
    label: &str,
) -> Result<()> {
    if gw_name.is_some() || gw_ref.is_some() {
        let rt_has = rt_name.is_some() || rt_ref.is_some();
        let same = rt_name == gw_name && rt_ref == gw_ref;
        ensure!(
            !rt_has || same,
            "PolicyLocked: route cannot override locked {label}"
        );
    }
    Ok(())
}

impl DefensePolicy {
    pub fn digest(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }

    pub fn validate(&self) -> Result<()> {
        let (t, w) = (&self.taint, &self.waf);
        validate_cidr_list(&self.bypass_cidrs, "bypassCidrs")?;
        validate_cidr_list(&t.no_xdp_ban_cidrs, "taint.noXdpBanCidrs")?;
        match t.key_mode {
            taint::TaintKeyMode::Ip | taint::TaintKeyMode::IpUa => {}
            taint::TaintKeyMode::IpHeader => {
                let h = t
                    .key_header
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .context("taint.keyHeader required when keyMode=ip_header")?;
                http::header::HeaderName::from_bytes(h.as_bytes())?;
            }
            taint::TaintKeyMode::Cookie => {
                let ck = t
                    .key_cookie
                    .as_deref()
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() <= 64
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    })
                    .context("valid taint.keyCookie required when keyMode=cookie")?;
                let _ = ck;
            }
        }
        t.response_feedback.validate()?;
        let max_ttl = taint::MAX_TAINT_TTL;
        for (s, lbl) in [(&t.ttl, "taint.ttl"), (&t.xdp_ban.ttl, "taint.xdpBan.ttl")] {
            let d = crate::config::duration(s).with_context(|| format!("invalid {lbl} {s:?}"))?;
            ensure!(
                (Duration::from_secs(1)..=max_ttl).contains(&d),
                "{lbl} out of range"
            );
        }
        // Fail-closed: XDP bans are host-wide, never route-isolated (BUG-5b).
        ensure!(
            !(t.scope == taint::TaintScope::Route && t.xdp_ban.enabled),
            "taint.xdpBan invalid with route scope"
        );
        ensure!(
            t.ban_score == 0 || t.trap_score == 0 || t.ban_score >= t.trap_score,
            "banScore < trapScore"
        );
        ensure!(
            matches!(w.paranoia_level, 1 | 2),
            "paranoiaLevel must be 1 or 2"
        );
        w.body_inspect.to_inspection()?;
        RulesetMask::from_names(&w.rulesets)?;
        for rs in w.ruleset_modes.keys() {
            ensure!(
                waf::ruleset_index(rs).is_some(),
                "unknown ruleset in rulesetModes {rs:?}"
            );
        }
        let ok_len = w.extra_headers.len() <= 16
            && w.custom_rules.len() <= waf::MAX_CUSTOM_RULES
            && w.exclusions.len() <= waf::MAX_EXCLUSIONS;
        ensure!(ok_len, "waf list limit exceeded");
        for h in &w.extra_headers {
            http::header::HeaderName::from_bytes(h.as_bytes())?;
        }
        if let Some(exts) = &w.dangerous_upload_exts {
            ensure!(exts.len() <= 64, "waf.dangerousUploadExts max 64");
            for raw_ext in exts {
                let norm = raw_ext.trim().trim_start_matches('.');
                ensure!(
                    !norm.is_empty()
                        && norm.len() <= 32
                        && norm
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                    "invalid waf.dangerousUploadExts entry {raw_ext:?}"
                );
            }
        }
        let mut ids = BTreeSet::new();
        for r in &w.custom_rules {
            r.validate()?;
            ensure!(ids.insert(r.id.as_str()), "duplicate rule {:?}", r.id);
        }
        for ex in &w.exclusions {
            ex.validate()?;
        }
        self.deception.validate()?;
        self.forensic.validate()
    }

    /// Merges Gateway baseline with Route override, enforcing all 10 lock invariants when `gw.locked` (BUG-2).
    pub fn merge_gateway_and_route(gw: &Self, rt: &Self) -> Result<Self> {
        gw.validate().context("validate gateway SecurityPolicy")?;
        rt.validate().context("validate route SecurityPolicy")?;
        let mut m = rt.clone();
        m.locked = gw.locked;
        m.allow_route_exclusions = gw.allow_route_exclusions;
        m.allow_route_taint_isolation = gw.allow_route_taint_isolation;
        if gw.locked {
            let (gt, rtt, gww, rtw) = (&gw.taint, &rt.taint, &gw.waf, &rt.waf);
            let lock = |ok: bool, msg: &str| {
                ensure!(ok, "PolicyLocked: {msg}");
                Ok(())
            };
            lock(rt.mode >= gw.mode, "route mode downgrades locked Gateway")?;
            lock(
                gw.allow_route_exclusions || rtw.exclusions.is_empty(),
                "route exclusions disallowed",
            )?;
            let iso_ok = gw.allow_route_taint_isolation
                || rtt.scope != taint::TaintScope::Route
                || gt.scope != taint::TaintScope::Gateway;
            lock(iso_ok, "route taint isolation disallowed")?;
            lock(rtt.enabled || !gt.enabled, "route cannot disable taint")?;
            lock(
                rt.bypass_cidrs.iter().all(|c| gw.bypass_cidrs.contains(c)),
                "route cannot add bypassCidr",
            )?;
            m.bypass_cidrs = gw.bypass_cidrs.clone();
            lock(
                rtt.no_xdp_ban_cidrs
                    .iter()
                    .all(|c| gt.no_xdp_ban_cidrs.contains(c)),
                "route cannot add taint.noXdpBanCidr",
            )?;
            m.taint.no_xdp_ban_cidrs = gt.no_xdp_ban_cidrs.clone();
            if gt.response_feedback.enabled {
                lock(
                    rtt.response_feedback.enabled || rtt.response_feedback == Default::default(),
                    "route cannot disable locked taint.responseFeedback",
                )?;
                if !rtt.response_feedback.enabled {
                    m.taint.response_feedback = gt.response_feedback.clone();
                } else {
                    if rtt.response_feedback.window_secs < gt.response_feedback.window_secs {
                        lock(
                            rtt.response_feedback.window_secs == 60,
                            "route cannot shrink locked taint.responseFeedback.windowSecs",
                        )?;
                        m.taint.response_feedback.window_secs = gt.response_feedback.window_secs;
                    }
                    m.taint.response_feedback.not_found_threshold = lock_u32(
                        "taint.responseFeedback.notFoundThreshold",
                        gt.response_feedback.not_found_threshold,
                        rtt.response_feedback.not_found_threshold,
                        20,
                    )?;
                    m.taint.response_feedback.auth_fail_threshold = lock_u32(
                        "taint.responseFeedback.authFailThreshold",
                        gt.response_feedback.auth_fail_threshold,
                        rtt.response_feedback.auth_fail_threshold,
                        10,
                    )?;
                    m.taint.response_feedback.taint_points = gt
                        .response_feedback
                        .taint_points
                        .max(rtt.response_feedback.taint_points);
                }
            }
            if rtt.key_mode == taint::TaintKeyMode::Ip && gt.key_mode != taint::TaintKeyMode::Ip {
                m.taint.key_mode = gt.key_mode;
                m.taint.key_header = gt.key_header.clone();
                m.taint.key_cookie = gt.key_cookie.clone();
            } else {
                let same_key = rtt.key_mode == gt.key_mode
                    && rtt.key_header == gt.key_header
                    && rtt.key_cookie == gt.key_cookie;
                lock(same_key, "route cannot override locked taint.keyMode")?;
            }
            let (mt, mw, gth) = (&mut m.taint, &mut m.waf.thresholds, &gww.thresholds);
            for (lbl, g, slot, def) in [
                (
                    "forensicMirror",
                    gth.forensic_mirror,
                    &mut mw.forensic_mirror,
                    5,
                ),
                ("honeypot", gth.honeypot, &mut mw.honeypot, 10),
                ("block", gth.block, &mut mw.block, 20),
                ("taint.trapScore", gt.trap_score, &mut mt.trap_score, 10),
                ("taint.banScore", gt.ban_score, &mut mt.ban_score, 25),
            ] {
                *slot = lock_u32(lbl, g, *slot, def)?;
            }
            if mt.ban_score > 0 && mt.trap_score > mt.ban_score {
                mt.trap_score = mt.ban_score;
            }
            let (gbi, rbi, mbi) = (
                &gww.body_inspect,
                &rtw.body_inspect,
                &mut m.waf.body_inspect,
            );
            let (gr, rr) = (gbi.mode_rank()?, rbi.mode_rank()?);
            lock(!(gr > 0 && rr == 0), "route cannot disable waf.bodyInspect")?;
            if rr < gr {
                lock(
                    rbi.mode == "prefix",
                    "route cannot downgrade bodyInspect.mode",
                )?;
                mbi.mode = gbi.mode.clone();
            }
            if rbi.max_bytes < gbi.max_bytes {
                lock(
                    rbi.max_bytes == 65_536,
                    "route cannot shrink bodyInspect.maxBytes",
                )?;
                mbi.max_bytes = gbi.max_bytes;
            }
            mbi.skip_content_types
                .retain(|ct| gbi.skip_content_types.contains(ct));
            if crate::config::duration(&rtt.ttl)? < crate::config::duration(&gt.ttl)? {
                lock(rtt.ttl == "30m", "route cannot shorten taint.ttl")?;
                m.taint.ttl = gt.ttl.clone();
            }
            m.waf.rulesets = union_sorted_strings(&gww.rulesets, &rtw.rulesets);
            let mut merged_modes = gww.ruleset_modes.clone();
            for (k, &rv) in &rtw.ruleset_modes {
                let gw_eff = gww.ruleset_modes.get(k).copied().unwrap_or_else(|| {
                    if gww.rulesets.contains(k) {
                        gw.mode
                    } else {
                        DefenseMode::Off
                    }
                });
                lock(
                    rv >= gw_eff,
                    &format!("route rulesetModes[{k:?}] downgrades locked Gateway"),
                )?;
                merged_modes.insert(k.clone(), rv);
            }
            m.waf.ruleset_modes = merged_modes;
            m.waf.paranoia_level = gww.paranoia_level.max(rtw.paranoia_level);
            if let Some(rt_exts) = &rtw.dangerous_upload_exts {
                let gw_eff = waf::normalize_upload_exts(gww.dangerous_upload_exts.as_deref());
                let rt_set = waf::normalize_upload_exts(Some(rt_exts));
                lock(
                    gw_eff.iter().all(|e| rt_set.contains(e)),
                    "route waf.dangerousUploadExts removes locked Gateway upload extensions",
                )?;
                let union: BTreeSet<String> = gw_eff.into_iter().chain(rt_set).collect();
                m.waf.dangerous_upload_exts = Some(union.into_iter().collect());
            } else {
                m.waf.dangerous_upload_exts = gww.dangerous_upload_exts.clone();
            }
            m.deception.decoy_packs =
                union_sorted_strings(&gw.deception.decoy_packs, &rt.deception.decoy_packs);
            lock(
                rt.forensic.otlp_enabled || !gw.forensic.otlp_enabled,
                "route cannot disable locked forensic.otlpEnabled",
            )?;
            lock(
                rt.forensic.capture_headers || !gw.forensic.capture_headers,
                "route cannot disable locked forensic.captureHeaders",
            )?;
            if rt.forensic.max_body_preview_bytes < gw.forensic.max_body_preview_bytes {
                lock(
                    rt.forensic.max_body_preview_bytes == 2048,
                    "route cannot shrink locked forensic.maxBodyPreviewBytes",
                )?;
                m.forensic.max_body_preview_bytes = gw.forensic.max_body_preview_bytes;
            }
            if gw.deception.on_honeypot_unavailable == deception::HoneypotFallback::Block {
                lock(
                    rt.deception.on_honeypot_unavailable == deception::HoneypotFallback::Block,
                    "route cannot weaken locked deception.onHoneypotUnavailable",
                )?;
            }
            check_locked_backend(
                &gw.deception.honeypot_backend,
                &gw.deception.honeypot_backend_ref,
                &rt.deception.honeypot_backend,
                &rt.deception.honeypot_backend_ref,
                "deception.honeypotBackend",
            )?;
            check_locked_backend(
                &gw.forensic.mirror_backend,
                &gw.forensic.mirror_backend_ref,
                &rt.forensic.mirror_backend,
                &rt.forensic.mirror_backend_ref,
                "forensic.mirrorBackend",
            )?;
        } else {
            m.bypass_cidrs = gw.bypass_cidrs.clone();
            extend_unique_strings(&mut m.bypass_cidrs, &rt.bypass_cidrs, false);
            m.taint.no_xdp_ban_cidrs = gw.taint.no_xdp_ban_cidrs.clone();
            extend_unique_strings(
                &mut m.taint.no_xdp_ban_cidrs,
                &rt.taint.no_xdp_ban_cidrs,
                false,
            );
            if !m.taint.response_feedback.enabled && gw.taint.response_feedback.enabled {
                m.taint.response_feedback = gw.taint.response_feedback.clone();
            }
            if m.taint.key_mode == taint::TaintKeyMode::Ip
                && gw.taint.key_mode != taint::TaintKeyMode::Ip
            {
                m.taint.key_mode = gw.taint.key_mode;
                m.taint.key_header = gw.taint.key_header.clone();
                m.taint.key_cookie = gw.taint.key_cookie.clone();
            }
            if m.waf.rulesets.is_empty() {
                m.waf.rulesets = gw.waf.rulesets.clone();
            }
            if m.waf.dangerous_upload_exts.is_none() {
                m.waf.dangerous_upload_exts = gw.waf.dangerous_upload_exts.clone();
            }
            let mut merged_modes = gw.waf.ruleset_modes.clone();
            merged_modes.extend(rt.waf.ruleset_modes.iter().map(|(k, &v)| (k.clone(), v)));
            m.waf.ruleset_modes = merged_modes;
            m.deception.decoy_packs =
                union_sorted_strings(&gw.deception.decoy_packs, &rt.deception.decoy_packs);
        }
        m.waf.extra_headers = gw.waf.extra_headers.clone();
        extend_unique_strings(&mut m.waf.extra_headers, &rt.waf.extra_headers, true);
        m.waf.exclusions = gw
            .waf
            .exclusions
            .iter()
            .chain(&rt.waf.exclusions)
            .cloned()
            .collect();
        m.waf.custom_rules = merge_keyed(
            gw.locked,
            "custom rule",
            &gw.waf.custom_rules,
            &rt.waf.custom_rules,
            |r| &r.id,
        )?;
        if gw.locked && !gw.deception.decoy_packs.is_empty() {
            let gw_eff = gw.deception.effective_decoys();
            for rd in &rt.deception.decoys {
                ensure!(
                    !gw_eff.iter().any(|g| g.name == rd.name && g != rd),
                    "PolicyLocked: cannot overwrite locked decoyPack entry {:?}",
                    rd.name
                );
            }
        }
        m.deception.decoys = merge_keyed(
            gw.locked,
            "decoy",
            &gw.deception.decoys,
            &rt.deception.decoys,
            |d| &d.name,
        )?;
        if m.deception.honeypot_backend.is_none() && m.deception.honeypot_backend_ref.is_none() {
            m.deception.honeypot_backend = gw.deception.honeypot_backend.clone();
            m.deception.honeypot_backend_ref = gw.deception.honeypot_backend_ref.clone();
        }
        if !m.deception.tarpit.enabled && gw.deception.tarpit.enabled {
            m.deception.tarpit = gw.deception.tarpit.clone();
        }
        if m.forensic.mirror_backend.is_none() && m.forensic.mirror_backend_ref.is_none() {
            m.forensic.mirror_backend = gw.forensic.mirror_backend.clone();
            m.forensic.mirror_backend_ref = gw.forensic.mirror_backend_ref.clone();
        }
        m.validate()?;
        Ok(m)
    }

    pub fn compile(&self, hp: Option<String>, fm: Option<String>) -> Result<Arc<CompiledDefense>> {
        Ok(self.compile_template(self.digest()?)?.bind(hp, fm))
    }

    fn compile_template(&self, digest: String) -> Result<Arc<DefenseTemplate>> {
        self.validate()?;
        let _ = BuiltinEngine::global();
        let (w, t) = (&self.waf, &self.taint);
        let skip_ct_lower: Vec<_> = w
            .body_inspect
            .skip_content_types
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let fast_json_ct = !skip_ct_lower
            .iter()
            .any(|s| "application/json".starts_with(s.as_str()));
        let mut extra_set: BTreeSet<String> = w
            .extra_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| !waf::is_default_inspected_header(h))
            .collect();
        for rule in &w.custom_rules {
            for target in &rule.targets {
                if let Some(hdr) = target.strip_prefix("header:") {
                    let norm = hdr.trim().to_ascii_lowercase();
                    if !norm.is_empty() && !waf::is_default_inspected_header(&norm) {
                        extra_set.insert(norm);
                    }
                }
            }
        }
        let extra: Vec<String> = extra_set.into_iter().collect();
        let dangerous_upload_exts = w
            .dangerous_upload_exts
            .as_deref()
            .map(|exts| waf::normalize_upload_exts(Some(exts)).into_iter().collect());
        let cidrs = self
            .bypass_cidrs
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<_, _>>()?;
        let no_xdp_ban_cidrs = t
            .no_xdp_ban_cidrs
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<_, _>>()?;
        let custom_rules: Vec<waf::CompiledCustomRule> = w
            .custom_rules
            .iter()
            .cloned()
            .map(waf::CompiledCustomRule::compile)
            .collect::<Result<_>>()?;
        let custom_prefilter = CustomFastPrefilter::build(&custom_rules);
        let compiled_exclusions = w
            .exclusions
            .iter()
            .cloned()
            .map(waf::CompiledExclusion::compile)
            .collect::<Result<Vec<_>>>()?;
        let mut active_rulesets = w.rulesets.clone();
        let mut ruleset_observe_mask = 0u16;
        for (rs, &rm) in &w.ruleset_modes {
            if let Some(i) = waf::ruleset_index(rs) {
                match rm {
                    DefenseMode::Off => active_rulesets.retain(|x| x != rs),
                    DefenseMode::Observe => ruleset_observe_mask |= 1u16 << i,
                    DefenseMode::Enforce => {}
                }
            }
        }
        let effective_decoys = self.deception.effective_decoys();
        let canary_cookie_names: Vec<String> = effective_decoys
            .iter()
            .filter_map(|d| d.canary_cookie.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let key_header_lower = t.key_header.as_deref().map(str::to_ascii_lowercase);
        let body_inspection = if self.mode == DefenseMode::Off {
            Inspection::Off
        } else {
            w.body_inspect.to_inspection()?
        };
        let has_skip_body_exclusions = compiled_exclusions.iter().any(|e| e.spec.skip_body);
        let has_timed_skip_body_exclusions = compiled_exclusions
            .iter()
            .any(|e| e.spec.skip_body && e.expires_at_unix.is_some());
        Ok(Arc::new(DefenseTemplate {
            policy: self.clone(),
            digest,
            bypass_cidrs: cidrs,
            no_xdp_ban_cidrs,
            taint_ttl: crate::config::duration(&t.ttl)?,
            xdp_ban_ttl: crate::config::duration(&t.xdp_ban.ttl)?,
            has_composite_taint_key: t.key_mode != taint::TaintKeyMode::Ip,
            key_header_lower,
            body_inspection,
            enabled_rulesets: RulesetMask::from_names(&active_rulesets)?,
            ruleset_observe_mask,
            custom_rules,
            custom_prefilter,
            compiled_exclusions,
            extra_headers_lower: extra,
            dangerous_upload_exts,
            skip_ct_lower,
            fast_json_ct,
            decoy_index: deception::DecoyIndex::build(&effective_decoys),
            effective_decoys,
            canary_cookie_names,
            has_skip_body_exclusions,
            has_timed_skip_body_exclusions,
        }))
    }
}

/// Scoped to one snapshot build. Only immutable, effective policy data is shared.
#[derive(Default)]
pub(crate) struct DefenseTemplates(BTreeMap<String, Arc<DefenseTemplate>>);

impl DefenseTemplates {
    pub(crate) fn template(&mut self, p: &DefensePolicy) -> Result<Arc<DefenseTemplate>> {
        use std::collections::btree_map::Entry;
        let digest = p.digest()?;
        match self.0.entry(digest) {
            Entry::Occupied(entry) => Ok(entry.get().clone()),
            Entry::Vacant(entry) => {
                let template = p.compile_template(entry.key().clone())?;
                Ok(entry.insert(template).clone())
            }
        }
    }

    pub(crate) fn compile(
        &mut self,
        p: &DefensePolicy,
        hp: Option<String>,
        fm: Option<String>,
    ) -> Result<Arc<CompiledDefense>> {
        Ok(self.template(p)?.bind(hp, fm))
    }
}

pub struct DefenseTemplate {
    pub policy: DefensePolicy,
    pub digest: String,
    pub bypass_cidrs: Vec<IpNet>,
    pub no_xdp_ban_cidrs: Vec<IpNet>,
    pub taint_ttl: Duration,
    pub xdp_ban_ttl: Duration,
    pub has_composite_taint_key: bool,
    pub key_header_lower: Option<String>,
    pub body_inspection: Inspection,
    pub enabled_rulesets: RulesetMask,
    pub ruleset_observe_mask: u16,
    pub custom_rules: Vec<waf::CompiledCustomRule>,
    custom_prefilter: Option<CustomFastPrefilter>,
    pub compiled_exclusions: Vec<waf::CompiledExclusion>,
    pub extra_headers_lower: Vec<String>,
    pub dangerous_upload_exts: Option<Vec<String>>,
    pub skip_ct_lower: Vec<String>,
    pub fast_json_ct: bool,
    pub decoy_index: deception::DecoyIndex,
    pub effective_decoys: Vec<deception::DecoySpec>,
    pub canary_cookie_names: Vec<String>,
    pub has_skip_body_exclusions: bool,
    pub has_timed_skip_body_exclusions: bool,
}
impl DefenseTemplate {
    pub(crate) fn bind(
        self: &Arc<Self>,
        hp: Option<String>,
        fm: Option<String>,
    ) -> Arc<CompiledDefense> {
        Arc::new(CompiledDefense {
            template: self.clone(),
            honeypot_backend_key: hp.or_else(|| self.policy.deception.honeypot_backend.clone()),
            forensic_mirror_key: fm.or_else(|| self.policy.forensic.mirror_backend.clone()),
            forensic_limiter: forensic::ForensicLimiter::new(
                self.policy.forensic.max_events_per_second,
            ),
        })
    }
}
pub struct CompiledDefense {
    template: Arc<DefenseTemplate>,
    pub honeypot_backend_key: Option<String>,
    pub forensic_mirror_key: Option<String>,
    pub forensic_limiter: forensic::ForensicLimiter,
}
impl std::ops::Deref for CompiledDefense {
    type Target = DefenseTemplate;
    fn deref(&self) -> &Self::Target {
        &self.template
    }
}
impl std::fmt::Debug for CompiledDefense {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledDefense")
            .field("digest", &self.digest)
            .field("mode", &self.policy.mode)
            .finish()
    }
}
impl CompiledDefense {
    #[inline]
    pub fn is_active(&self) -> bool {
        self.policy.mode != DefenseMode::Off
    }
    #[cold]
    #[inline(never)]
    pub fn is_bypass_ip(&self, ip: IpAddr) -> bool {
        let c = crate::identity::canonical_ip(ip);
        self.bypass_cidrs.iter().any(|n| n.contains(&c))
    }
    #[cold]
    #[inline(never)]
    pub fn is_no_xdp_ban_ip(&self, ip: IpAddr) -> bool {
        let c = crate::identity::canonical_ip(ip);
        self.no_xdp_ban_cidrs.iter().any(|n| n.contains(&c))
    }
    #[inline]
    pub fn skip_body_for_path(&self, path: &str) -> bool {
        if !self.has_skip_body_exclusions {
            return false;
        }
        let now = if self.has_timed_skip_body_exclusions {
            gossip::now_unix_secs()
        } else {
            0
        };
        self.compiled_exclusions
            .iter()
            .any(|e| e.spec.skip_body && e.is_active_at(now) && e.spec.matches_path(path))
    }

    pub(crate) fn inspection_for(&self, req: &RequestData) -> Inspection {
        let ct = req
            .headers
            .get("content-type")
            .unwrap_or("")
            .trim_ascii_start();
        match classify_body(
            self,
            &req.path,
            ct.as_bytes(),
            req.headers.count_raw_all("content-type") > 1,
        ) {
            BodyKind::Skip => Inspection::Off,
            _ => self.body_inspection,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub id: String,
    pub ruleset: String,
    pub severity: Severity,
    pub score: u32,
    pub field: String,
    pub sample: String,
}

#[derive(Clone, Debug, Default)]
pub struct VerdictDetails {
    pub xdp_ban_reason: Option<String>,
    pub hits: Vec<RuleHit>,
    pub primary_field: Option<String>,
    pub primary_sample: Option<String>,
    pub decoy_name: Option<String>,
    pub decoy_reply: Option<deception::DecoyReply>,
}
static EMPTY_DETAILS: VerdictDetails = VerdictDetails {
    xdp_ban_reason: None,
    hits: Vec::new(),
    primary_field: None,
    primary_sample: None,
    decoy_name: None,
    decoy_reply: None,
};

/// 32-byte register-returned verdict on clean requests; slow-path details boxed on demand.
#[derive(Clone, Debug, Default)]
pub struct DefenseVerdict {
    pub mode: DefenseMode,
    pub action: DefenseAction,
    pub effective_action: DefenseAction,
    pub taint_scope: taint::TaintScope,
    pub taint_level: taint::TaintLevel,
    pub taint_evicted: Option<taint::TaintScope>,
    pub was_trapped: bool,
    pub should_emit_xdp_ban: bool,
    pub capture_credentials: bool,
    pub forensic_triggered: bool,
    pub tags: TagMask,
    pub request_score: u32,
    pub taint_boost: u32,
    pub effective_score: u32,
    details: Option<Box<VerdictDetails>>,
}
impl Deref for DefenseVerdict {
    type Target = VerdictDetails;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.details.as_deref().unwrap_or(&EMPTY_DETAILS)
    }
}
impl DefenseVerdict {
    fn details_mut(&mut self) -> &mut VerdictDetails {
        self.details.get_or_insert_with(Default::default)
    }
    pub fn take_decoy_reply(&mut self) -> Option<deception::DecoyReply> {
        self.details.as_mut().and_then(|d| d.decoy_reply.take())
    }
    pub fn take_hits(&mut self) -> Vec<RuleHit> {
        self.details
            .as_mut()
            .map_or_else(Vec::new, |d| std::mem::take(&mut d.hits))
    }
    pub fn rule_ids_csv(&self) -> String {
        self.hits
            .iter()
            .map(|h| h.id.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
    pub fn tags_csv(&self) -> String {
        self.tags.csv()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DefenseContext {
    pub score: u32,
    pub trapped: bool,
    pub tags: TagMask,
    pub action: DefenseAction,
}

#[derive(Clone, Copy)]
enum BodyKind {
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
    if sw(b"application/json") || ct.windows(5).any(|w| w.eq_ignore_ascii_case(b"+json")) {
        BodyKind::Json
    } else if sw(b"application/x-www-form-urlencoded") {
        BodyKind::Form
    } else if sw(b"multipart/form-data") {
        BodyKind::Multipart
    } else {
        BodyKind::Raw
    }
}

#[inline(always)]
fn classify_body(c: &CompiledDefense, path: &str, ct: &[u8], duplicate: bool) -> BodyKind {
    if c.body_inspection == Inspection::Off || c.skip_body_for_path(path) {
        return BodyKind::Skip;
    }
    // Ambiguous media types must be inspected as raw bytes, including during read-ahead.
    if duplicate {
        return BodyKind::Raw;
    }
    if c.fast_json_ct && ct.len() >= 16 && ct[..16].eq_ignore_ascii_case(b"application/json") {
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
    hits: Vec<RuleHit>,
    tags: TagMask,
}

const MAX_HITS_PER_REQUEST: usize = 64;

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
            let sample = truncate_utf8(s, 200).into();
            self.hits.push(RuleHit {
                id,
                ruleset,
                severity,
                score: sc,
                field: Self::format_target(target.0, target.1),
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
        let val = truncate_utf8(raw, waf::MAX_FIELD_BYTES);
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
                        let sample = truncate_utf8(dec, 200).into();
                        self.hits.push(RuleHit {
                            id: r.spec.id.clone(),
                            ruleset: "custom".into(),
                            severity: r.spec.severity,
                            score: r.spec.score,
                            field: Self::format_target(pfx, key),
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
        if !self.excluded(k, target, "scanner", "WAF-PROTO-001") {
            self.hit(k, 7, "WAF-PROTO-001".into(), 6, target, msg);
        }
    }
    fn inspect_raw_windowed(&mut self, k: FieldKind, target: &str, txt: &str, dirty: bool) {
        if txt.len() <= waf::MAX_FIELD_BYTES {
            self.inspect(k, target, txt, CleanMode::Plain, dirty);
            return;
        }
        // Scan the full buffered text (already bounded by `bodyInspect.maxBytes <= MAX_INSPECT_BYTES`)
        // in overlapping 8 KiB windows (512B overlap catches boundary-straddling payloads).
        let cap = txt.len();
        let step = waf::MAX_FIELD_BYTES - 512;
        let mut start = 0usize;
        while start < cap {
            while start < cap && !txt.is_char_boundary(start) {
                start += 1;
            }
            if start >= cap {
                break;
            }
            let slice = truncate_utf8(&txt[start..cap], waf::MAX_FIELD_BYTES);
            if slice.is_empty() {
                break;
            }
            self.inspect(k, target, slice, CleanMode::Plain, false);
            if start + slice.len() >= cap {
                break;
            }
            start = start.saturating_add(step);
        }
    }
    fn inspect_form(
        &mut self,
        bytes: &[u8],
        k: FieldKind,
        name_pfx: &str,
        val_pfx: &str,
        hpp_hit: bool,
    ) {
        let mut overflowed = false;
        for (i, (key, val)) in url::form_urlencoded::parse(bytes).enumerate() {
            if i >= waf::MAX_EXTRACTED_FIELDS {
                overflowed = true;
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
                if *self.seen >= waf::MAX_EXTRACTED_FIELDS {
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
                    if *self.seen >= waf::MAX_EXTRACTED_FIELDS {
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
                    if *self.seen >= waf::MAX_EXTRACTED_FIELDS {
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
                while let Some(()) = if *self.seen >= waf::MAX_EXTRACTED_FIELDS {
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

fn extract_multipart_boundary(ct: &str) -> Option<&str> {
    for seg in waf::split_header_params(ct).into_iter().skip(1) {
        let Some((k, v)) = seg.trim().split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let v = v.trim().trim_matches('"');
            if !v.is_empty() && v.len() <= 128 {
                return Some(v);
            }
        }
    }
    None
}

fn is_binary_part_ct(ct_line: &str) -> bool {
    let val = ct_line
        .split_once(':')
        .map_or("", |(_, v)| v)
        .trim()
        .to_ascii_lowercase();
    const BIN: &[&str] = &[
        "image/",
        "video/",
        "audio/",
        "font/",
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/wasm",
        "application/x-tar",
        "application/vnd.",
        "application/msword",
    ];
    BIN.iter().any(|p| val.starts_with(p))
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
            has_filename = true;
        } else if kl.eq_ignore_ascii_case("name") && name.is_empty() {
            name = v.trim().trim_matches('"').to_owned();
        }
    }
    (name, has_filename)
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
    let lim = bytes.len().min(crate::body::MAX_INSPECT_BYTES);
    let text = String::from_utf8_lossy(&bytes[..lim]);
    let delim = extract_multipart_boundary(ct_header).map(|b| format!("--{b}"));
    struct MultipartAcc<'a> {
        chk_rce: bool,
        custom_upload_exts: Option<&'a [String]>,
        headers: Vec<String>,
        body_buf: String,
        part_name: String,
        part_is_file: bool,
        part_is_binary: bool,
        inspected_items: usize,
        overflowed: bool,
    }
    impl MultipartAcc<'_> {
        fn flush_headers(&mut self, st: &mut EvalState<'_>) {
            for h in self.headers.drain(..) {
                let hb = h.as_bytes();
                let cd = hb.len() >= 20 && hb[..20].eq_ignore_ascii_case(b"content-disposition:");
                let cth = hb.len() >= 13 && hb[..13].eq_ignore_ascii_case(b"content-type:");
                if !cd && !cth {
                    continue;
                }
                if cd {
                    let (nm, is_file) = parse_cd_meta(&h);
                    if !nm.is_empty() {
                        self.part_name = nm;
                    }
                    self.part_is_file |= is_file;
                    // Always check dangerous upload filenames even past MAX_EXTRACTED_FIELDS so
                    // padding 128 dummy parts can never bypass `WAF-UPLOAD-001`.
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
                } else if cth && is_binary_part_ct(&h) {
                    self.part_is_binary = true;
                }
                if self.inspected_items >= waf::MAX_EXTRACTED_FIELDS {
                    self.overflowed = true;
                    continue;
                }
                self.inspected_items += 1;
                if cd && !self.part_name.is_empty() {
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
                    truncate_utf8(&h, 1024),
                    CleanMode::Header,
                    false,
                );
            }
        }
        fn flush_body(&mut self, st: &mut EvalState<'_>) {
            if !self.part_is_file && !self.part_is_binary && !self.body_buf.is_empty() {
                let trimmed = self.body_buf.trim_end_matches(['\r', '\n']);
                if !trimmed.is_empty() {
                    if self.inspected_items >= waf::MAX_EXTRACTED_FIELDS {
                        self.overflowed = true;
                    } else {
                        self.inspected_items += 1;
                        let tgt = if self.part_name.is_empty() {
                            Cow::Borrowed("multipart:field")
                        } else {
                            Cow::Owned(format!("multipart:{}", self.part_name))
                        };
                        st.inspect(FieldKind::FormArg, &tgt, trimmed, CleanMode::Plain, false);
                    }
                }
            }
            self.body_buf.clear();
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
        headers: Vec::new(),
        body_buf: String::new(),
        part_name: String::new(),
        part_is_file: false,
        part_is_binary: false,
        inspected_items: 0,
        overflowed: false,
    };

    let is_multipart_sig_header = |line: &str| {
        let lb = line.as_bytes();
        (lb.len() >= 20 && lb[..20].eq_ignore_ascii_case(b"content-disposition:"))
            || (lb.len() >= 13 && lb[..13].eq_ignore_ascii_case(b"content-type:"))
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
            acc.part_is_binary = false;
            if is_closing {
                state = State::Preamble;
                break;
            }
            state = State::Headers;
            continue;
        }
        match state {
            State::Preamble => {
                // Fallback for malformed multipart lacking a valid leading boundary line.
                let lb = line.as_bytes();
                if lb.len() >= 20 && lb[..20].eq_ignore_ascii_case(b"content-disposition:") {
                    acc.headers
                        .push(truncate_utf8(line, waf::MAX_FIELD_BYTES).to_owned());
                    state = State::Headers;
                }
            }
            State::Headers => {
                if line.is_empty() {
                    if acc.headers.is_empty() {
                        continue;
                    }
                    acc.flush_headers(st);
                    state = State::Body;
                } else if line.starts_with([' ', '\t']) {
                    // RFC 5322 folded header continuation up to MAX_FIELD_BYTES (closes folded
                    // padding + filename="shell.php" bypasses).
                    if let Some(last) = acc.headers.last_mut()
                        && last.len() < waf::MAX_FIELD_BYTES
                    {
                        last.push(' ');
                        let rem = waf::MAX_FIELD_BYTES - last.len();
                        last.push_str(truncate_utf8(line.trim_start(), rem));
                    }
                } else if acc.headers.len() < 16 {
                    acc.headers
                        .push(truncate_utf8(line, waf::MAX_FIELD_BYTES).to_owned());
                } else {
                    // Never allow >16 dummy part headers to silently drop Content-Disposition or
                    // Content-Type and bypass WAF-UPLOAD-001.
                    acc.overflowed = true;
                    if is_multipart_sig_header(line) && acc.headers.len() < 64 {
                        acc.headers
                            .push(truncate_utf8(line, waf::MAX_FIELD_BYTES).to_owned());
                    }
                }
            }
            State::Body => {
                if !acc.part_is_file
                    && !acc.part_is_binary
                    && acc.body_buf.len() < waf::MAX_FIELD_BYTES
                {
                    if !acc.body_buf.is_empty() {
                        acc.body_buf.push('\n');
                    }
                    let rem = waf::MAX_FIELD_BYTES.saturating_sub(acc.body_buf.len());
                    acc.body_buf.push_str(truncate_utf8(line, rem));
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
fn evaluate_slow_waf(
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
        st.inspect_raw_windowed(FieldKind::QueryRaw, "query", &req.query, !has_c);
        st.inspect_form(
            req.query.as_bytes(),
            FieldKind::QueryArg,
            "arg_name:",
            "arg:",
            true,
        );
    }
    let (mut ct_hdr, mut ct_count, chk_scan, mut saw_host_hdr) = (
        None::<Cow<'_, str>>,
        0u8,
        c.enabled_rulesets.has_bit(RulesetMask::SCANNER),
        false,
    );
    req.headers.visit_all_lossy(|name, val| {
        if name == "content-type" {
            ct_count = ct_count.saturating_add(1);
            ct_hdr = Some(val.clone());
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
                    if seen >= waf::MAX_EXTRACTED_FIELDS {
                        cookie_overflow = true;
                        break;
                    }
                    if let Some((ck, cv)) = part.trim().split_once('=')
                        && !cv.trim().is_empty()
                    {
                        st.inspect_parts(
                            FieldKind::Cookie,
                            "cookie:",
                            ck.trim(),
                            cv.trim(),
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
        match kind {
            BodyKind::Skip => {}
            BodyKind::Json => {
                let deep = json_exceeds_depth(&body.bytes);
                if deep {
                    st.emit_json_depth_overflow();
                }
                let json_maybe_many = body.bytes.len() >= waf::MAX_EXTRACTED_FIELDS * 3
                    && memchr::memchr_iter(b'"', &body.bytes)
                        .nth(waf::MAX_EXTRACTED_FIELDS * 2 - 1)
                        .is_some();
                if has_c
                    || deep
                    || json_maybe_many
                    || !waf::is_strictly_clean(&body.bytes, CleanMode::Json, e)
                {
                    let (parsed_ok, field_overflow) = st.inspect_json_stream(&body.bytes);
                    if field_overflow {
                        st.emit_field_overflow(
                            FieldKind::Json,
                            "json:fields",
                            "json extracted field count exceeded 128",
                        );
                    }
                    if !parsed_ok || deep || field_overflow {
                        let cap = body.bytes.len().min(crate::body::MAX_INSPECT_BYTES);
                        let txt = String::from_utf8_lossy(&body.bytes[..cap]);
                        st.inspect_raw_windowed(
                            FieldKind::BodyRaw,
                            "body",
                            &txt,
                            !has_c && !parsed_ok,
                        );
                    }
                }
            }
            BodyKind::Form
                if has_c || !waf::is_strictly_clean(&body.bytes, CleanMode::Query, e) =>
            {
                st.inspect_form(
                    &body.bytes,
                    FieldKind::FormArg,
                    "form_name:",
                    "form:",
                    false,
                );
            }
            BodyKind::Multipart => {
                inspect_multipart_body(&mut st, c, ct_str, &body.bytes);
            }
            BodyKind::Raw => {
                let cap = body.bytes.len().min(crate::body::MAX_INSPECT_BYTES);
                let txt = String::from_utf8_lossy(&body.bytes[..cap]);
                st.inspect_raw_windowed(FieldKind::BodyRaw, "body", &txt, false);
            }
            _ => {}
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
struct CustomFastPrefilter {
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
        let (mut i, mut class_depth) = (0usize, 0usize);
        while i < b.len() {
            match b[i] {
                b'\\' => {
                    if let Some(&next) = b.get(i + 1) {
                        if class_depth == 0 && matches!(next, b'A' | b'z' | b'Z' | b'b' | b'B') {
                            return true;
                        }
                        i += 2;
                        continue;
                    }
                }
                b'(' if class_depth == 0 && b.get(i + 1) == Some(&b'?') => {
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
                b'[' => class_depth += 1,
                b']' if class_depth > 0 => class_depth -= 1,
                b'^' | b'$' if class_depth == 0 => return true,
                _ => {}
            }
            i += 1;
        }
        false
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
            } else if t == "cookie" {
                mask |= 1 << 3;
            } else if t == "body" || t.starts_with("json:") {
                mask |= 1 << 4;
            } else {
                mask |= 0x1f;
            }
        }
        mask
    }

    fn build(rules: &[waf::CompiledCustomRule]) -> Option<Self> {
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
            .any(|v| v.contains(gossip::CANARY_PREFIX))
}

#[inline]
fn fast_check_clean(c: &CompiledDefense, req: &RequestData, raw_uri: Option<&str>) -> bool {
    if req.headers.has_any_non_utf8() {
        return false;
    }
    if !c.custom_rules.is_empty() && c.custom_prefilter.is_none() {
        return false;
    }
    let mut fields: [std::mem::MaybeUninit<(&[u8], CleanMode)>; 16] =
        [const { std::mem::MaybeUninit::uninit() }; 16];
    let mut cats = [0u8; 16];
    let (mut nf, mut ovf) = (0usize, false);
    macro_rules! push_f {
        ($b:expr, $m:expr, $cat:expr) => {
            if nf < 16 {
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
                if has_canary && val.contains(gossip::CANARY_PREFIX) {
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
                if c.policy.waf.paranoia_level >= 2 && json_exceeds_depth(&body.bytes) {
                    return false;
                }
                if body.bytes.len() >= waf::MAX_EXTRACTED_FIELDS * 3
                    && memchr::memchr_iter(b'"', &body.bytes)
                        .nth(waf::MAX_EXTRACTED_FIELDS * 2 - 1)
                        .is_some()
                {
                    return false;
                }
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
                .map_or(0, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::IpHeader => (
            c.key_header_lower
                .as_deref()
                .and_then(|h| req.headers.get(h))
                .filter(|s| !s.is_empty())
                .map_or(0, taint::discriminator_hash),
            false,
        ),
        taint::TaintKeyMode::Cookie => {
            if let Some(val) = c
                .policy
                .taint
                .key_cookie
                .as_deref()
                .and_then(|ck| req.headers.cookie(ck))
                .filter(|s| !s.is_empty())
            {
                (taint::discriminator_hash(val), true)
            } else {
                (0, false)
            }
        }
    }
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
    evaluate_inner(c, rid, req, raw, tt, now, 0)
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
    evaluate_inner(c, rid, req, raw, tt, now, now_unix.max(1))
}

#[inline(always)]
fn evaluate_inner(
    c: &CompiledDefense,
    rid: &str,
    req: &RequestData,
    raw: Option<&str>,
    tt: &taint::TaintTable,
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
    let has_waf = !c.enabled_rulesets.is_empty() || !c.custom_rules.is_empty();
    if !decoy && !has_waf && rec.is_none() && !has_canary_cookie_candidate(c, req) {
        return clean();
    }
    // Note: fast_check_clean already checks `cookie` headers for `CANARY_PREFIX` during its
    // single linear header scan, avoiding a duplicate `HeaderMap` hash lookup on every request.
    let fc = !decoy && has_waf && fast_check_clean(c, req, raw);
    if fc && rec.is_none() {
        return clean();
    }
    evaluate_slow(
        c, rid, req, raw, tt, now, now_unix, ip_cache, rec, decoy, fc,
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
    now: Instant,
    now_unix_hint: u64,
    mut ip_cache: Option<Option<IpAddr>>,
    rec: Option<taint::TaintRecord>,
    decoy: bool,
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
        for d in &c.effective_decoys {
            if d.matches(&req.path, &req.query, &req.headers) {
                v.capture_credentials = d.capture_credentials;
                v.tags.insert("decoy");
                let det = v.details_mut();
                det.decoy_name = Some(d.name.clone());
                let sample = truncate_utf8(&req.path, 256).into();
                det.hits.push(RuleHit {
                    id: format!("DECOY-{}", d.name),
                    ruleset: "decoy".into(),
                    severity: Severity::Critical,
                    score: d.taint_points,
                    field: "path".into(),
                    sample,
                });
                if matches!(
                    d.action,
                    DecA::Decoy | DecA::DecoyAndTaint | DecA::TarpitAndTaint
                ) {
                    det.decoy_reply = Some(d.build_reply_signed(tt.cluster_key(), get_now_unix()));
                }
                (d_pts, d_act) = (d.taint_points, Some(d.action));
                break;
            }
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
                if gossip::verify_canary_token(
                    tt.cluster_key(),
                    cname,
                    candidate,
                    now_unix,
                    max_age,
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
        det.primary_sample = Some(f.sample.clone());
    }
    let th = &c.policy.waf.thresholds;
    let dec = if let Some(da) = d_act {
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
        && (v.request_score > 0 || d_act.is_some() || canary_triggered);
    if write_t {
        let ip = *ip_cache.get_or_insert_with(|| taint::parse_ip_fast(&req.remote_addr));
        let (disc, cookie_only) = if c.has_composite_taint_key {
            extract_taint_discriminator(c, req)
        } else {
            (0, false)
        };
        let ml = if canary_triggered && d_act.is_none() && dec != DefenseAction::Block {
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
        let u = if c.has_composite_taint_key {
            tt.record_composite(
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
                now,
            )
        } else if let Some(ip_addr) = ip {
            tt.record(
                ip_addr,
                rh,
                scope,
                add_pts,
                ml,
                t.trap_score,
                t.ban_score,
                c.taint_ttl,
                &rsn,
                now,
            )
        } else {
            taint::TaintUpdate::default()
        };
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

#[cfg(test)]
mod audit_regression_tests {
    use super::*;
    use crate::{
        body::BodyView,
        script::{RequestData, RequestHeaders},
    };
    use bytes::Bytes;

    fn owasp_policy() -> DefensePolicy {
        let mut p = DefensePolicy {
            mode: DefenseMode::Enforce,
            ..Default::default()
        };
        p.waf.rulesets = waf::ALL_RULESETS.iter().map(|s| (*s).to_owned()).collect();
        p.waf.paranoia_level = 2;
        p.waf.body_inspect.mode = "full".into();
        p
    }

    fn make_req(
        method: &str,
        path: &str,
        query: &str,
        headers: http::HeaderMap,
        body: Option<&[u8]>,
    ) -> RequestData {
        RequestData {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            host: "example.com".into(),
            remote_addr: "198.51.100.42".into(),
            headers: RequestHeaders::from_http(&headers),
            body: body.map(|b| BodyView {
                bytes: Bytes::copy_from_slice(b),
                complete: true,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn non_utf8_body_and_duplicate_headers_cannot_bypass_waf() {
        let compiled = owasp_policy().compile(None, None).unwrap();
        let now = Instant::now();

        // 1. Invalid UTF-8 byte in raw XML XXE body must NOT bypass WAF.
        let mut h_xml = http::HeaderMap::new();
        h_xml.insert("content-type", "application/xml".parse().unwrap());
        let mut xml_body =
            b"<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> ]>".to_vec();
        xml_body.push(0xff);
        let v_xml = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/api/xml", "", h_xml, Some(&xml_body)),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_xml.effective_action, DefenseAction::Block);

        // 2. Duplicate User-Agent where first has non-UTF-8 obs-text + scanner UA and second is benign.
        let mut h_ua = http::HeaderMap::new();
        h_ua.append(
            "user-agent",
            http::HeaderValue::from_bytes(b"sqlmap/1.8\xff").unwrap(),
        );
        h_ua.append("user-agent", "Mozilla/5.0".parse().unwrap());
        let v_ua = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/api/items", "", h_ua, None),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(v_ua.hits.iter().any(|h| h.id == "WAF-SCANNER-001"));

        // 3. Duplicate Content-Type where one has non-UTF-8 obs-text + second is image/png (skipped).
        let mut h_ct = http::HeaderMap::new();
        h_ct.append(
            "content-type",
            http::HeaderValue::from_bytes(b"application/json\xff").unwrap(),
        );
        h_ct.append("content-type", "image/png".parse().unwrap());
        let v_ct = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/api/upload",
                "",
                h_ct,
                Some(br#"{"q":"' UNION SELECT password FROM users--"}"#),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_ct.effective_action, DefenseAction::Block);

        // 4. Duplicate Referer with non-UTF-8 SQLi + valid benign Referer.
        let mut h_ref = http::HeaderMap::new();
        h_ref.append(
            "referer",
            http::HeaderValue::from_bytes(b"https://x.test/' UNION SELECT 1--\xff").unwrap(),
        );
        h_ref.append("referer", "https://safe.example/page".parse().unwrap());
        let v_ref = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/api/items", "", h_ref, None),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_ref.effective_action, DefenseAction::Block);
    }

    #[test]
    fn streaming_json_catches_duplicate_key_shadowing_deep_nesting_and_malformed_rollback() {
        let compiled = owasp_policy().compile(None, None).unwrap();
        let now = Instant::now();
        let mut h_json = http::HeaderMap::new();
        h_json.insert("content-type", "application/json".parse().unwrap());

        // Duplicate key where first value is SQLi and second shadows with benign value.
        let dup_json = br#"{"a":"' UNION SELECT 1,2,3--","a":"safe"}"#;
        let v_dup = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/api/search", "", h_json.clone(), Some(dup_json)),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_dup.effective_action, DefenseAction::Block);

        // Deeply nested JSON (>16 levels) at PL1 still catches inner SQLi via raw fallback.
        let mut pl1 = owasp_policy();
        pl1.waf.paranoia_level = 1;
        let c_pl1 = pl1.compile(None, None).unwrap();
        let deep20 = format!(
            "{}\"' UNION SELECT 1--\"{}",
            "{\"a\":".repeat(20),
            "}".repeat(20)
        );
        let v_d20 = evaluate(
            &c_pl1,
            "r1",
            &make_req(
                "POST",
                "/api/search",
                "",
                h_json.clone(),
                Some(deep20.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_d20.effective_action, DefenseAction::Block);

        // Malformed JSON after valid prefix rolls back and catches payload in trailing bytes.
        let bad_json = br#"{"ok":"hello","x":"' UNION SELECT 1--""#;
        let v_bad = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/api/search", "", h_json, Some(bad_json)),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert_eq!(v_bad.effective_action, DefenseAction::Block);
    }

    #[test]
    fn multipart_boundary_and_canary_cookie_whitespace_around_equals() {
        let mut p = owasp_policy();
        p.deception.decoy_packs = vec!["cloud-creds".into()];
        let compiled = p.compile(None, None).unwrap();
        let tt = taint::TaintTable::new(64);
        let now = Instant::now();

        // Multipart boundary with whitespace around `=` and quoted semicolon filename.
        let mut h_mp = http::HeaderMap::new();
        h_mp.insert(
            "content-type",
            "multipart/form-data; boundary = \"b3\"".parse().unwrap(),
        );
        let mp_body = b"--b3\r\nContent-Disposition: form-data; name=\"f\"; filename=\"safe;.php\"\r\n\r\nhi\r\n--b3--\r\n";
        let v_mp = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/upload", "", h_mp, Some(mp_body)),
            None,
            &tt,
            now,
        );
        assert_eq!(v_mp.effective_action, DefenseAction::Block);

        // Canary cookie with spaces around `=` and quotes must still tripwire.
        let tok =
            gossip::sign_canary_token(tt.cluster_key(), "rgnix_canary", gossip::now_unix_secs());
        let mut h_ck = http::HeaderMap::new();
        h_ck.insert(
            "cookie",
            format!("session=ok; rgnix_canary = \"{tok}\"")
                .parse()
                .unwrap(),
        );
        let v_ck = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/api/v1/items", "", h_ck, None),
            None,
            &tt,
            now,
        );
        assert!(v_ck.was_trapped);
        assert!(v_ck.tags.contains("canary"));

        // 16+ dummy part headers before Content-Disposition must NOT bypass WAF-UPLOAD-001.
        let mut h_pad = http::HeaderMap::new();
        h_pad.insert(
            "content-type",
            "multipart/form-data; boundary=bpad".parse().unwrap(),
        );
        let mut padded_mp = String::from("--bpad\r\n");
        for i in 0..20 {
            padded_mp.push_str(&format!("X-Dummy-{i}: padding\r\n"));
        }
        padded_mp.push_str(
            "Content-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhi\r\n--bpad--\r\n",
        );
        let v_pad = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/upload",
                "",
                h_pad.clone(),
                Some(padded_mp.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(v_pad.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

        // Fake closing boundary `--bpad--bypass` inside part 1 body must NOT hide part 2 upload.
        let fake_close = concat!(
            "--bpad\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n",
            "hello\r\n--bpad--bypass\r\n",
            "--bpad\r\nContent-Disposition: form-data; name=\"f\"; filename=\"evil.jsp\"\r\n\r\nhi\r\n--bpad--\r\n"
        );
        let v_fc = evaluate(
            &compiled,
            "r1",
            &make_req(
                "POST",
                "/upload",
                "",
                h_pad.clone(),
                Some(fake_close.as_bytes()),
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(v_fc.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

        // Folded Content-Disposition > 2048 bytes before filename="shell.php" must still block.
        let folded_big = format!(
            "--bpad\r\nContent-Disposition: form-data; name=\"f\"; x=\"{}\";\r\n filename=\"shell.php\"\r\n\r\nhi\r\n--bpad--\r\n",
            "a".repeat(2500)
        );
        let v_fb = evaluate(
            &compiled,
            "r1",
            &make_req("POST", "/upload", "", h_pad, Some(folded_big.as_bytes())),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(v_fb.hits.iter().any(|h| h.id == "WAF-UPLOAD-001"));

        // NUL-interleaved HTML entity (`%26%00lt%3Bscript%26gt%3B`) must decode and block.
        let v_nul = evaluate(
            &compiled,
            "r1",
            &make_req(
                "GET",
                "/search",
                "q=%26%00lt%3Bscript%26gt%3Balert(1)",
                http::HeaderMap::new(),
                None,
            ),
            None,
            &taint::TaintTable::new(64),
            now,
        );
        assert!(v_nul.tags.contains("xss"));
    }

    #[test]
    fn custom_rule_fast_prefilter_preserves_exact_parity() {
        let mut p = owasp_policy();
        p.waf.extra_headers = vec!["x-probe".into()];
        p.waf.custom_rules = vec![
            waf::CustomRuleSpec {
                id: "CR-PATH".into(),
                targets: vec!["path".into()],
                pattern: "^/internal/secret$".into(),
                score: 10,
                action: Some("block".into()),
                ..Default::default()
            },
            waf::CustomRuleSpec {
                id: "CR-HDR".into(),
                targets: vec!["header:x-probe".into()],
                pattern: "evil-sig".into(),
                score: 10,
                case_insensitive: true,
                action: Some("block".into()),
                ..Default::default()
            },
            waf::CustomRuleSpec {
                id: "CR-ARG".into(),
                targets: vec!["arg:token".into()],
                pattern: "^magic$".into(),
                score: 10,
                action: Some("block".into()),
                ..Default::default()
            },
        ];
        let compiled = p.compile(None, None).unwrap();
        assert!(compiled.custom_prefilter.is_some());
        let tt = taint::TaintTable::new(64);
        let now = Instant::now();

        // Clean request stays on fast path and is allowed.
        let v_ok = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/api/v1/items", "", http::HeaderMap::new(), None),
            None,
            &tt,
            now,
        );
        assert_eq!(v_ok.effective_action, DefenseAction::Allow);

        // Anchored path rule matches.
        let v_p = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/internal/secret", "", http::HeaderMap::new(), None),
            None,
            &tt,
            now,
        );
        assert_eq!(v_p.effective_action, DefenseAction::Block);
        assert!(v_p.hits.iter().any(|h| h.id == "CR-PATH"));

        // Case-insensitive header rule matches (including HTML-entity decoded `&` in header).
        let mut h_ent = http::HeaderMap::new();
        h_ent.insert("x-probe", "EVIL&#45;SIG".parse().unwrap());
        let v_h = evaluate(
            &compiled,
            "r1",
            &make_req("GET", "/api/v1/items", "", h_ent, None),
            None,
            &tt,
            now,
        );
        assert_eq!(v_h.effective_action, DefenseAction::Block);
        assert!(v_h.hits.iter().any(|h| h.id == "CR-HDR"));

        // Anchored query arg rule matches via compound_anchored_mask fallback.
        let v_q = evaluate(
            &compiled,
            "r1",
            &make_req(
                "GET",
                "/api/v1/items",
                "a=1&token=magic",
                http::HeaderMap::new(),
                None,
            ),
            None,
            &tt,
            now,
        );
        assert_eq!(v_q.effective_action, DefenseAction::Block);
        assert!(v_q.hits.iter().any(|h| h.id == "CR-ARG"));

        // Verbose-mode `(?x)` regex containing `# ... [` comment before `^magic$` must still
        // fall back on compound fields (query args & JSON) and catch the match.
        let mut p_x = owasp_policy();
        p_x.waf.custom_rules = vec![waf::CustomRuleSpec {
            id: "CR-VERBOSE-X".into(),
            targets: vec!["arg:token".into(), "json:/token".into()],
            pattern: "(?x) # match [admin\n^magic$".into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        }];
        let c_x = p_x.compile(None, None).unwrap();
        let v_xq = evaluate(
            &c_x,
            "r1",
            &make_req(
                "GET",
                "/api/v1/items",
                "a=1&token=magic",
                http::HeaderMap::new(),
                None,
            ),
            None,
            &tt,
            now,
        );
        assert_eq!(v_xq.effective_action, DefenseAction::Block);
        assert!(v_xq.hits.iter().any(|h| h.id == "CR-VERBOSE-X"));
        let mut h_json = http::HeaderMap::new();
        h_json.insert("content-type", "application/json".parse().unwrap());
        let v_xj = evaluate(
            &c_x,
            "r1",
            &make_req(
                "POST",
                "/api/v1/items",
                "",
                h_json,
                Some(br#"{"token":"magic"}"#),
            ),
            None,
            &tt,
            now,
        );
        assert_eq!(v_xj.effective_action, DefenseAction::Block);
        assert!(v_xj.hits.iter().any(|h| h.id == "CR-VERBOSE-X"));
    }

    #[test]
    #[ignore]
    fn bench_decoy_packs_and_custom_rules_fast_path() {
        let mut p = owasp_policy();
        p.deception.decoy_packs = deception::ALL_DECOY_PACKS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        p.waf.custom_rules.push(waf::CustomRuleSpec {
            id: "CVE-2026-9999".into(),
            targets: vec!["path".into(), "header:user-agent".into()],
            pattern: "(?i)exploit-kit-v9".into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        });
        let compiled = p.compile(None, None).unwrap();
        let tt = taint::TaintTable::new(4096);
        let mut hm = http::HeaderMap::new();
        hm.insert(
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/124.0.0.0"
                .parse()
                .unwrap(),
        );
        hm.insert("content-type", "application/json".parse().unwrap());
        let req = make_req(
            "POST",
            "/api/v1/items",
            "",
            hm,
            Some(br#"{"tenant":"acme","items":[1,2,3],"page":1,"status":"active"}"#),
        );
        let now = Instant::now();
        assert!(
            fast_check_clean(&compiled, &req, None),
            "benign request with decoy packs + custom rule must hit fast_check_clean"
        );
        let iters = 200_000usize;
        let t0 = Instant::now();
        let mut allowed = 0usize;
        for _ in 0..iters {
            let v = evaluate(&compiled, "r1", &req, None, &tt, now);
            if v.effective_action == DefenseAction::Allow {
                allowed += 1;
            }
        }
        let dt = t0.elapsed();
        assert_eq!(allowed, iters);
        println!(
            "defense_decoy_packs_plus_custom_rule_clean: {:.1} ns/op ({:.0} ops/s)",
            dt.as_nanos() as f64 / iters as f64,
            iters as f64 / dt.as_secs_f64()
        );
    }
}
