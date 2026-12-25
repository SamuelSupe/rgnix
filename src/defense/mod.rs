//! Unified L1 Fast-Path WAF + Active Honeypot Defense Engine (`src/defense/`).

pub mod cli;
pub mod deception;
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
];

pub fn merge_body_inspection(a: Inspection, b: Inspection) -> Inspection {
    match (a, b) {
        (Inspection::Off, x) | (x, Inspection::Off) => x,
        (Inspection::Prefix(x), Inspection::Prefix(y)) => Inspection::Prefix(x.max(y)),
        (Inspection::Full(x), Inspection::Full(y))
        | (Inspection::Full(x), Inspection::Prefix(y))
        | (Inspection::Prefix(y), Inspection::Full(x)) => Inspection::Full(x.max(y)),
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
        sync::Mutex,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    const REDACTED: &str = "authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-session-token";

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
            Self(Mutex::new((Instant::now(), 100.0)))
        }
    }
    impl ForensicLimiter {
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
        let opt_s = [
            (
                "url.query",
                (!req.query.is_empty()).then(|| truncate_utf8(&req.query, 1024)),
            ),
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
        if pol.capture_headers {
            let mut out = String::new();
            for (n, val) in req.headers.iter() {
                let red = !v.capture_credentials
                    && REDACTED.split('|').any(|x| x.eq_ignore_ascii_case(n));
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
            if !out.is_empty() {
                attrs.push(kvs("rgnix.defense.headers", &out));
            }
        }
        if pol.max_body_preview_bytes > 0
            && let Some(body) = &req.body
            && !body.bytes.is_empty()
        {
            let n = body.bytes.len().min(pol.max_body_preview_bytes);
            attrs.push(kvs(
                "rgnix.defense.body_preview",
                &String::from_utf8_lossy(&body.bytes[..n]),
            ));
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
pub struct TaintPolicy {
    pub enabled: bool,
    pub scope: taint::TaintScope,
    pub inherit_gateway_taint: bool,
    pub ttl: String,
    pub trap_score: u32,
    pub ban_score: u32,
    pub xdp_ban: XdpBanPolicy,
}
impl Default for TaintPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            scope: taint::TaintScope::Gateway,
            inherit_gateway_taint: false,
            ttl: "30m".into(),
            trap_score: 10,
            ban_score: 25,
            xdp_ban: Default::default(),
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
        let skip = ["image/", "video/", "audio/", "application/octet-stream"];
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
    pub extra_headers: Vec<String>,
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
            extra_headers: vec![],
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

impl DefensePolicy {
    pub fn digest(&self) -> Result<String> {
        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }

    pub fn validate(&self) -> Result<()> {
        let (t, w) = (&self.taint, &self.waf);
        ensure!(self.bypass_cidrs.len() <= 64, "bypassCidrs max 64");
        for raw in &self.bypass_cidrs {
            let net: IpNet = raw
                .parse()
                .with_context(|| format!("invalid CIDR {raw:?}"))?;
            ensure!(net.prefix_len() > 0, "catch-all bypassCidr {raw:?}");
        }
        let max_ttl = Duration::from_secs(30 * 86_400);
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
        let ok_len = w.extra_headers.len() <= 16
            && w.custom_rules.len() <= waf::MAX_CUSTOM_RULES
            && w.exclusions.len() <= waf::MAX_EXCLUSIONS;
        ensure!(ok_len, "waf list limit exceeded");
        for h in &w.extra_headers {
            http::header::HeaderName::from_bytes(h.as_bytes())?;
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
            let rs: BTreeSet<_> = gww.rulesets.iter().chain(&rtw.rulesets).cloned().collect();
            m.waf.rulesets = rs.into_iter().collect();
            m.waf.paranoia_level = gww.paranoia_level.max(rtw.paranoia_level);
        } else {
            m.bypass_cidrs = gw.bypass_cidrs.clone();
            for c in &rt.bypass_cidrs {
                if !m.bypass_cidrs.contains(c) {
                    m.bypass_cidrs.push(c.clone());
                }
            }
            if m.waf.rulesets.is_empty() {
                m.waf.rulesets = gw.waf.rulesets.clone();
            }
        }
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
        let extra = w
            .extra_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .filter(|h| !waf::is_default_inspected_header(h))
            .collect();
        let cidrs = self
            .bypass_cidrs
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<_, _>>()?;
        let custom_rules = w
            .custom_rules
            .iter()
            .cloned()
            .map(waf::CompiledCustomRule::compile)
            .collect::<Result<_>>()?;
        let body_inspection = if self.mode == DefenseMode::Off {
            Inspection::Off
        } else {
            w.body_inspect.to_inspection()?
        };
        Ok(Arc::new(CompiledDefense {
            policy: self.clone(),
            digest: self.digest()?,
            bypass_cidrs: cidrs,
            taint_ttl: crate::config::duration(&t.ttl)?,
            xdp_ban_ttl: crate::config::duration(&t.xdp_ban.ttl)?,
            body_inspection,
            enabled_rulesets: RulesetMask::from_names(&w.rulesets)?,
            custom_rules,
            extra_headers_lower: extra,
            skip_ct_lower,
            fast_json_ct,
            decoy_index: deception::DecoyIndex::build(&self.deception.decoys),
            has_skip_body_exclusions: w.exclusions.iter().any(|e| e.skip_body),
            honeypot_backend_key: hp.or_else(|| self.deception.honeypot_backend.clone()),
            forensic_mirror_key: fm.or_else(|| self.forensic.mirror_backend.clone()),
            forensic_limiter: forensic::ForensicLimiter::default(),
        }))
    }
}

pub struct CompiledDefense {
    pub policy: DefensePolicy,
    pub digest: String,
    pub bypass_cidrs: Vec<IpNet>,
    pub taint_ttl: Duration,
    pub xdp_ban_ttl: Duration,
    pub body_inspection: Inspection,
    pub enabled_rulesets: RulesetMask,
    pub custom_rules: Vec<waf::CompiledCustomRule>,
    pub extra_headers_lower: Vec<String>,
    pub skip_ct_lower: Vec<String>,
    pub fast_json_ct: bool,
    pub decoy_index: deception::DecoyIndex,
    pub has_skip_body_exclusions: bool,
    pub honeypot_backend_key: Option<String>,
    pub forensic_mirror_key: Option<String>,
    pub forensic_limiter: forensic::ForensicLimiter,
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
    #[inline]
    pub fn skip_body_for_path(&self, path: &str) -> bool {
        self.has_skip_body_exclusions
            && self
                .policy
                .waf
                .exclusions
                .iter()
                .any(|e| e.skip_body && e.matches_path(path))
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
fn classify_body(c: &CompiledDefense, path: &str, ct: &[u8]) -> BodyKind {
    if c.body_inspection == Inspection::Off || c.skip_body_for_path(path) {
        return BodyKind::Skip;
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
    scores: [[u32; 8]; 5],
    custom_scores: Vec<((u8, u16), u32)>,
    custom_act: Option<DefenseAction>,
    hits: Vec<RuleHit>,
    tags: TagMask,
}

impl<'a> EvalState<'a> {
    #[inline]
    fn excluded(&self, k: FieldKind, t: &str, rs: &str, id: &str) -> bool {
        self.c
            .policy
            .waf
            .exclusions
            .iter()
            .any(|e| e.matches_field(self.path, k, t) && e.excludes_rule(rs, id))
    }
    fn hit(&mut self, k: FieldKind, rs: usize, id: String, sc: u32, t: &str, s: &str) {
        self.scores[k.cat_idx()][rs] = self.scores[k.cat_idx()][rs].max(sc);
        self.tags.set_idx(rs);
        let (ruleset, severity) = (waf::ALL_RULESETS[rs].into(), Severity::from_score(sc));
        let sample = truncate_utf8(s, 200).into();
        self.hits.push(RuleHit {
            id,
            ruleset,
            severity,
            score: sc,
            field: t.into(),
            sample,
        });
    }
    fn inspect(&mut self, k: FieldKind, target: &str, raw: &str, mode: CleanMode, dirty: bool) {
        if raw.is_empty() {
            return;
        }
        let val = truncate_utf8(raw, waf::MAX_FIELD_BYTES);
        let has_c = !self.c.custom_rules.is_empty();
        if !dirty && !has_c && waf::is_strictly_clean(val.as_bytes(), mode, self.e) {
            return;
        }
        let need_n = !has_c || val.as_bytes().iter().any(|b| b"%&+/\0".contains(b));
        let norm = need_n.then(|| waf::normalize_bounded(val, k.plus_as_space()));
        let dec = norm.as_ref().map_or(val, |n| n.decoded.as_ref());

        // Custom rules match raw & decoded; severity lattice prevents `observe` downgrade (BUG-3).
        if has_c {
            for (ci, r) in self.c.custom_rules.iter().enumerate() {
                if !r.matches_target(k, target) || self.excluded(k, target, "custom", &r.spec.id) {
                    continue;
                }
                if r.regex.is_match(val) || (dec != val && r.regex.is_match(dec)) {
                    let key = (k.cat_idx() as u8, ci as u16);
                    if let Some(s) = self.custom_scores.iter_mut().find(|(x, _)| *x == key) {
                        s.1 = s.1.max(r.spec.score);
                    } else {
                        self.custom_scores.push((key, r.spec.score));
                    }
                    self.tags.insert("custom");
                    let sample = truncate_utf8(dec, 200).into();
                    self.hits.push(RuleHit {
                        id: r.spec.id.clone(),
                        ruleset: "custom".into(),
                        severity: r.spec.severity,
                        score: r.spec.score,
                        field: target.into(),
                        sample,
                    });
                    if let Some(a) = r.parsed_action {
                        self.custom_act = Some(self.custom_act.map_or(a, |cur| cur.max(a)));
                    }
                }
            }
            if !dirty && waf::is_strictly_clean(val.as_bytes(), mode, self.e) {
                return;
            }
        }
        let norm = norm.unwrap_or_else(|| waf::normalize_bounded(val, k.plus_as_space()));
        let (dec, fld) = (norm.decoded.as_ref(), norm.sql_folded.as_ref());
        let (rs, pl) = (self.c.enabled_rulesets, self.c.policy.waf.paranoia_level);
        if norm.double_encoded && pl >= 2 {
            self.tags.insert("double_encoding");
            self.hit(k, 2, "WAF-EVASION-001".into(), 4, target, val);
        }
        if rs.has_bit(RulesetMask::SQLI)
            && !self.excluded(k, target, "sqli", "WAF-SQLI-LEX")
            && let Some(h) = waf::detect_sqli_with_comments(fld, dec)
        {
            self.hit(
                k,
                0,
                format!("WAF-SQLI-LEX:{}", h.fingerprint),
                h.severity_score,
                target,
                dec,
            );
        }
        if rs.has_bit(RulesetMask::XSS)
            && !self.excluded(k, target, "xss", "WAF-XSS-LEX")
            && let Some(h) = waf::detect_xss(dec)
        {
            self.hit(
                k,
                1,
                format!("WAF-XSS-LEX:{}", h.kind),
                h.severity_score,
                target,
                dec,
            );
        }
        let cb = 1u8 << k.cat_idx();
        for idx in self.e.regex_set.matches(fld) {
            let r = &waf::BUILTIN_REGEX_RULES[idx];
            if r.pl <= pl
                && rs.has_bit(1 << r.rs)
                && (r.cm & cb) != 0
                && !self.excluded(k, target, waf::ALL_RULESETS[r.rs], r.id)
            {
                self.hit(k, r.rs, r.id.into(), r.score, target, dec);
            }
        }
    }
    fn inspect_form(&mut self, bytes: &[u8], k: FieldKind, pfx: &str, hpp_hit: bool) {
        for (i, (key, val)) in url::form_urlencoded::parse(bytes).enumerate() {
            if i >= waf::MAX_EXTRACTED_FIELDS {
                self.tags.insert("hpp_overflow");
                if hpp_hit {
                    self.hit(
                        FieldKind::QueryRaw,
                        7,
                        "WAF-PROTO-001".into(),
                        6,
                        "query",
                        "parameter count exceeded 128",
                    );
                } else {
                    self.scores[4][7] = self.scores[4][7].max(6);
                }
                break;
            }
            if !val.is_empty() {
                self.inspect(k, &format!("{pfx}:{key}"), &val, CleanMode::Plain, false);
            }
        }
    }
    fn walk_json(
        &mut self,
        val: &serde_json::Value,
        ptr: &mut String,
        depth: usize,
        seen: &mut usize,
    ) {
        if depth > waf::MAX_JSON_DEPTH || *seen >= waf::MAX_EXTRACTED_FIELDS {
            return;
        }
        match val {
            serde_json::Value::String(s) if !s.is_empty() => {
                *seen += 1;
                let t = if ptr.is_empty() {
                    Cow::Borrowed("json:/")
                } else {
                    Cow::Owned(format!("json:{ptr}"))
                };
                self.inspect(FieldKind::Json, &t, s, CleanMode::Plain, false);
            }
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if *seen >= waf::MAX_EXTRACTED_FIELDS {
                        break;
                    }
                    let sv = ptr.len();
                    ptr.push('/');
                    for ch in k.chars() {
                        match ch {
                            '~' => ptr.push_str("~0"),
                            '/' => ptr.push_str("~1"),
                            _ => ptr.push(ch),
                        }
                    }
                    self.walk_json(v, ptr, depth + 1, seen);
                    ptr.truncate(sv);
                }
            }
            serde_json::Value::Array(arr) => {
                for (i, v) in arr.iter().enumerate() {
                    if *seen >= waf::MAX_EXTRACTED_FIELDS {
                        break;
                    }
                    let sv = ptr.len();
                    let _ = std::fmt::Write::write_fmt(ptr, format_args!("/{i}"));
                    self.walk_json(v, ptr, depth + 1, seen);
                    ptr.truncate(sv);
                }
            }
            _ => {}
        }
    }
}

#[cold]
#[inline(never)]
fn evaluate_slow_waf(
    c: &CompiledDefense,
    req: &RequestData,
    raw_uri: Option<&str>,
    v: &mut DefenseVerdict,
) -> (u32, Option<DefenseAction>) {
    let (e, has_c) = (BuiltinEngine::global(), !c.custom_rules.is_empty());
    let mut st = EvalState {
        c,
        e,
        path: &req.path,
        scores: [[0; 8]; 5],
        custom_scores: Vec::new(),
        custom_act: None,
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
        st.inspect(
            FieldKind::QueryRaw,
            "query",
            &req.query,
            CleanMode::Plain,
            !has_c,
        );
        st.inspect_form(req.query.as_bytes(), FieldKind::QueryArg, "arg", true);
    }
    let (mut ct_hdr, chk_scan) = (None, c.enabled_rulesets.has_bit(RulesetMask::SCANNER));
    req.headers.visit_all(|name, val| {
        if name == "content-type" {
            ct_hdr = Some(val);
        }
        if val.is_empty() {
            return;
        }
        let ua_hit = name == "user-agent"
            && chk_scan
            && waf::ua_might_be_scanner(val.as_bytes())
            && e.scanner_ua.is_match(val);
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
                for part in val.split(';').take(waf::MAX_EXTRACTED_FIELDS) {
                    if let Some((ck, cv)) = part.trim().split_once('=')
                        && !cv.trim().is_empty()
                    {
                        st.inspect(
                            FieldKind::Cookie,
                            &format!("cookie:{}", ck.trim()),
                            cv.trim(),
                            CleanMode::Plain,
                            false,
                        );
                    }
                }
            }
        } else {
            st.inspect(
                FieldKind::Header,
                &format!("header:{name}"),
                val,
                CleanMode::Header,
                false,
            );
        }
    });
    if let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        let ct = ct_hdr.unwrap_or("").as_bytes();
        match classify_body(c, &req.path, ct) {
            BodyKind::Skip => {}
            BodyKind::Json if has_c || !waf::is_strictly_clean(&body.bytes, CleanMode::Json, e) => {
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body.bytes) {
                    st.walk_json(&val, &mut String::new(), 0, &mut 0);
                } else if let Ok(txt) = std::str::from_utf8(&body.bytes) {
                    st.inspect(FieldKind::BodyRaw, "body", txt, CleanMode::Plain, !has_c);
                }
            }
            BodyKind::Form
                if has_c || !waf::is_strictly_clean(&body.bytes, CleanMode::Query, e) =>
            {
                st.inspect_form(&body.bytes, FieldKind::FormArg, "form", false);
            }
            BodyKind::Multipart => {
                let lim = body.bytes.len().min(32 * 1024);
                for line in String::from_utf8_lossy(&body.bytes[..lim])
                    .lines()
                    .take(waf::MAX_EXTRACTED_FIELDS)
                {
                    let lb = line.as_bytes();
                    let cd =
                        lb.len() >= 20 && lb[..20].eq_ignore_ascii_case(b"content-disposition:");
                    let cth = lb.len() >= 13 && lb[..13].eq_ignore_ascii_case(b"content-type:");
                    if cd || cth {
                        st.inspect(
                            FieldKind::BodyRaw,
                            "body:multipart_header",
                            truncate_utf8(line, 1024),
                            CleanMode::Header,
                            false,
                        );
                    }
                }
            }
            BodyKind::Raw => {
                if let Ok(txt) = std::str::from_utf8(&body.bytes) {
                    st.inspect(FieldKind::BodyRaw, "body", txt, CleanMode::Plain, false);
                }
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
        v.details_mut().hits = st.hits;
    }
    (sc, st.custom_act)
}

#[inline]
fn fast_check_clean(c: &CompiledDefense, req: &RequestData, raw_uri: Option<&str>) -> bool {
    let mut fields: [std::mem::MaybeUninit<(&[u8], CleanMode)>; 16] =
        [const { std::mem::MaybeUninit::uninit() }; 16];
    let (mut nf, mut ovf) = (0usize, false);
    macro_rules! push_f {
        ($b:expr, $m:expr) => {
            if nf < 16 {
                fields[nf].write(($b, $m));
                nf += 1;
            } else {
                ovf = true;
            }
        };
    }
    let pb = req.path.as_bytes();
    push_f!(pb, CleanMode::Plain);
    if let Some(raw) = raw_uri {
        let rb = raw.as_bytes();
        let same = rb.len() >= pb.len()
            && &rb[..pb.len()] == pb
            && rb.get(pb.len()).is_none_or(|&x| x == b'?');
        if !same {
            let rp = raw.split_once('?').map_or(raw, |(p, _)| p);
            if !rp.is_empty() {
                push_f!(rp.as_bytes(), CleanMode::Plain);
            }
        }
    }
    if !req.query.is_empty() {
        push_f!(req.query.as_bytes(), CleanMode::Query);
    }
    let (mut ct_hdr, mut ua_chk): (Option<&str>, Option<&[u8]>) = (None, None);
    let (chk_s, has_ex) = (
        c.enabled_rulesets.has_bit(RulesetMask::SCANNER),
        !c.extra_headers_lower.is_empty(),
    );
    req.headers.visit_all(|name, val| {
        let nb = name.as_bytes();
        if val.is_empty() {
            if nb.len() == 12 && name == "content-type" {
                ct_hdr = Some(val);
            }
            return;
        }
        let m = match (nb.len(), nb.first().copied().unwrap_or(0)) {
            (6, b'c') if name == "cookie" => Some(CleanMode::Cookie),
            (7, b'r') if name == "referer" => Some(CleanMode::Header),
            (10, b'u') if name == "user-agent" => {
                if chk_s {
                    ua_chk = Some(val.as_bytes());
                }
                Some(CleanMode::Header)
            }
            (12, b'c') if name == "content-type" => {
                ct_hdr = Some(val);
                Some(CleanMode::Header)
            }
            _ if waf::is_default_inspected_header(name)
                || (has_ex && c.extra_headers_lower.iter().any(|h| h == name)) =>
            {
                Some(CleanMode::Header)
            }
            _ => None,
        };
        if let Some(cm) = m {
            push_f!(val.as_bytes(), cm);
        }
    });
    if !ovf
        && let Some(body) = &req.body
        && !body.bytes.is_empty()
    {
        match classify_body(c, &req.path, ct_hdr.unwrap_or("").as_bytes()) {
            BodyKind::Skip => {}
            BodyKind::Json => push_f!(&body.bytes, CleanMode::Json),
            BodyKind::Form => push_f!(&body.bytes, CleanMode::Query),
            BodyKind::Multipart => return false,
            BodyKind::Raw => push_f!(&body.bytes, CleanMode::Plain),
        }
    }
    if ovf {
        return false;
    }
    let slice =
        unsafe { std::slice::from_raw_parts(fields.as_ptr().cast::<(&[u8], CleanMode)>(), nf) };
    waf::fast_scan_request(slice, ua_chk, BuiltinEngine::global())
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
        ip.and_then(|ip| tt.lookup(ip, rh, scope, inh, now))
    } else {
        None
    };
    let decoy = c.decoy_index.might_match(&req.path, &req.query);
    let fc = !decoy
        && c.custom_rules.is_empty()
        && !c.enabled_rulesets.is_empty()
        && fast_check_clean(c, req, raw);
    if fc && rec.is_none() {
        return clean();
    }
    evaluate_slow(c, rid, req, raw, tt, now, ip_cache, rec, decoy, fc)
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
    mut ip_cache: Option<Option<IpAddr>>,
    rec: Option<taint::TaintRecord>,
    decoy: bool,
    already_clean: bool,
) -> DefenseVerdict {
    use deception::DecoyAction as DecA;
    use taint::{TaintLevel as TL, TaintScope as TS};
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
        for d in &c.policy.deception.decoys {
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
                    det.decoy_reply = Some(d.build_reply());
                }
                (d_pts, d_act) = (d.taint_points, Some(d.action));
                break;
            }
        }
    }
    let run_waf = d_act.is_none()
        && !already_clean
        && (!c.enabled_rulesets.is_empty() || !c.custom_rules.is_empty());
    let (w_sc, c_act) = if run_waf {
        evaluate_slow_waf(c, req, raw, &mut v)
    } else {
        (0, None)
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
        && (v.request_score > 0 || d_act.is_some());
    if write_t
        && let Some(ip) = *ip_cache.get_or_insert_with(|| taint::parse_ip_fast(&req.remote_addr))
    {
        let ml = match d_act {
            Some(DecA::Ban) => TL::Banned,
            Some(_) => TL::Trapped,
            None if dec == DefenseAction::Block => TL::Banned,
            None if dec == DefenseAction::Honeypot => TL::Trapped,
            None => TL::Suspicious,
        };
        let rsn = v
            .decoy_name
            .as_deref()
            .or_else(|| v.hits.first().map(|h| h.ruleset.as_str()))
            .unwrap_or("defense")
            .to_owned();
        let rh = if scope == TS::Route {
            taint::route_hash(rid)
        } else {
            0
        };
        let t = &c.policy.taint;
        let u = tt.record(
            ip,
            rh,
            scope,
            v.request_score,
            ml,
            t.trap_score,
            t.ban_score,
            c.taint_ttl,
            &rsn,
            now,
        );
        (v.taint_level, v.taint_evicted) = (u.level, u.evicted);
        if u.should_emit_xdp_ban && t.xdp_ban.enabled && scope == TS::Gateway {
            v.should_emit_xdp_ban = true;
            v.details_mut().xdp_ban_reason = Some(format!("defense:{rsn}"));
        }
    }
    v.forensic_triggered = !v.hits.is_empty() || v.action != DefenseAction::Allow;
    v
}
