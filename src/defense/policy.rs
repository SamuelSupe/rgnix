//! Defense policy schema, validation, locked Gateway/Route monotonic merge, and compiled templates.

use super::{
    DefenseMode, deception, forensic, gossip,
    inspect::{BodyKind, CustomFastPrefilter, classify_body},
    kya, shadow, taint,
    waf::{self, BuiltinEngine, RulesetMask},
};
use crate::{body::Inspection, script::RequestData};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};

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
    /// Optional threshold of `400`/`422` validation errors per window signaling parameter fuzzing (0 = disabled).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub validation_error_threshold: u32,
    pub taint_points: u32,
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn is_default_kya(k: &kya::KyaPolicy) -> bool {
    *k == kya::KyaPolicy::default()
}
fn is_default_scanner_allowlist(s: &kya::ScannerAllowlistPolicy) -> bool {
    *s == kya::ScannerAllowlistPolicy::default()
}
impl Default for ResponseFeedbackPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            window_secs: 60,
            not_found_threshold: 20,
            auth_fail_threshold: 10,
            validation_error_threshold: 0,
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
                && self.auth_fail_threshold <= 10_000
                && self.validation_error_threshold <= 10_000,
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
    /// Optional distinct WAF ruleset count within TTL that immediately escalates actor to `Trapped` (0 = disabled).
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub multi_class_trap_threshold: u8,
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
            multi_class_trap_threshold: 0,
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
            (1..=crate::body::max_inspect_bytes()).contains(&self.max_bytes),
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StaleAction {
    #[default]
    Retain,
    FailClosed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct FreshnessPolicy {
    pub max_stale_seconds: u64,
    pub on_stale: StaleAction,
}

impl FreshnessPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.on_stale == StaleAction::FailClosed {
            ensure!(
                (10..=86_400).contains(&self.max_stale_seconds),
                "freshness.maxStaleSeconds must be 10..=86400 when onStale is failClosed"
            );
        } else {
            ensure!(
                self.max_stale_seconds <= 86_400,
                "freshness.maxStaleSeconds must be <= 86400"
            );
        }
        Ok(())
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
    #[serde(default, skip_serializing_if = "is_default_kya")]
    pub kya: kya::KyaPolicy,
    #[serde(default, skip_serializing_if = "is_default_scanner_allowlist")]
    pub scanner_allowlist: kya::ScannerAllowlistPolicy,
    pub taint: TaintPolicy,
    pub waf: WafPolicy,
    pub deception: deception::DeceptionPolicy,
    pub forensic: forensic::ForensicPolicy,
    pub freshness: FreshnessPolicy,
}
impl Default for DefensePolicy {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Off,
            locked: false,
            allow_route_exclusions: true,
            allow_route_taint_isolation: true,
            bypass_cidrs: vec![],
            kya: Default::default(),
            scanner_allowlist: Default::default(),
            taint: Default::default(),
            waf: Default::default(),
            deception: Default::default(),
            forensic: Default::default(),
            freshness: Default::default(),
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

fn honeypot_fallback_rank(fb: deception::HoneypotFallback) -> u8 {
    match fb {
        deception::HoneypotFallback::Decoy => 0,
        deception::HoneypotFallback::Tarpit => 1,
        deception::HoneypotFallback::Block => 2,
    }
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
        let canon = crate::identity::canonical_net(net);
        ensure!(canon.prefix_len() > 0, "catch-all {label} {raw:?}");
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
            t.multi_class_trap_threshold <= 8,
            "taint.multiClassTrapThreshold must be 0..=8"
        );
        self.kya.validate()?;
        self.scanner_allowlist.validate()?;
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
        let max_rules = waf::max_custom_rules();
        let max_excl = waf::max_exclusions();
        let ok_len = w.extra_headers.len() <= 16
            && w.custom_rules.len() <= max_rules
            && w.exclusions.len() <= max_excl;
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
        self.forensic.validate()?;
        self.freshness.validate()
    }

    /// Merges Gateway baseline with Route override, enforcing full monotonicity when `gw.locked` (BUG-2).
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
            for ex in &rtw.exclusions {
                let broad_path = ex.path_prefix.as_deref().is_none_or(|p| p == "/");
                let has_wildcard_ruleset = ex.rulesets.iter().any(|r| r == "*");
                let wildcard_rules =
                    has_wildcard_ruleset || (ex.rulesets.is_empty() && ex.rule_ids.is_empty());
                let wildcard_target = ex.target.as_deref().is_none_or(|t| t == "*");
                lock(
                    !has_wildcard_ruleset,
                    "route exclusion cannot use wildcard ruleset \"*\" under locked Gateway",
                )?;
                lock(
                    !(ex.skip_body && broad_path),
                    "route exclusion cannot set skipBody on \"/\" or unset pathPrefix under locked Gateway",
                )?;
                lock(
                    !(wildcard_rules && wildcard_target && !ex.skip_body),
                    "route exclusion cannot use catch-all exclusion without target or rulesets/ruleIds under locked Gateway",
                )?;
                lock(
                    !(broad_path && wildcard_rules && !ex.skip_body),
                    "route exclusion on \"/\" or unset pathPrefix must specify rulesets or ruleIds under locked Gateway",
                )?;
            }
            let iso_ok = gw.allow_route_taint_isolation
                || rtt.scope != taint::TaintScope::Route
                || gt.scope != taint::TaintScope::Gateway;
            lock(iso_ok, "route taint isolation disallowed")?;
            lock(
                !(gt.xdp_ban.enabled && rtt.scope == taint::TaintScope::Route),
                "route scope cannot disable locked taint.xdpBan",
            )?;
            lock(rtt.enabled || !gt.enabled, "route cannot disable taint")?;
            if gt.inherit_gateway_taint
                || (gt.enabled
                    && gt.scope == taint::TaintScope::Gateway
                    && m.taint.scope == taint::TaintScope::Route)
            {
                m.taint.inherit_gateway_taint = true;
            }
            if gt.xdp_ban.enabled {
                lock(
                    rtt.xdp_ban.enabled || rtt.xdp_ban == Default::default(),
                    "route cannot disable locked taint.xdpBan",
                )?;
                if !rtt.xdp_ban.enabled {
                    m.taint.xdp_ban = gt.xdp_ban.clone();
                } else if crate::config::duration(&rtt.xdp_ban.ttl)?
                    < crate::config::duration(&gt.xdp_ban.ttl)?
                {
                    lock(
                        rtt.xdp_ban.ttl == "15m",
                        "route cannot shorten locked taint.xdpBan.ttl",
                    )?;
                    m.taint.xdp_ban.ttl = gt.xdp_ban.ttl.clone();
                }
            }
            lock(
                rt.bypass_cidrs.iter().all(|c| gw.bypass_cidrs.contains(c)),
                "route cannot add bypassCidr",
            )?;
            m.bypass_cidrs = gw.bypass_cidrs.clone();
            lock(
                !rt.kya.enabled
                    || (gw.kya.enabled && rt.kya.keys.iter().all(|k| gw.kya.keys.contains(k))),
                "route cannot enable or add KYA bypass keys under locked Gateway",
            )?;
            m.kya = gw.kya.clone();
            lock(
                rt.scanner_allowlist
                    .cidrs
                    .iter()
                    .all(|c| gw.scanner_allowlist.cidrs.contains(c))
                    && rt
                        .scanner_allowlist
                        .tokens
                        .iter()
                        .all(|t| gw.scanner_allowlist.tokens.contains(t))
                    && rt
                        .scanner_allowlist
                        .token_envs
                        .iter()
                        .all(|e| gw.scanner_allowlist.token_envs.contains(e))
                    && rt
                        .scanner_allowlist
                        .token_secret_refs
                        .iter()
                        .all(|r| gw.scanner_allowlist.token_secret_refs.contains(r)),
                "route cannot add scannerAllowlist entries under locked Gateway",
            )?;
            m.scanner_allowlist = gw.scanner_allowlist.clone();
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
                    if gt.response_feedback.validation_error_threshold > 0 {
                        if rtt.response_feedback.validation_error_threshold == 0 {
                            m.taint.response_feedback.validation_error_threshold =
                                gt.response_feedback.validation_error_threshold;
                        } else {
                            lock(
                                rtt.response_feedback.validation_error_threshold
                                    <= gt.response_feedback.validation_error_threshold,
                                "route cannot relax locked taint.responseFeedback.validationErrorThreshold",
                            )?;
                            m.taint.response_feedback.validation_error_threshold = gt
                                .response_feedback
                                .validation_error_threshold
                                .min(rtt.response_feedback.validation_error_threshold);
                        }
                    }
                    m.taint.response_feedback.taint_points = gt
                        .response_feedback
                        .taint_points
                        .max(rtt.response_feedback.taint_points);
                }
            }
            if gt.multi_class_trap_threshold > 0 {
                if rtt.multi_class_trap_threshold == 0 {
                    m.taint.multi_class_trap_threshold = gt.multi_class_trap_threshold;
                } else {
                    lock(
                        rtt.multi_class_trap_threshold <= gt.multi_class_trap_threshold,
                        "route cannot relax locked taint.multiClassTrapThreshold",
                    )?;
                    m.taint.multi_class_trap_threshold = gt
                        .multi_class_trap_threshold
                        .min(rtt.multi_class_trap_threshold);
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
            m.deception.watermark_credentials =
                gw.deception.watermark_credentials || rt.deception.watermark_credentials;
            if gw.deception.timing.is_enabled() {
                let def_tm = deception::DeceptionTimingConfig::default();
                lock(
                    rt.deception.timing.is_enabled() || rt.deception.timing == def_tm,
                    "route cannot disable locked deception.timing",
                )?;
                if !rt.deception.timing.is_enabled() {
                    m.deception.timing = gw.deception.timing;
                } else {
                    if rt.deception.timing.min_ms < gw.deception.timing.min_ms {
                        lock(
                            rt.deception.timing.min_ms == def_tm.min_ms,
                            "route cannot lower locked deception.timing.minMs",
                        )?;
                        m.deception.timing.min_ms = gw.deception.timing.min_ms;
                    }
                    if rt.deception.timing.max_ms < gw.deception.timing.max_ms {
                        lock(
                            rt.deception.timing.max_ms == def_tm.max_ms,
                            "route cannot lower locked deception.timing.maxMs",
                        )?;
                        m.deception.timing.max_ms = gw.deception.timing.max_ms;
                    }
                    if m.deception.timing.max_ms < m.deception.timing.min_ms {
                        m.deception.timing.max_ms = m.deception.timing.min_ms;
                    }
                }
            }
            if gw.deception.labyrinth.enabled {
                let def_lb = shadow::LabyrinthSpec::default();
                lock(
                    rt.deception.labyrinth.enabled || rt.deception.labyrinth == def_lb,
                    "route cannot disable locked deception.labyrinth",
                )?;
                if !rt.deception.labyrinth.enabled {
                    m.deception.labyrinth = gw.deception.labyrinth.clone();
                } else {
                    let (gl, rl, ml) = (
                        &gw.deception.labyrinth,
                        &rt.deception.labyrinth,
                        &mut m.deception.labyrinth,
                    );
                    if rl.max_pages < gl.max_pages {
                        lock(
                            rl.max_pages == def_lb.max_pages,
                            "route cannot shrink locked deception.labyrinth.maxPages",
                        )?;
                        ml.max_pages = gl.max_pages;
                    }
                    if rl.taint_points < gl.taint_points {
                        lock(
                            rl.taint_points == def_lb.taint_points,
                            "route cannot lower locked deception.labyrinth.taintPoints",
                        )?;
                        ml.taint_points = gl.taint_points;
                    }
                    if gl.tarpit_start_page > 0
                        && (rl.tarpit_start_page == 0
                            || rl.tarpit_start_page > gl.tarpit_start_page)
                    {
                        lock(
                            rl.tarpit_start_page == def_lb.tarpit_start_page,
                            "route cannot relax locked deception.labyrinth.tarpitStartPage",
                        )?;
                        ml.tarpit_start_page = gl.tarpit_start_page;
                    }
                    if gl.canary_cookie.is_some() && rl.canary_cookie.is_none() {
                        ml.canary_cookie = gl.canary_cookie.clone();
                    }
                    if !gl.paths.is_empty() || !rl.paths.is_empty() {
                        let gp = gl.effective_paths();
                        let rp = if rl.paths.is_empty() {
                            Vec::new()
                        } else {
                            rl.paths.clone()
                        };
                        let mut merged_paths = gp.clone();
                        extend_unique_strings(&mut merged_paths, &rp, false);
                        ml.paths = merged_paths;
                    }
                    if rl.item_template.is_none() && gl.item_template.is_some() {
                        ml.item_template = gl.item_template.clone();
                    }
                }
            }
            {
                let (gp, rp, mp) = (
                    &gw.deception.persona,
                    &rt.deception.persona,
                    &mut m.deception.persona,
                );
                if let Some(gw_pfx) = &gp.watermark_prefix {
                    lock(
                        rp.watermark_prefix.is_none()
                            || rp.watermark_prefix.as_ref() == Some(gw_pfx),
                        "route cannot override locked deception.persona.watermarkPrefix",
                    )?;
                    mp.watermark_prefix = Some(gw_pfx.clone());
                }
                if let Some(gw_cpfx) = &gp.canary_prefix {
                    lock(
                        rp.canary_prefix.is_none() || rp.canary_prefix.as_ref() == Some(gw_cpfx),
                        "route cannot override locked deception.persona.canaryPrefix",
                    )?;
                    mp.canary_prefix = Some(gw_cpfx.clone());
                }
                if let Some(gw_dom) = &gp.domain {
                    lock(
                        rp.domain.is_none() || rp.domain.as_ref() == Some(gw_dom),
                        "route cannot override locked deception.persona.domain",
                    )?;
                    mp.domain = Some(gw_dom.clone());
                }
                if let Some(gw_fb) = &gp.fallback_domain
                    && mp.fallback_domain.is_none()
                {
                    mp.fallback_domain = Some(gw_fb.clone());
                }
                if let Some(gw_cp) = &gp.cloud_provider {
                    lock(
                        rp.cloud_provider.is_none() || rp.cloud_provider.as_ref() == Some(gw_cp),
                        "route cannot override locked deception.persona.cloudProvider",
                    )?;
                    mp.cloud_provider = Some(gw_cp.clone());
                }
                if mp.regions.is_empty() && !gp.regions.is_empty() {
                    mp.regions = gp.regions.clone();
                }
                if mp.mcp_server_name.is_none() && gp.mcp_server_name.is_some() {
                    mp.mcp_server_name = gp.mcp_server_name.clone();
                }
                if mp.mcp_tools.is_empty() && !gp.mcp_tools.is_empty() {
                    mp.mcp_tools = gp.mcp_tools.clone();
                }
                if mp.graphql_type_name.is_none() && gp.graphql_type_name.is_some() {
                    mp.graphql_type_name = gp.graphql_type_name.clone();
                }
                if mp.graphql_query_field.is_none() && gp.graphql_query_field.is_some() {
                    mp.graphql_query_field = gp.graphql_query_field.clone();
                }
                let mut merged_vars = gp.custom_vars.clone();
                for (k, v) in &rp.custom_vars {
                    if let Some(gv) = gp.custom_vars.get(k) {
                        lock(
                            gv == v,
                            &format!(
                                "route cannot override locked deception.persona.customVars[{k:?}]"
                            ),
                        )?;
                    }
                    merged_vars.insert(k.clone(), v.clone());
                }
                mp.custom_vars = merged_vars;
            }
            if gw.deception.tarpit.enabled {
                let def_tp = deception::TarpitConfig::default();
                lock(
                    rt.deception.tarpit.enabled || rt.deception.tarpit == def_tp,
                    "route cannot disable locked deception.tarpit",
                )?;
                if !rt.deception.tarpit.enabled {
                    m.deception.tarpit = gw.deception.tarpit.clone();
                } else {
                    if rt.deception.tarpit.delay_ms < gw.deception.tarpit.delay_ms {
                        lock(
                            rt.deception.tarpit.delay_ms == def_tp.delay_ms,
                            "route cannot shorten locked deception.tarpit.delayMs",
                        )?;
                        m.deception.tarpit.delay_ms = gw.deception.tarpit.delay_ms;
                    }
                    if rt.deception.tarpit.max_duration_ms < gw.deception.tarpit.max_duration_ms {
                        lock(
                            rt.deception.tarpit.max_duration_ms == def_tp.max_duration_ms,
                            "route cannot shorten locked deception.tarpit.maxDurationMs",
                        )?;
                        m.deception.tarpit.max_duration_ms = gw.deception.tarpit.max_duration_ms;
                    }
                    if rt.deception.tarpit.drip_interval_ms < gw.deception.tarpit.drip_interval_ms {
                        lock(
                            rt.deception.tarpit.drip_interval_ms == def_tp.drip_interval_ms,
                            "route cannot shorten locked deception.tarpit.dripIntervalMs",
                        )?;
                        m.deception.tarpit.drip_interval_ms = gw.deception.tarpit.drip_interval_ms;
                    }
                    if rt.deception.tarpit.jitter_ms < gw.deception.tarpit.jitter_ms {
                        lock(
                            rt.deception.tarpit.jitter_ms == def_tp.jitter_ms,
                            "route cannot shorten locked deception.tarpit.jitterMs",
                        )?;
                        m.deception.tarpit.jitter_ms = gw.deception.tarpit.jitter_ms;
                    }
                    if rt.deception.tarpit.max_per_ip > gw.deception.tarpit.max_per_ip {
                        lock(
                            rt.deception.tarpit.max_per_ip == def_tp.max_per_ip,
                            "route cannot relax locked deception.tarpit.maxPerIp",
                        )?;
                        m.deception.tarpit.max_per_ip = gw.deception.tarpit.max_per_ip;
                    }
                }
            }
            lock(
                rt.forensic.otlp_enabled || !gw.forensic.otlp_enabled,
                "route cannot disable locked forensic.otlpEnabled",
            )?;
            lock(
                rt.forensic.capture_headers || !gw.forensic.capture_headers,
                "route cannot disable locked forensic.captureHeaders",
            )?;
            let def_f = forensic::ForensicPolicy::default();
            if rt.forensic.max_body_preview_bytes < gw.forensic.max_body_preview_bytes {
                lock(
                    rt.forensic.max_body_preview_bytes == def_f.max_body_preview_bytes,
                    "route cannot shrink locked forensic.maxBodyPreviewBytes",
                )?;
                m.forensic.max_body_preview_bytes = gw.forensic.max_body_preview_bytes;
            }
            if rt.forensic.max_events_per_second < gw.forensic.max_events_per_second {
                lock(
                    rt.forensic.max_events_per_second == 100,
                    "route cannot shrink locked forensic.maxEventsPerSecond",
                )?;
                m.forensic.max_events_per_second = gw.forensic.max_events_per_second;
            }
            lock(
                honeypot_fallback_rank(rt.deception.on_honeypot_unavailable)
                    >= honeypot_fallback_rank(gw.deception.on_honeypot_unavailable),
                "route cannot weaken locked deception.onHoneypotUnavailable",
            )?;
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
            if gw.freshness.on_stale == StaleAction::FailClosed {
                if rt.freshness.on_stale == StaleAction::Retain
                    && rt.freshness.max_stale_seconds == 0
                {
                    m.freshness = gw.freshness.clone();
                } else {
                    lock(
                        rt.freshness.on_stale == StaleAction::FailClosed,
                        "route cannot weaken locked freshness.onStale from failClosed to retain",
                    )?;
                    lock(
                        rt.freshness.max_stale_seconds <= gw.freshness.max_stale_seconds,
                        "route cannot extend locked freshness.maxStaleSeconds",
                    )?;
                    m.freshness.max_stale_seconds = gw
                        .freshness
                        .max_stale_seconds
                        .min(rt.freshness.max_stale_seconds);
                }
            }
        } else {
            m.bypass_cidrs = gw.bypass_cidrs.clone();
            extend_unique_strings(&mut m.bypass_cidrs, &rt.bypass_cidrs, false);
            if !m.kya.enabled && gw.kya.enabled {
                m.kya = gw.kya.clone();
            } else if m.kya.enabled && gw.kya.enabled {
                for gk in &gw.kya.keys {
                    if !m.kya.keys.iter().any(|rk| rk.key_id == gk.key_id) {
                        m.kya.keys.push(gk.clone());
                    }
                }
            }
            if !m.scanner_allowlist.is_active() && gw.scanner_allowlist.is_active() {
                m.scanner_allowlist = gw.scanner_allowlist.clone();
            } else if gw.scanner_allowlist.is_active() {
                if m.scanner_allowlist.header_name == kya::DEFAULT_SCANNER_HEADER
                    && gw.scanner_allowlist.header_name != kya::DEFAULT_SCANNER_HEADER
                {
                    m.scanner_allowlist.header_name = gw.scanner_allowlist.header_name.clone();
                }
                let mut cidrs = gw.scanner_allowlist.cidrs.clone();
                extend_unique_strings(&mut cidrs, &rt.scanner_allowlist.cidrs, false);
                m.scanner_allowlist.cidrs = cidrs;
                let mut tokens = gw.scanner_allowlist.tokens.clone();
                extend_unique_strings(&mut tokens, &rt.scanner_allowlist.tokens, false);
                m.scanner_allowlist.tokens = tokens;
                let mut token_envs = gw.scanner_allowlist.token_envs.clone();
                extend_unique_strings(&mut token_envs, &rt.scanner_allowlist.token_envs, false);
                m.scanner_allowlist.token_envs = token_envs;
                for sr in &gw.scanner_allowlist.token_secret_refs {
                    if !m.scanner_allowlist.token_secret_refs.contains(sr) {
                        m.scanner_allowlist.token_secret_refs.push(sr.clone());
                    }
                }
            }
            if m.taint.multi_class_trap_threshold == 0 && gw.taint.multi_class_trap_threshold > 0 {
                m.taint.multi_class_trap_threshold = gw.taint.multi_class_trap_threshold;
            }
            if !m.deception.watermark_credentials && gw.deception.watermark_credentials {
                m.deception.watermark_credentials = true;
            }
            if !m.deception.timing.is_enabled() && gw.deception.timing.is_enabled() {
                m.deception.timing = gw.deception.timing;
            }
            if !m.deception.labyrinth.enabled && gw.deception.labyrinth.enabled {
                m.deception.labyrinth = gw.deception.labyrinth.clone();
            }
            {
                let (gp, mp) = (&gw.deception.persona, &mut m.deception.persona);
                if mp.domain.is_none() {
                    mp.domain = gp.domain.clone();
                }
                if mp.fallback_domain.is_none() {
                    mp.fallback_domain = gp.fallback_domain.clone();
                }
                if mp.cloud_provider.is_none() {
                    mp.cloud_provider = gp.cloud_provider.clone();
                }
                if mp.regions.is_empty() {
                    mp.regions = gp.regions.clone();
                }
                if mp.watermark_prefix.is_none() {
                    mp.watermark_prefix = gp.watermark_prefix.clone();
                }
                if mp.canary_prefix.is_none() {
                    mp.canary_prefix = gp.canary_prefix.clone();
                }
                if mp.mcp_server_name.is_none() {
                    mp.mcp_server_name = gp.mcp_server_name.clone();
                }
                if mp.mcp_tools.is_empty() {
                    mp.mcp_tools = gp.mcp_tools.clone();
                }
                if mp.graphql_type_name.is_none() {
                    mp.graphql_type_name = gp.graphql_type_name.clone();
                }
                if mp.graphql_query_field.is_none() {
                    mp.graphql_query_field = gp.graphql_query_field.clone();
                }
                for (k, v) in &gp.custom_vars {
                    mp.custom_vars.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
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
            if m.freshness.on_stale == StaleAction::Retain && m.freshness.max_stale_seconds == 0 {
                m.freshness = gw.freshness.clone();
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
        m.forensic.extra_redact_headers = gw.forensic.extra_redact_headers.clone();
        extend_unique_strings(
            &mut m.forensic.extra_redact_headers,
            &rt.forensic.extra_redact_headers,
            true,
        );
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
        m.deception.shadow_writes = merge_keyed(
            gw.locked,
            "shadowWrite",
            &gw.deception.shadow_writes,
            &rt.deception.shadow_writes,
            |s| &s.name,
        )?;
        m.deception.response_breadcrumbs = merge_keyed(
            gw.locked,
            "responseBreadcrumb",
            &gw.deception.response_breadcrumbs,
            &rt.deception.response_breadcrumbs,
            |b| &b.name,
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
        let fast_json_ct = !skip_ct_lower.iter().any(|s| {
            "application/json".starts_with(s.as_str()) || s.starts_with("application/json")
        });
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
            .map(|s| s.parse().map(crate::identity::canonical_net))
            .collect::<std::result::Result<_, _>>()?;
        let no_xdp_ban_cidrs = t
            .no_xdp_ban_cidrs
            .iter()
            .map(|s| s.parse().map(crate::identity::canonical_net))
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
        for d in &effective_decoys {
            if let Some(cmr) = &d.body_config_map_ref
                && d.body.is_empty()
            {
                log::warn!(
                    "defense decoy {:?} references bodyConfigMapRef {}/{} which is unresolved outside Kubernetes controller; decoy body will be empty",
                    d.name,
                    cmr.name,
                    cmr.key
                );
            }
        }
        let mut canary_set: BTreeSet<String> = effective_decoys
            .iter()
            .filter_map(|d| d.canary_cookie.clone())
            .collect();
        if self.deception.labyrinth.enabled
            && let Some(ck) = &self.deception.labyrinth.canary_cookie
        {
            canary_set.insert(ck.clone());
        }
        let canary_cookie_names: Vec<String> = canary_set.into_iter().collect();
        let labyrinth_paths = if self.deception.labyrinth.enabled {
            self.deception.labyrinth.effective_paths()
        } else {
            Vec::new()
        };
        let has_watermarked_decoys = self.deception.watermark_credentials
            || self.deception.labyrinth.enabled
            || effective_decoys.iter().any(|d| {
                d.body.contains("{{canary_token}}")
                    || d.near_miss_steps
                        .iter()
                        .any(|s| s.contains("{{canary_token}}"))
                    || matches!(
                        d.kind,
                        deception::DecoyKind::SyntheticMcp | deception::DecoyKind::SyntheticGraphql
                    )
            })
            || self.deception.shadow_writes.iter().any(|sw| {
                sw.response_template
                    .as_deref()
                    .is_some_and(|t| t.contains("{{canary_token}}"))
            });
        let compiled_breadcrumbs = self
            .deception
            .response_breadcrumbs
            .iter()
            .map(shadow::CompiledBreadcrumb::compile)
            .collect::<Result<Vec<_>>>()?;
        let compiled_kya = kya::CompiledKya::compile(&self.kya)?;
        let compiled_scanner_allowlist =
            kya::CompiledScannerAllowlist::compile(&self.scanner_allowlist)?;
        let custom_watermark_prefix = self
            .deception
            .persona
            .watermark_prefix
            .clone()
            .filter(|p| p != super::persona::watermark_prefix());
        let custom_watermark_finder = custom_watermark_prefix
            .as_deref()
            .map(|p| memchr::memmem::Finder::new(p.as_bytes()).into_owned());
        let custom_canary_prefix = self
            .deception
            .persona
            .canary_prefix
            .clone()
            .filter(|p| p != gossip::canary_prefix());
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
            decoy_index: deception::DecoyIndex::build_with_extra_paths(
                &effective_decoys,
                &labyrinth_paths,
            ),
            labyrinth_paths,
            effective_decoys,
            canary_cookie_names,
            has_watermarked_decoys,
            custom_watermark_prefix,
            custom_watermark_finder,
            custom_canary_prefix,
            compiled_breadcrumbs,
            compiled_kya,
            compiled_scanner_allowlist,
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
    pub(crate) custom_prefilter: Option<CustomFastPrefilter>,
    pub compiled_exclusions: Vec<waf::CompiledExclusion>,
    pub extra_headers_lower: Vec<String>,
    pub dangerous_upload_exts: Option<Vec<String>>,
    pub skip_ct_lower: Vec<String>,
    pub fast_json_ct: bool,
    pub decoy_index: deception::DecoyIndex,
    pub labyrinth_paths: Vec<String>,
    pub effective_decoys: Vec<deception::DecoySpec>,
    pub canary_cookie_names: Vec<String>,
    pub has_watermarked_decoys: bool,
    pub custom_watermark_prefix: Option<String>,
    pub(crate) custom_watermark_finder: Option<memchr::memmem::Finder<'static>>,
    pub custom_canary_prefix: Option<String>,
    pub compiled_breadcrumbs: Vec<shadow::CompiledBreadcrumb>,
    pub compiled_kya: Option<kya::CompiledKya>,
    pub compiled_scanner_allowlist: Option<kya::CompiledScannerAllowlist>,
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
    pub fn effective_canary_prefix(&self) -> &str {
        match &self.custom_canary_prefix {
            Some(p) => p.as_str(),
            None => gossip::canary_prefix(),
        }
    }
    #[inline]
    pub fn is_active(&self) -> bool {
        self.policy.mode != DefenseMode::Off
            || self.policy.freshness.on_stale == StaleAction::FailClosed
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
    pub fn is_scanner_allowlisted_ip(&self, ip: IpAddr) -> bool {
        self.compiled_scanner_allowlist
            .as_ref()
            .is_some_and(|s| s.matches_ip(ip))
    }
    #[inline]
    pub fn might_apply_breadcrumbs(&self, path: &str) -> bool {
        !self.compiled_breadcrumbs.is_empty()
            && self.policy.mode == DefenseMode::Enforce
            && self
                .compiled_breadcrumbs
                .iter()
                .any(|bc| bc.matches_path(path))
    }
    #[inline]
    pub fn apply_response_breadcrumbs(
        &self,
        path: &str,
        status: u16,
        headers: &mut http::HeaderMap,
    ) {
        if self.compiled_breadcrumbs.is_empty() || self.policy.mode != DefenseMode::Enforce {
            return;
        }
        for bc in &self.compiled_breadcrumbs {
            if bc.matches(path, status) {
                bc.apply(headers);
            }
        }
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
        if let Some(kya_cfg) = &self.compiled_kya
            && req.headers.contains_key(kya::KYA_HEADER_SIGNATURE)
            && (kya_cfg.require_body_sha256
                || req.headers.contains_key(kya::KYA_HEADER_CONTENT_SHA256))
        {
            let max_bytes = match self.body_inspection {
                Inspection::Full(n) | Inspection::Prefix(n) => n.max(65_536),
                Inspection::Off => 65_536,
            };
            return Inspection::Full(max_bytes);
        }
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
            BodyKind::Skip => {
                let decoy_hit =
                    self.decoy_index
                        .might_match_req(&req.path, &req.query, &req.headers);
                let shadow_write_hit = !self.policy.deception.shadow_writes.is_empty()
                    && self.policy.deception.shadow_writes.iter().any(|r| {
                        r.matches_path_or_item(&req.path) && r.matches_write_method(&req.method)
                    });
                if decoy_hit || shadow_write_hit {
                    Inspection::Prefix(65_536)
                } else {
                    Inspection::Off
                }
            }
            _ => self.body_inspection,
        }
    }
}
