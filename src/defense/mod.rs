//! Unified L1 Fast-Path WAF + Active Honeypot Defense Engine (`src/defense/`).

pub mod cli;
pub mod deception;
pub mod forensic;
pub mod gossip;
pub(crate) mod inspect;
pub mod intel;
pub mod kya;
pub mod persona;
mod policy;
pub mod shadow;
pub mod taint;
#[cfg(test)]
mod tests;
pub mod waf;
pub use waf as rules;

pub(crate) use inspect::{
    FastDefenseOutcome, HttpDefenseView, extract_taint_discriminator,
    extract_taint_discriminator_http, scan_http_header_flag, try_fast_allow_http,
};
pub use inspect::{evaluate, evaluate_at, evaluate_with_runtime};
pub(crate) use policy::DefenseTemplates;
pub use policy::{
    AnomalyThresholds, CompiledDefense, DefensePolicy, DefenseTemplate, FreshnessPolicy,
    ResponseFeedbackPolicy, StaleAction, TaintPolicy, WafBodyInspect, WafPolicy, XdpBanPolicy,
};

use crate::body::Inspection;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ops::Deref;
use waf::Severity;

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

/// Zero-allocation 32-bit tag bitmask for verdicts & L2 RGL `sec.has_tag(...)`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct TagMask(u32);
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
    "canary_replay",
    "labyrinth",
    "shadow_write",
    "mcp_trap",
    "graphql_trap",
    "near_miss",
    "kya_verified",
    "scanner_allowlist",
    "multi_class",
    "error_explore",
];
impl TagMask {
    #[inline]
    fn bit(tag: &str) -> Option<u32> {
        TAG_NAMES.iter().position(|&t| t == tag).map(|i| 1u32 << i)
    }
    #[inline]
    pub fn set_idx(&mut self, i: usize) {
        self.0 |= 1u32 << i;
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
    /// Low 8 bits corresponding to the 8 built-in OWASP rulesets.
    #[inline]
    pub const fn ruleset_bits(&self) -> u8 {
        (self.0 & 0xff) as u8
    }
    fn iter(&self) -> impl Iterator<Item = &'static str> {
        let bits = self.0;
        TAG_NAMES
            .iter()
            .enumerate()
            .filter_map(move |(i, &n)| ((bits & (1u32 << i)) != 0).then_some(n))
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
    pub decoy_delay_ms: u16,
    pub kya_principal: Option<String>,
}
static EMPTY_DETAILS: VerdictDetails = VerdictDetails {
    xdp_ban_reason: None,
    hits: Vec::new(),
    primary_field: None,
    primary_sample: None,
    decoy_name: None,
    decoy_reply: None,
    decoy_delay_ms: 0,
    kya_principal: None,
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
    pub(crate) details: Option<Box<VerdictDetails>>,
}
impl Deref for DefenseVerdict {
    type Target = VerdictDetails;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.details.as_deref().unwrap_or(&EMPTY_DETAILS)
    }
}
impl DefenseVerdict {
    pub(crate) fn details_mut(&mut self) -> &mut VerdictDetails {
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
