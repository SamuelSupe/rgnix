//! Shared CLI (`rgnix defense`) & MCP (`rgnix mcp`) read/verify/write/rollback kernel.

use super::{
    DefenseAction, DefenseMode, DefensePolicy, RuleHit,
    deception::DecoySpec,
    taint::{TaintScope, TaintTable},
    waf::{CustomRuleSpec, ExclusionSpec},
};
#[cfg(feature = "kubernetes")]
use crate::gateway::security_policy::SECURITY_POLICY_VERSION;
use crate::{
    gateway::security_policy::{
        SECURITY_POLICY_API_VERSION, SECURITY_POLICY_GROUP, SECURITY_POLICY_KIND, Spec as K8sSpec,
    },
    script::RequestData,
};
use anyhow::{Context, Result, bail, ensure};
#[cfg(feature = "kubernetes")]
use kube::{
    Api, Client, ResourceExt,
    api::{Patch, PatchParams},
    core::{ApiResource, DynamicObject, GroupVersionKind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
#[cfg(feature = "kubernetes")]
use std::io::Write;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_POLICY_FILE_BYTES: usize = 512 * 1024;
const MAX_MANIFEST_DOCS: usize = 64;
const MAX_HISTORY_REVISIONS: usize = 20;

fn max_history_revisions() -> usize {
    static MAX: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_DEFENSE_HISTORY_RETENTION",
            MAX_HISTORY_REVISIONS,
            1,
            500,
        )
    })
}
const RAW_K8S_PREV_SPEC_PLAIN_BYTES: usize = 48 * 1024;
const MAX_K8S_PREV_SPEC_ANNOTATION_BYTES: usize = 128 * 1024;
const PREV_SPEC_GZIP_PREFIX: &str = "gzip+base64:";
const HISTORY_INDEX_FILE: &str = "index.json";

pub const ANN_CHANGE_REASON: &str = "rgnix.io/last-change-reason";
pub const ANN_LAST_SHA256: &str = "rgnix.io/last-defense-sha256";
pub const ANN_PREV_SPEC: &str = "rgnix.io/previous-defense-spec";

#[derive(Clone, Default)]
pub struct WriteGuard {
    pub enabled: bool,
    pub enforce_namespace_allowlist: bool,
    pub allowed_namespaces: Vec<String>,
    pub allow_gateway_policy: bool,
    pub allow_downgrade: bool,
    pub enforce_file_allowlist: bool,
    pub allowed_files: Vec<PathBuf>,
    pub history_dir: Option<PathBuf>,
    pub history_cipher: Option<Arc<dyn crate::history::HistoryCipher>>,
    pub audit_sink: Option<Arc<dyn crate::audit::AuditSink>>,
    pub field_manager: Option<String>,
    pub actor: Option<String>,
}

impl std::fmt::Debug for WriteGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteGuard")
            .field("enabled", &self.enabled)
            .field(
                "enforce_namespace_allowlist",
                &self.enforce_namespace_allowlist,
            )
            .field("allowed_namespaces", &self.allowed_namespaces)
            .field("allow_gateway_policy", &self.allow_gateway_policy)
            .field("allow_downgrade", &self.allow_downgrade)
            .field("enforce_file_allowlist", &self.enforce_file_allowlist)
            .field("allowed_files", &self.allowed_files)
            .field("history_dir", &self.history_dir)
            .field("history_cipher", &self.history_cipher.is_some())
            .field("audit_sink", &self.audit_sink.is_some())
            .field("field_manager", &self.field_manager)
            .field("actor", &self.actor)
            .finish()
    }
}

fn parent_dir_or_dot(p: &Path) -> Option<&Path> {
    p.parent().map(|d| {
        if d.as_os_str().is_empty() {
            Path::new(".")
        } else {
            d
        }
    })
}

fn canon_parent(p: &Path) -> Option<PathBuf> {
    parent_dir_or_dot(p)?
        .canonicalize()
        .ok()?
        .join(p.file_name()?)
        .into()
}

impl WriteGuard {
    pub fn cli_default(allow_downgrade: bool, history_dir: Option<PathBuf>) -> Self {
        Self {
            enabled: true,
            allow_gateway_policy: true,
            allow_downgrade,
            history_dir,
            ..Default::default()
        }
    }

    pub fn with_history_cipher(
        mut self,
        cipher: Option<Arc<dyn crate::history::HistoryCipher>>,
    ) -> Self {
        self.history_cipher = cipher;
        self
    }

    pub fn with_audit_sink(mut self, sink: Option<Arc<dyn crate::audit::AuditSink>>) -> Self {
        self.audit_sink = sink;
        self
    }

    pub fn with_field_manager(mut self, field_manager: Option<String>) -> Self {
        self.field_manager = field_manager
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        let a = actor.into();
        let trimmed = a.trim().to_owned();
        self.actor = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    pub fn effective_field_manager(&self) -> &str {
        self.field_manager
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("rgnix-defense")
    }

    pub fn effective_actor(&self) -> &str {
        self.actor
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("defense-cli")
    }
    pub fn check_k8s_target(&self, ns: &str, kind: &str) -> Result<()> {
        ensure!(
            self.enabled,
            "DEFENSE_WRITE_DISABLED: require --enable-defense-write"
        );
        ensure!(
            crate::tenancy::namespace_name(ns),
            "invalid Kubernetes namespace {ns:?}"
        );
        ensure!(
            !self.enforce_namespace_allowlist || self.allowed_namespaces.iter().any(|n| n == ns),
            "DEFENSE_NAMESPACE_FORBIDDEN: {ns:?}"
        );
        ensure!(
            kind != "Gateway" || self.allow_gateway_policy,
            "DEFENSE_GATEWAY_POLICY_FORBIDDEN: require --allow-gateway-policy"
        );
        Ok(())
    }
    pub fn check_file_target(&self, path: &Path) -> Result<PathBuf> {
        ensure!(
            self.enabled,
            "DEFENSE_WRITE_DISABLED: require --enable-defense-write"
        );
        reject_symlink(path)?;
        let res = canon_parent(path).context("invalid target path")?;
        if self.enforce_file_allowlist {
            let ok = self.allowed_files.iter().any(|a| {
                a.canonicalize()
                    .ok()
                    .or_else(|| canon_parent(a))
                    .unwrap_or_else(|| a.clone())
                    == res
            });
            ensure!(
                ok,
                "DEFENSE_FILE_FORBIDDEN: {} not in allowlist",
                res.display()
            );
        }
        Ok(res)
    }
}

fn reject_symlink(path: &Path) -> Result<()> {
    if let Ok(m) = fs::symlink_metadata(path) {
        ensure!(
            !m.file_type().is_symlink(),
            "DEFENSE_SYMLINK_FORBIDDEN: {}",
            path.display()
        );
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub struct ParsedPolicyEntry {
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub target_kind: Option<String>,
    pub policy: DefensePolicy,
    pub k8s_doc: Option<Value>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedManifest {
    pub policies: Vec<ParsedPolicyEntry>,
    pub reference_grants: Vec<Value>,
    pub ignored_kinds: Vec<String>,
}

pub(crate) fn parse_yaml_docs(raw: &str, max_docs: usize) -> Result<Vec<Value>> {
    let mut vals = Vec::new();
    for doc in serde_yaml_ng::Deserializer::from_str(raw) {
        let v = Value::deserialize(doc).context("parse Kubernetes YAML document")?;
        if !v.is_null() {
            ensure!(
                vals.len() < max_docs,
                "manifest exceeds maximum of {max_docs} YAML documents"
            );
            vals.push(v);
        }
    }
    Ok(vals)
}

/// Parses single-document JSON/YAML OR multi-document Kubernetes YAML bundles
/// (e.g. Gateway `SecurityPolicy` + Route `SecurityPolicy` + `ReferenceGrant` + RBAC).
pub fn parse_policy_documents(raw: &str) -> Result<ParsedManifest> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "empty defense policy document");
    let mut out = ParsedManifest::default();
    let docs: Vec<Value> = if trimmed.starts_with('{') {
        vec![serde_json::from_str(trimmed)?]
    } else {
        parse_yaml_docs(raw, MAX_MANIFEST_DOCS)?
    };
    for val in docs {
        if let Some(kind) = val.get("kind").and_then(Value::as_str) {
            if kind == SECURITY_POLICY_KIND {
                if let Some(av) = val.get("apiVersion").and_then(Value::as_str) {
                    ensure!(
                        crate::gateway::security_policy::is_supported_api_version(av),
                        "unsupported SecurityPolicy apiVersion {av:?} (expected {SECURITY_POLICY_API_VERSION})"
                    );
                }
                let spec: K8sSpec = serde_json::from_value(val["spec"].clone())
                    .context("parse SecurityPolicy.spec")?;
                let name = val["metadata"]["name"].as_str().map(str::to_owned);
                let namespace = val["metadata"]["namespace"].as_str().map(str::to_owned);
                let target_kind = spec
                    .target_refs
                    .first()
                    .and_then(|r| r.kind.as_deref())
                    .map(str::to_owned);
                out.policies.push(ParsedPolicyEntry {
                    name,
                    namespace,
                    target_kind,
                    policy: spec.to_defense_policy(),
                    k8s_doc: Some(val),
                });
            } else if kind == "ReferenceGrant" {
                out.reference_grants.push(val);
            } else {
                out.ignored_kinds.push(kind.to_owned());
            }
        } else {
            let policy: DefensePolicy = serde_json::from_value(val)?;
            out.policies.push(ParsedPolicyEntry {
                name: None,
                namespace: None,
                target_kind: None,
                policy,
                k8s_doc: None,
            });
        }
    }
    ensure!(
        !out.policies.is_empty(),
        "no SecurityPolicy or standalone defense policy found in document"
    );
    Ok(out)
}

pub(crate) fn read_policy_bytes(path: &Path) -> Result<Vec<u8>> {
    reject_symlink(path)?;
    crate::controls::read_bounded(path, MAX_POLICY_FILE_BYTES)
}

pub fn load_policy_manifest(path: &Path) -> Result<ParsedManifest> {
    parse_policy_documents(std::str::from_utf8(&read_policy_bytes(path)?)?)
}

pub fn parse_policy_document(raw: &str) -> Result<(DefensePolicy, Option<Value>)> {
    let manifest = parse_policy_documents(raw)?;
    ensure!(
        manifest.policies.len() == 1,
        "expected 1 defense policy document, found {}; use multi-document verify/inspect/apply or select one policy",
        manifest.policies.len()
    );
    let first = manifest.policies.into_iter().next().unwrap();
    Ok((first.policy, first.k8s_doc))
}

pub fn load_policy_file(path: &Path) -> Result<(DefensePolicy, Option<Value>)> {
    parse_policy_document(std::str::from_utf8(&read_policy_bytes(path)?)?)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DefenseDiff {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_change: Option<(DefenseMode, DefenseMode)>,
    pub is_downgrade: bool,
    pub downgrade_reasons: Vec<String>,
    pub added_rulesets: Vec<String>,
    pub removed_rulesets: Vec<String>,
    pub added_custom_rules: Vec<String>,
    pub removed_custom_rules: Vec<String>,
    pub changed_custom_rules: Vec<String>,
    pub added_exclusions: usize,
    pub removed_exclusions: usize,
    pub added_decoys: Vec<String>,
    pub removed_decoys: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taint_scope_change: Option<(TaintScope, TaintScope)>,
    pub thresholds_changed: bool,
}

fn diff_named<T: PartialEq>(
    b: &[T],
    a: &[T],
    lbl: &str,
    key: impl Fn(&T) -> &str,
    weak: impl Fn(&T, &T) -> bool,
    down: &mut impl FnMut(String),
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let bm: BTreeMap<&str, &T> = b.iter().map(|x| (key(x), x)).collect();
    let am: BTreeMap<&str, &T> = a.iter().map(|x| (key(x), x)).collect();
    let (mut add, mut rem, mut chg) = (Vec::new(), Vec::new(), Vec::new());
    for (&k, &x) in &am {
        match bm.get(k) {
            None => add.push(k.into()),
            Some(&p) if p != x => {
                chg.push(k.into());
                if weak(p, x) {
                    down(format!("{lbl} {k:?} weakened"));
                }
            }
            _ => {}
        }
    }
    for &k in bm.keys() {
        if !am.contains_key(k) {
            rem.push(k.into());
            down(format!("{lbl} {k:?} removed"));
        }
    }
    (add, rem, chg)
}

/// Complete semantic diff marking `is_downgrade = true` on ANY security weakening (BUG-4).
pub fn diff_policies(b: &DefensePolicy, a: &DefensePolicy) -> DefenseDiff {
    let (bw, aw, bt, at) = (&b.waf, &a.waf, &b.taint, &a.taint);
    let mut d = DefenseDiff::default();
    let mut down = |msg: String| {
        d.is_downgrade = true;
        d.downgrade_reasons.push(msg);
    };
    if b.mode != a.mode {
        d.mode_change = Some((b.mode, a.mode));
        if a.mode < b.mode {
            down(format!("mode {} -> {}", b.mode.as_str(), a.mode.as_str()));
        }
    }
    let bi_weak = bw
        .body_inspect
        .mode_rank()
        .ok()
        .zip(aw.body_inspect.mode_rank().ok())
        .is_some_and(|(br, ar)| {
            ar < br || (ar > 0 && aw.body_inspect.max_bytes < bw.body_inspect.max_bytes)
        });
    for (flag, msg) in [
        (b.locked && !a.locked, "locked true -> false"),
        (
            !b.allow_route_exclusions && a.allow_route_exclusions,
            "allowRouteExclusions false -> true",
        ),
        (
            !b.allow_route_taint_isolation && a.allow_route_taint_isolation,
            "allowRouteTaintIsolation false -> true",
        ),
        (bt.enabled && !at.enabled, "taint disabled"),
        (
            bt.scope == super::taint::TaintScope::Gateway
                && at.scope == super::taint::TaintScope::Route,
            "taint.scope narrowed gateway -> route",
        ),
        (
            bt.inherit_gateway_taint && !at.inherit_gateway_taint,
            "taint.inheritGatewayTaint disabled",
        ),
        (
            bt.xdp_ban.enabled && !at.xdp_ban.enabled,
            "taint.xdpBan disabled",
        ),
        (
            aw.paranoia_level < bw.paranoia_level,
            "paranoiaLevel lowered",
        ),
        (bi_weak, "bodyInspect weakened"),
        (
            b.deception.watermark_credentials && !a.deception.watermark_credentials,
            "deception.watermarkCredentials disabled",
        ),
        (
            b.deception.timing.is_enabled() && !a.deception.timing.is_enabled(),
            "deception.timing disabled",
        ),
        (
            b.deception.labyrinth.enabled && !a.deception.labyrinth.enabled,
            "deception.labyrinth disabled",
        ),
        (
            b.deception.tarpit.enabled && !a.deception.tarpit.enabled,
            "deception.tarpit disabled",
        ),
        (
            b.freshness.on_stale == super::policy::StaleAction::FailClosed
                && a.freshness.on_stale != super::policy::StaleAction::FailClosed,
            "freshness.onStale weakened from failClosed",
        ),
    ] {
        if flag {
            down(msg.into());
        }
    }
    if b.freshness.on_stale == super::policy::StaleAction::FailClosed
        && a.freshness.on_stale == super::policy::StaleAction::FailClosed
        && a.freshness.max_stale_seconds > b.freshness.max_stale_seconds
    {
        down(format!(
            "freshness.maxStaleSeconds extended ({} -> {})",
            b.freshness.max_stale_seconds, a.freshness.max_stale_seconds
        ));
    }
    let (bth, ath) = (&bw.thresholds, &aw.thresholds);
    for (lbl, x, y) in [
        ("taint.trapScore", bt.trap_score, at.trap_score),
        ("taint.banScore", bt.ban_score, at.ban_score),
        (
            "taint.multiClassTrapThreshold",
            u32::from(bt.multi_class_trap_threshold),
            u32::from(at.multi_class_trap_threshold),
        ),
        (
            "thresholds.forensicMirror",
            bth.forensic_mirror,
            ath.forensic_mirror,
        ),
        ("thresholds.honeypot", bth.honeypot, ath.honeypot),
        ("thresholds.block", bth.block, ath.block),
    ] {
        if x > 0 && (y == 0 || y > x) {
            down(format!("{lbl} weakened ({x} -> {y})"));
        }
    }
    // KYA bypass expansion / weakening.
    if !b.kya.enabled && a.kya.enabled {
        down("kya enabled (adds signed-agent bypass)".into());
    }
    if a.kya.enabled {
        if b.kya.require_body_sha256 && !a.kya.require_body_sha256 {
            down("kya.requireBodySha256 weakened true -> false".into());
        }
        if b.kya.enabled && a.kya.max_skew_secs > b.kya.max_skew_secs {
            down(format!(
                "kya.maxSkewSecs extended ({} -> {})",
                b.kya.max_skew_secs, a.kya.max_skew_secs
            ));
        }
        for ak in &a.kya.keys {
            match b.kya.keys.iter().find(|bk| bk.key_id == ak.key_id) {
                None => down(format!("kya key {:?} added", ak.key_id)),
                Some(bk) => {
                    let scopes_loosened = !bk.allowed_scopes.is_empty()
                        && (ak.allowed_scopes.is_empty()
                            || ak.allowed_scopes.iter().any(|s| {
                                s == "*" && !bk.allowed_scopes.iter().any(|bs| bs == "*")
                            })
                            || ak
                                .allowed_scopes
                                .iter()
                                .any(|s| !bk.allowed_scopes.contains(s)));
                    if scopes_loosened {
                        down(format!("kya key {:?} allowedScopes loosened", ak.key_id));
                    }
                    let hosts_loosened = !bk.allowed_hosts.is_empty()
                        && (ak.allowed_hosts.is_empty()
                            || ak
                                .allowed_hosts
                                .iter()
                                .any(|h| !bk.allowed_hosts.contains(h)));
                    if hosts_loosened {
                        down(format!("kya key {:?} allowedHosts loosened", ak.key_id));
                    }
                }
            }
        }
    }
    // Scanner allowlist bypass expansion.
    for cidr in &a.scanner_allowlist.cidrs {
        if !b.scanner_allowlist.cidrs.contains(cidr) {
            down(format!("scannerAllowlist.cidr {cidr:?} added"));
        }
    }
    for tok in &a.scanner_allowlist.tokens {
        if !b.scanner_allowlist.tokens.contains(tok) {
            down("scannerAllowlist.token added".into());
        }
    }
    for ev in &a.scanner_allowlist.token_envs {
        if !b.scanner_allowlist.token_envs.contains(ev) {
            down(format!("scannerAllowlist.tokenEnv {ev:?} added"));
        }
    }
    for sr in &a.scanner_allowlist.token_secret_refs {
        if !b.scanner_allowlist.token_secret_refs.contains(sr) {
            down(format!(
                "scannerAllowlist.tokenSecretRef {:?} added",
                sr.name
            ));
        }
    }
    for ct in &aw.body_inspect.skip_content_types {
        if !bw.body_inspect.skip_content_types.contains(ct) {
            down(format!("waf.bodyInspect.skipContentType {ct:?} added"));
        }
    }
    if crate::config::duration(&at.ttl)
        .ok()
        .zip(crate::config::duration(&bt.ttl).ok())
        .is_some_and(|(a_d, b_d)| a_d < b_d)
    {
        down(format!("taint.ttl shortened ({} -> {})", bt.ttl, at.ttl));
    }
    if bt.xdp_ban.enabled
        && at.xdp_ban.enabled
        && crate::config::duration(&at.xdp_ban.ttl)
            .ok()
            .zip(crate::config::duration(&bt.xdp_ban.ttl).ok())
            .is_some_and(|(a_d, b_d)| a_d < b_d)
    {
        down(format!(
            "taint.xdpBan.ttl shortened ({} -> {})",
            bt.xdp_ban.ttl, at.xdp_ban.ttl
        ));
    }
    if bt.key_mode == super::taint::TaintKeyMode::Ip
        && at.key_mode != super::taint::TaintKeyMode::Ip
    {
        down(format!(
            "taint.keyMode relaxed (ip -> {})",
            at.key_mode.as_str()
        ));
    }
    for c in &a.bypass_cidrs {
        if !b.bypass_cidrs.contains(c) {
            down(format!("bypassCidr {c:?} added"));
        }
    }
    for c in &at.no_xdp_ban_cidrs {
        if !bt.no_xdp_ban_cidrs.contains(c) {
            down(format!("taint.noXdpBanCidr {c:?} added"));
        }
    }
    if bt.response_feedback.enabled {
        let (brf, arf) = (&bt.response_feedback, &at.response_feedback);
        if !arf.enabled {
            down("taint.responseFeedback disabled".into());
        } else {
            if arf.window_secs < brf.window_secs {
                down(format!(
                    "taint.responseFeedback.windowSecs shrunk ({} -> {})",
                    brf.window_secs, arf.window_secs
                ));
            }
            if brf.not_found_threshold > 0
                && (arf.not_found_threshold == 0
                    || arf.not_found_threshold > brf.not_found_threshold)
            {
                down("taint.responseFeedback.notFoundThreshold weakened".into());
            }
            if brf.auth_fail_threshold > 0
                && (arf.auth_fail_threshold == 0
                    || arf.auth_fail_threshold > brf.auth_fail_threshold)
            {
                down("taint.responseFeedback.authFailThreshold weakened".into());
            }
            if brf.validation_error_threshold > 0
                && (arf.validation_error_threshold == 0
                    || arf.validation_error_threshold > brf.validation_error_threshold)
            {
                down("taint.responseFeedback.validationErrorThreshold weakened".into());
            }
            if arf.taint_points < brf.taint_points {
                down("taint.responseFeedback.taintPoints lowered".into());
            }
        }
    }
    (d.added_rulesets, d.removed_rulesets, _) = diff_named(
        &bw.rulesets,
        &aw.rulesets,
        "ruleset",
        String::as_str,
        |_, _| false,
        &mut down,
    );
    for rs in &bw.rulesets {
        if !aw.rulesets.contains(rs) {
            continue;
        }
        let bm = bw.ruleset_modes.get(rs).copied().unwrap_or(b.mode);
        let am = aw.ruleset_modes.get(rs).copied().unwrap_or(a.mode);
        if am < bm {
            down(format!(
                "ruleset {rs:?} mode downgraded ({} -> {})",
                bm.as_str(),
                am.as_str()
            ));
        }
    }
    (
        d.added_custom_rules,
        d.removed_custom_rules,
        d.changed_custom_rules,
    ) = diff_named(
        &bw.custom_rules,
        &aw.custom_rules,
        "custom rule",
        |r| &r.id,
        |p, n| {
            let p_mode = p.mode.unwrap_or(DefenseMode::Enforce);
            let n_mode = n.mode.unwrap_or(DefenseMode::Enforce);
            let act_rank = |a: Option<&str>| match a {
                Some("block") => 4u8,
                Some("honeypot") => 3,
                Some("tarpit") => 2,
                Some("observe") => 1,
                _ => 0,
            };
            let exp_shortened = match (&p.expires_at, &n.expires_at) {
                (None, Some(_)) => true,
                (Some(pe), Some(ne)) => super::waf::parse_rfc3339_unix(pe)
                    .ok()
                    .zip(super::waf::parse_rfc3339_unix(ne).ok())
                    .is_some_and(|(pt, nt)| nt < pt),
                _ => false,
            };
            let targets_shrunk = {
                let p_all = p.targets.is_empty() || p.targets.iter().any(|t| t == "all");
                let n_all = n.targets.is_empty() || n.targets.iter().any(|t| t == "all");
                if n_all {
                    false
                } else if p_all {
                    true
                } else {
                    !p.targets
                        .iter()
                        .all(|pt| n.targets.iter().any(|nt| nt.eq_ignore_ascii_case(pt)))
                }
            };
            n.score < p.score
                || n_mode < p_mode
                || act_rank(n.action.as_deref()) < act_rank(p.action.as_deref())
                || n.sample_percent < p.sample_percent
                || exp_shortened
                || targets_shrunk
                || (p.case_insensitive && !n.case_insensitive)
                || p.pattern != n.pattern
        },
        &mut down,
    );
    let b_eff_decoys = b.deception.effective_decoys();
    let a_eff_decoys = a.deception.effective_decoys();
    (d.added_decoys, d.removed_decoys, _) = diff_named(
        &b_eff_decoys,
        &a_eff_decoys,
        "decoy",
        |x| &x.name,
        |p, n| {
            n.action < p.action
                || n.taint_points < p.taint_points
                || n.kind != p.kind
                || (p.canary_cookie.is_some() && n.canary_cookie.is_none())
                || (p.capture_credentials && !n.capture_credentials)
                || !p.match_paths.iter().all(|mp| n.match_paths.contains(mp))
                || !p.match_args.iter().all(|ma| n.match_args.contains(ma))
                || !p
                    .match_cookies
                    .iter()
                    .all(|mc| n.match_cookies.contains(mc))
                || n.near_miss_steps.len() < p.near_miss_steps.len()
        },
        &mut down,
    );
    for pack in &b.deception.decoy_packs {
        if !a.deception.decoy_packs.contains(pack) {
            down(format!("decoyPack {pack:?} removed"));
        }
    }
    if b.deception.labyrinth.enabled && a.deception.labyrinth.enabled {
        let (bl, al) = (&b.deception.labyrinth, &a.deception.labyrinth);
        if al.max_pages < bl.max_pages {
            down(format!(
                "deception.labyrinth.maxPages shrunk ({} -> {})",
                bl.max_pages, al.max_pages
            ));
        }
        if al.taint_points < bl.taint_points {
            down(format!(
                "deception.labyrinth.taintPoints lowered ({} -> {})",
                bl.taint_points, al.taint_points
            ));
        }
        if bl.tarpit_start_page > 0
            && (al.tarpit_start_page == 0 || al.tarpit_start_page > bl.tarpit_start_page)
        {
            down(format!(
                "deception.labyrinth.tarpitStartPage weakened ({} -> {})",
                bl.tarpit_start_page, al.tarpit_start_page
            ));
        }
        if bl.canary_cookie.is_some() && al.canary_cookie.is_none() {
            down("deception.labyrinth.canaryCookie removed".into());
        }
        let al_paths = al.effective_paths();
        for p in bl.effective_paths() {
            if !al_paths.contains(&p) {
                down(format!("deception.labyrinth path {p:?} removed"));
            }
        }
    }
    let _ = diff_named(
        &b.deception.shadow_writes,
        &a.deception.shadow_writes,
        "shadowWrite",
        |s| &s.name,
        |p, n| {
            !p.match_paths.iter().all(|mp| n.match_paths.contains(mp))
                || !p.methods.iter().all(|m| n.methods.contains(m))
        },
        &mut down,
    );
    let _ = diff_named(
        &b.deception.response_breadcrumbs,
        &a.deception.response_breadcrumbs,
        "responseBreadcrumb",
        |r| &r.name,
        |p, n| !p.match_paths.iter().all(|mp| n.match_paths.contains(mp)),
        &mut down,
    );
    if b.deception.timing.is_enabled()
        && a.deception.timing.is_enabled()
        && (a.deception.timing.min_ms < b.deception.timing.min_ms
            || a.deception.timing.max_ms < b.deception.timing.max_ms)
    {
        down("deception.timing window shortened".into());
    }
    if b.deception.tarpit.enabled && a.deception.tarpit.enabled {
        let (btp, atp) = (&b.deception.tarpit, &a.deception.tarpit);
        if atp.delay_ms < btp.delay_ms
            || atp.max_duration_ms < btp.max_duration_ms
            || atp.drip_interval_ms < btp.drip_interval_ms
            || atp.jitter_ms < btp.jitter_ms
            || atp.max_per_ip > btp.max_per_ip
        {
            down("deception.tarpit parameters weakened".into());
        }
    }
    let b_has_hp =
        b.deception.honeypot_backend.is_some() || b.deception.honeypot_backend_ref.is_some();
    let a_has_hp =
        a.deception.honeypot_backend.is_some() || a.deception.honeypot_backend_ref.is_some();
    if b_has_hp && !a_has_hp {
        down("deception.honeypotBackend removed".into());
    }
    for h in &bw.extra_headers {
        if !aw.extra_headers.iter().any(|x| x.eq_ignore_ascii_case(h)) {
            down(format!("waf.extraHeader {h:?} removed"));
        }
    }
    if bw.dangerous_upload_exts != aw.dangerous_upload_exts {
        let b_exts = super::waf::normalize_upload_exts(bw.dangerous_upload_exts.as_deref());
        let a_exts = super::waf::normalize_upload_exts(aw.dangerous_upload_exts.as_deref());
        for removed in b_exts.difference(&a_exts) {
            down(format!("waf.dangerousUploadExts {removed:?} removed"));
        }
    }
    if b.forensic.otlp_enabled && !a.forensic.otlp_enabled {
        down("forensic.otlpEnabled disabled".into());
    }
    if b.forensic.capture_headers && !a.forensic.capture_headers {
        down("forensic.captureHeaders disabled".into());
    }
    if a.forensic.max_body_preview_bytes < b.forensic.max_body_preview_bytes {
        down(format!(
            "forensic.maxBodyPreviewBytes shrunk ({} -> {})",
            b.forensic.max_body_preview_bytes, a.forensic.max_body_preview_bytes
        ));
    }
    if a.forensic.max_events_per_second < b.forensic.max_events_per_second {
        down(format!(
            "forensic.maxEventsPerSecond shrunk ({} -> {})",
            b.forensic.max_events_per_second, a.forensic.max_events_per_second
        ));
    }
    for h in &b.forensic.extra_redact_headers {
        if !a
            .forensic
            .extra_redact_headers
            .iter()
            .any(|x| x.eq_ignore_ascii_case(h))
        {
            down(format!("forensic.extraRedactHeaders {h:?} removed"));
        }
    }
    let b_has_fm = b.forensic.mirror_backend.is_some() || b.forensic.mirror_backend_ref.is_some();
    let a_has_fm = a.forensic.mirror_backend.is_some() || a.forensic.mirror_backend_ref.is_some();
    if b_has_fm && !a_has_fm {
        down("forensic.mirrorBackend removed".into());
    }
    let fb_rank = |f: super::deception::HoneypotFallback| match f {
        super::deception::HoneypotFallback::Block => 3u8,
        super::deception::HoneypotFallback::Tarpit => 2,
        super::deception::HoneypotFallback::Decoy => 1,
    };
    if fb_rank(a.deception.on_honeypot_unavailable) < fb_rank(b.deception.on_honeypot_unavailable) {
        down(format!(
            "deception.onHoneypotUnavailable weakened ({:?} -> {:?})",
            b.deception.on_honeypot_unavailable, a.deception.on_honeypot_unavailable
        ));
    }
    d.added_exclusions = aw
        .exclusions
        .iter()
        .filter(|e| !bw.exclusions.contains(e))
        .count();
    d.removed_exclusions = bw
        .exclusions
        .iter()
        .filter(|e| !aw.exclusions.contains(e))
        .count();
    if d.added_exclusions > 0 {
        down(format!("{} exclusion(s) added", d.added_exclusions));
    }
    if bt.scope != at.scope {
        d.taint_scope_change = Some((bt.scope, at.scope));
    }
    d.thresholds_changed = bth != ath;
    d
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct CorpusSample {
    pub name: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub client: String,
    pub body: String,
}
impl Default for CorpusSample {
    fn default() -> Self {
        Self {
            name: String::new(),
            method: "GET".into(),
            host: "app.example.test".into(),
            path: String::new(),
            headers: BTreeMap::new(),
            client: "203.0.113.50".into(),
            body: String::new(),
        }
    }
}
impl CorpusSample {
    fn to_req(&self) -> RequestData {
        let (rp, q) = self.path.split_once('?').unwrap_or((&self.path, ""));
        RequestData {
            method: self.method.clone(),
            host: self.host.clone(),
            path: crate::proxy::normalized_path(rp).unwrap_or_else(|_| rp.into()),
            query: q.into(),
            headers: self
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect::<BTreeMap<_, _>>()
                .into(),
            remote_addr: self.client.clone(),
            body: (!self.body.is_empty()).then(|| crate::body::BodyView {
                bytes: bytes::Bytes::copy_from_slice(self.body.as_bytes()),
                complete: true,
            }),
            ..Default::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SampleEval {
    pub name: String,
    pub path: String,
    pub action: DefenseAction,
    pub effective_action: DefenseAction,
    pub score: u32,
    pub hits: Vec<RuleHit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PolicyVerifySummary {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub mode: DefenseMode,
    pub taint_scope: TaintScope,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub mode: DefenseMode,
    pub taint_scope: TaintScope,
    pub diagnostics: Vec<String>,
    pub benign_checked: usize,
    pub false_positives: usize,
    pub attacks_checked: usize,
    pub attacks_detected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_results: Vec<SampleEval>,
    /// Minimal path + target + ruleIds exclusions auto-suggested for every benign false positive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_exclusions: Vec<ExclusionSpec>,
    /// Per-policy verification results when verifying a multi-document Kubernetes YAML manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies_verified: Vec<PolicyVerifySummary>,
    /// Optional observe-vs-enforce origin write-cutoff verification report (`--verify-cutoff`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff: Option<super::intel::CutoffCheckReport>,
}

fn suggest_minimal_exclusions(
    fp_hits: &BTreeMap<(String, String), std::collections::BTreeSet<String>>,
) -> Vec<ExclusionSpec> {
    fp_hits
        .iter()
        .filter_map(|((path, target), rule_ids)| {
            let ex = ExclusionSpec {
                path_prefix: Some(path.clone()),
                target: Some(target.clone()),
                rulesets: vec![],
                rule_ids: rule_ids.iter().cloned().collect(),
                skip_body: false,
                expires_at: None,
            };
            ex.validate().ok().map(|()| ex)
        })
        .collect()
}

pub fn verify_policy(
    cand: &DefensePolicy,
    gw: Option<&DefensePolicy>,
    benign: &[CorpusSample],
    attacks: &[CorpusSample],
) -> VerifyReport {
    let fail = |p: &DefensePolicy, e: anyhow::Error| VerifyReport {
        mode: p.mode,
        taint_scope: p.taint.scope,
        diagnostics: vec![format!("{e:#}")],
        ..Default::default()
    };
    let eff = match gw {
        Some(g) => match DefensePolicy::merge_gateway_and_route(g, cand) {
            Ok(m) => m,
            Err(e) => return fail(cand, e),
        },
        None => {
            if let Err(e) = cand.validate() {
                return fail(cand, e);
            }
            cand.clone()
        }
    };
    let compiled = match eff.compile(
        eff.deception.honeypot_backend.clone(),
        eff.forensic.mirror_backend.clone(),
    ) {
        Ok(c) => c,
        Err(e) => return fail(&eff, e),
    };
    let (mut diags, mut results, mut fps, mut det) = (Vec::new(), Vec::new(), 0, 0);
    let mut fp_map: BTreeMap<(String, String), std::collections::BTreeSet<String>> =
        BTreeMap::new();
    for (is_atk, list) in [(false, benign), (true, attacks)] {
        for (i, s) in list.iter().enumerate() {
            let req = s.to_req();
            let mut v = super::evaluate(
                &compiled,
                "verify-route",
                &req,
                Some(&s.path),
                &TaintTable::new(64),
                Instant::now(),
            );
            if !is_atk && (v.action.is_intervening() || v.action == DefenseAction::ForensicMirror) {
                fps += 1;
                diags.push(format!(
                    "false positive #{i} ({:?}): {}, rules={}",
                    s.name,
                    v.action.as_str(),
                    v.rule_ids_csv()
                ));
                let clean_path = if req.path.starts_with('/') {
                    req.path.clone()
                } else {
                    format!("/{}", req.path)
                };
                for h in &v.hits {
                    if h.ruleset == "decoy" {
                        continue;
                    }
                    let rule_id =
                        h.id.split_once(':')
                            .map_or(h.id.as_str(), |(prefix, _)| prefix);
                    fp_map
                        .entry((clean_path.clone(), h.field.clone()))
                        .or_default()
                        .insert(rule_id.to_owned());
                }
            } else if is_atk {
                if v.action != DefenseAction::Allow || !v.hits.is_empty() {
                    det += 1;
                } else {
                    diags.push(format!("missed attack #{i} ({:?}): {}", s.name, s.path));
                }
            }
            let name = if s.name.is_empty() {
                format!("{}-{i}", if is_atk { "attack" } else { "benign" })
            } else {
                s.name.clone()
            };
            results.push(SampleEval {
                name,
                path: s.path.clone(),
                action: v.action,
                effective_action: v.effective_action,
                score: v.effective_score,
                hits: v.take_hits(),
            });
        }
    }
    VerifyReport {
        ok: diags.is_empty(),
        sha256: Some(compiled.digest.clone()),
        mode: eff.mode,
        taint_scope: eff.taint.scope,
        diagnostics: diags,
        benign_checked: benign.len(),
        false_positives: fps,
        attacks_checked: attacks.len(),
        attacks_detected: det,
        sample_results: results,
        suggested_exclusions: suggest_minimal_exclusions(&fp_map),
        policies_verified: vec![],
        cutoff: None,
    }
}

fn reference_grant_allows(
    grants: &[Value],
    from_ns: &str,
    to_ns: &str,
    target_kind: &str,
    target_name: &str,
) -> bool {
    grants.iter().any(|g| {
        if g["metadata"]["namespace"].as_str() != Some(to_ns) {
            return false;
        }
        let from_ok = g["spec"]["from"].as_array().into_iter().flatten().any(|f| {
            f["group"].as_str() == Some(SECURITY_POLICY_GROUP)
                && f["kind"].as_str() == Some(SECURITY_POLICY_KIND)
                && f["namespace"].as_str() == Some(from_ns)
        });
        let to_ok = g["spec"]["to"].as_array().into_iter().flatten().any(|t| {
            let grp = t["group"].as_str().unwrap_or("");
            let kind = t["kind"].as_str().unwrap_or("");
            let nm = t["name"].as_str();
            grp.is_empty() && kind == target_kind && nm.is_none_or(|n| n == target_name)
        });
        from_ok && to_ok
    })
}

/// Verifies a single- or multi-document YAML/JSON manifest, automatically cross-validating
/// Gateway baseline + Route merges (`locked: true`) and bundled `ReferenceGrant`s.
pub fn verify_manifest(
    manifest: &ParsedManifest,
    explicit_gw: Option<&DefensePolicy>,
    benign: &[CorpusSample],
    attacks: &[CorpusSample],
) -> VerifyReport {
    if manifest.policies.len() == 1 {
        let mut rep = verify_policy(&manifest.policies[0].policy, explicit_gw, benign, attacks);
        check_manifest_k8s_target_refs(&manifest.policies[0], &mut rep.diagnostics);
        check_manifest_ref_grants(
            &manifest.policies[0],
            &manifest.reference_grants,
            &mut rep.diagnostics,
        );
        rep.ok = rep.diagnostics.is_empty();
        return rep;
    }
    let gw_entries: Vec<_> = manifest
        .policies
        .iter()
        .filter(|e| e.target_kind.as_deref() == Some("Gateway"))
        .collect();
    let bundled_gw = gw_entries.first().copied();
    let gw_policy = explicit_gw.or_else(|| bundled_gw.map(|e| &e.policy));
    let mut agg = VerifyReport {
        ok: true,
        mode: gw_policy.map_or(DefenseMode::Off, |g| g.mode),
        taint_scope: gw_policy.map_or(TaintScope::Gateway, |g| g.taint.scope),
        ..Default::default()
    };
    if gw_entries.len() > 1 {
        agg.diagnostics.push(format!(
            "Conflicted: manifest defines {} Gateway SecurityPolicies (at most 1 per Gateway)",
            gw_entries.len()
        ));
    }
    for (idx, entry) in manifest.policies.iter().enumerate() {
        let is_gw = entry.target_kind.as_deref() == Some("Gateway");
        let label = entry
            .name
            .clone()
            .unwrap_or_else(|| format!("policy-{idx}"));
        let mut sub = verify_policy(
            &entry.policy,
            if is_gw { None } else { gw_policy },
            benign,
            attacks,
        );
        check_manifest_k8s_target_refs(entry, &mut sub.diagnostics);
        check_manifest_ref_grants(entry, &manifest.reference_grants, &mut sub.diagnostics);
        sub.ok = sub.diagnostics.is_empty();
        if is_gw && agg.sha256.is_none() {
            agg.sha256 = sub.sha256.clone();
            agg.mode = sub.mode;
            agg.taint_scope = sub.taint_scope;
        }
        agg.benign_checked += sub.benign_checked;
        agg.false_positives += sub.false_positives;
        agg.attacks_checked += sub.attacks_checked;
        agg.attacks_detected += sub.attacks_detected;
        for d in &sub.diagnostics {
            agg.diagnostics.push(format!("[{label}] {d}"));
        }
        for ex in sub.suggested_exclusions {
            if !agg.suggested_exclusions.contains(&ex) {
                agg.suggested_exclusions.push(ex);
            }
        }
        agg.sample_results.extend(sub.sample_results);
        agg.policies_verified.push(PolicyVerifySummary {
            name: label,
            namespace: entry.namespace.clone(),
            target_kind: entry.target_kind.clone(),
            ok: sub.ok,
            sha256: sub.sha256,
            mode: sub.mode,
            taint_scope: sub.taint_scope,
            diagnostics: sub.diagnostics,
        });
    }
    if agg.sha256.is_none() {
        agg.sha256 = agg.policies_verified.first().and_then(|p| p.sha256.clone());
    }
    agg.ok = agg.diagnostics.is_empty();
    agg
}

fn check_manifest_k8s_target_refs(entry: &ParsedPolicyEntry, diags: &mut Vec<String>) {
    let Some(doc) = &entry.k8s_doc else {
        return;
    };
    let Some(refs) = doc["spec"]["targetRefs"].as_array() else {
        diags.push("invalid SecurityPolicy: spec.targetRefs must be a non-empty array".into());
        return;
    };
    if refs.is_empty() || refs.len() > 16 {
        diags.push(format!(
            "invalid SecurityPolicy: spec.targetRefs must contain 1..=16 entries (found {})",
            refs.len()
        ));
        return;
    }
    for (idx, tref) in refs.iter().enumerate() {
        let group = tref["group"].as_str().unwrap_or(crate::gateway::GROUP);
        let kind = tref["kind"].as_str().unwrap_or("");
        let name = tref["name"].as_str().unwrap_or("");
        if !group.is_empty() && group != crate::gateway::GROUP {
            diags.push(format!(
                "invalid SecurityPolicy: spec.targetRefs[{idx}].group {group:?} must be {:?}",
                crate::gateway::GROUP
            ));
        }
        if !matches!(kind, "Gateway" | "HTTPRoute" | "GRPCRoute") {
            diags.push(format!(
                "invalid SecurityPolicy: spec.targetRefs[{idx}].kind {kind:?} must be Gateway, HTTPRoute, or GRPCRoute"
            ));
        }
        if !crate::tenancy::dns_subdomain_name(name) {
            diags.push(format!(
                "invalid SecurityPolicy: spec.targetRefs[{idx}].name {name:?} is not a valid DNS subdomain name"
            ));
        }
        if let Some(ns) = tref["namespace"].as_str()
            && entry.namespace.as_deref().is_some_and(|ens| ens != ns)
        {
            diags.push(format!(
                "invalid SecurityPolicy: spec.targetRefs[{idx}].namespace {ns:?} must match policy namespace {:?}",
                entry.namespace
            ));
        }
    }
}

fn check_manifest_ref_grants(entry: &ParsedPolicyEntry, grants: &[Value], diags: &mut Vec<String>) {
    if grants.is_empty() {
        return;
    }
    let Some(from_ns) = entry.namespace.as_deref() else {
        return;
    };
    let refs = [
        (
            entry.policy.deception.honeypot_backend_ref.as_ref(),
            "honeypotBackendRef",
        ),
        (
            entry.policy.forensic.mirror_backend_ref.as_ref(),
            "mirrorBackendRef",
        ),
    ];
    for (bref, lbl) in refs {
        if let Some(b) = bref
            && let Some(to_ns) = b.namespace.as_deref()
            && to_ns != from_ns
            && !reference_grant_allows(grants, from_ns, to_ns, "Service", &b.name)
        {
            diags.push(format!(
                "RefNotPermitted: {lbl} {to_ns}/{} is not authorized by bundled ReferenceGrant from {from_ns}",
                b.name
            ));
        }
    }
    for key in &entry.policy.kya.keys {
        if let Some(sref) = &key.secret_ref
            && let Some(to_ns) = sref.namespace.as_deref()
            && to_ns != from_ns
            && !reference_grant_allows(grants, from_ns, to_ns, "Secret", &sref.name)
        {
            diags.push(format!(
                "RefNotPermitted: kya key {:?} secretRef {to_ns}/{} is not authorized by bundled ReferenceGrant from {from_ns}",
                key.key_id, sref.name
            ));
        }
    }
    for sref in &entry.policy.scanner_allowlist.token_secret_refs {
        if let Some(to_ns) = sref.namespace.as_deref()
            && to_ns != from_ns
            && !reference_grant_allows(grants, from_ns, to_ns, "Secret", &sref.name)
        {
            diags.push(format!(
                "RefNotPermitted: scannerAllowlist.tokenSecretRefs {to_ns}/{} is not authorized by bundled ReferenceGrant from {from_ns}",
                sref.name
            ));
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PatchOp {
    SetMode {
        mode: DefenseMode,
    },
    UpsertRule {
        rule: CustomRuleSpec,
    },
    RemoveRule {
        id: String,
    },
    AddExclusion {
        exclusion: ExclusionSpec,
    },
    RemoveExclusion {
        #[serde(default)]
        path_prefix: Option<String>,
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        rule_ids: Option<Vec<String>>,
        #[serde(default)]
        rulesets: Option<Vec<String>>,
    },
    UpsertDecoy {
        decoy: DecoySpec,
    },
    RemoveDecoy {
        name: String,
    },
    SetTaint {
        #[serde(default)]
        enabled: Option<bool>,
        #[serde(default)]
        scope: Option<TaintScope>,
        #[serde(default)]
        inherit_gateway_taint: Option<bool>,
        #[serde(default)]
        key_mode: Option<super::taint::TaintKeyMode>,
        #[serde(default)]
        key_header: Option<String>,
        #[serde(default)]
        key_cookie: Option<String>,
        #[serde(default)]
        ttl: Option<String>,
        #[serde(default)]
        trap_score: Option<u32>,
        #[serde(default)]
        ban_score: Option<u32>,
        #[serde(default)]
        multi_class_trap_threshold: Option<u8>,
        #[serde(default)]
        no_xdp_ban_cidrs: Option<Vec<String>>,
        #[serde(default)]
        xdp_ban_enabled: Option<bool>,
        #[serde(default)]
        xdp_ban_ttl: Option<String>,
        #[serde(default)]
        response_feedback: Option<super::policy::ResponseFeedbackPolicy>,
    },
    SetThresholds {
        #[serde(default)]
        forensic_mirror: Option<u32>,
        #[serde(default)]
        honeypot: Option<u32>,
        #[serde(default)]
        block: Option<u32>,
    },
    SetRulesets {
        rulesets: Vec<String>,
    },
    SetRulesetMode {
        ruleset: String,
        mode: DefenseMode,
    },
    SetDecoyPacks {
        decoy_packs: Vec<String>,
    },
}

fn upsert_by<T: Clone>(vec: &mut Vec<T>, item: &T, same: impl Fn(&T) -> bool) {
    if let Some(x) = vec.iter_mut().find(|x| same(x)) {
        *x = item.clone();
    } else {
        vec.push(item.clone());
    }
}
fn remove_by<T>(vec: &mut Vec<T>, pred: impl Fn(&T) -> bool, msg: &str) -> Result<()> {
    let n = vec.len();
    vec.retain(|x| !pred(x));
    ensure!(vec.len() < n, "{msg}");
    Ok(())
}

pub fn apply_patch_ops(p: &mut DefensePolicy, ops: &[PatchOp]) -> Result<()> {
    ensure!(!ops.is_empty(), "patch requires at least one operation");
    macro_rules! set_opt { ($($d:expr => $s:expr;)*) => { $(if let Some(v) = $s { $d = v.clone(); })* }; }
    for op in ops {
        match op {
            PatchOp::SetMode { mode } => p.mode = *mode,
            PatchOp::UpsertRule { rule } => {
                rule.validate()?;
                upsert_by(&mut p.waf.custom_rules, rule, |r| r.id == rule.id);
            }
            PatchOp::RemoveRule { id } => remove_by(
                &mut p.waf.custom_rules,
                |r| r.id == *id,
                &format!("rule {id:?} not found"),
            )?,
            PatchOp::AddExclusion { exclusion } => {
                exclusion.validate()?;
                if !p.waf.exclusions.contains(exclusion) {
                    p.waf.exclusions.push(exclusion.clone());
                }
            }
            PatchOp::RemoveExclusion {
                path_prefix,
                target,
                rule_ids,
                rulesets,
            } => remove_by(
                &mut p.waf.exclusions,
                |e| {
                    e.path_prefix == *path_prefix
                        && e.target == *target
                        && rule_ids.as_ref().is_none_or(|ids| e.rule_ids == *ids)
                        && rulesets.as_ref().is_none_or(|rs| e.rulesets == *rs)
                },
                "matching exclusion not found",
            )?,
            PatchOp::UpsertDecoy { decoy } => {
                decoy.validate()?;
                upsert_by(&mut p.deception.decoys, decoy, |d| d.name == decoy.name);
            }
            PatchOp::RemoveDecoy { name } => remove_by(
                &mut p.deception.decoys,
                |d| d.name == *name,
                &format!("decoy {name:?} not found"),
            )?,
            PatchOp::SetTaint {
                enabled,
                scope,
                inherit_gateway_taint,
                key_mode,
                key_header,
                key_cookie,
                ttl,
                trap_score,
                ban_score,
                multi_class_trap_threshold,
                no_xdp_ban_cidrs,
                xdp_ban_enabled,
                xdp_ban_ttl,
                response_feedback,
            } => {
                set_opt! {
                    p.taint.enabled => enabled; p.taint.scope => scope; p.taint.inherit_gateway_taint => inherit_gateway_taint;
                    p.taint.key_mode => key_mode;
                    p.taint.ttl => ttl; p.taint.trap_score => trap_score; p.taint.ban_score => ban_score;
                    p.taint.multi_class_trap_threshold => multi_class_trap_threshold;
                    p.taint.no_xdp_ban_cidrs => no_xdp_ban_cidrs;
                    p.taint.xdp_ban.enabled => xdp_ban_enabled; p.taint.xdp_ban.ttl => xdp_ban_ttl;
                    p.taint.response_feedback => response_feedback;
                }
                if let Some(h) = key_header {
                    p.taint.key_header = (!h.trim().is_empty()).then(|| h.clone());
                }
                if let Some(c) = key_cookie {
                    p.taint.key_cookie = (!c.trim().is_empty()).then(|| c.clone());
                }
            }
            PatchOp::SetThresholds {
                forensic_mirror,
                honeypot,
                block,
            } => {
                set_opt! { p.waf.thresholds.forensic_mirror => forensic_mirror; p.waf.thresholds.honeypot => honeypot; p.waf.thresholds.block => block; }
            }
            PatchOp::SetRulesets { rulesets } => p.waf.rulesets = rulesets.clone(),
            PatchOp::SetRulesetMode { ruleset, mode } => {
                p.waf.ruleset_modes.insert(ruleset.clone(), *mode);
            }
            PatchOp::SetDecoyPacks { decoy_packs } => {
                p.deception.decoy_packs = decoy_packs.clone();
            }
        }
    }
    p.validate()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WriteResult {
    pub applied: bool,
    pub dry_run: bool,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
    pub new_sha256: String,
    pub diff: DefenseDiff,
    pub verify: VerifyReport,
}

fn gate_write(
    prev: Option<&DefensePolicy>,
    prev_sha: Option<&str>,
    cand: &DefensePolicy,
    guard: &WriteGuard,
    exp: Option<&str>,
    allow_down: bool,
) -> Result<(VerifyReport, DefenseDiff, String)> {
    if let Some(e) = exp {
        ensure!(
            prev_sha == Some(e),
            "DEFENSE_CONFLICT_RETRY: expected {e}, found {prev_sha:?}"
        );
    }
    let verify = verify_policy(cand, None, &[], &[]);
    ensure!(
        verify.ok,
        "DEFENSE_VERIFY_FAILED: {}",
        verify.diagnostics.join("; ")
    );
    let new_sha = verify.sha256.clone().unwrap_or_default();
    let diff = diff_policies(prev.unwrap_or(&DefensePolicy::default()), cand);
    if prev.is_some() && diff.is_downgrade && !(guard.allow_downgrade && allow_down) {
        bail!(
            "DEFENSE_DOWNGRADE_FORBIDDEN: {}",
            diff.downgrade_reasons.join("; ")
        );
    }
    Ok((verify, diff, new_sha))
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    reject_symlink(path)?;
    crate::controls::write_atomic(path, bytes, Some(0o600), true)
}

fn read_history_index(dir: &Path) -> Result<Vec<String>> {
    let p = dir.join(HISTORY_INDEX_FILE);
    if !p.exists() {
        return Ok(Vec::new());
    }
    reject_symlink(&p)?;
    Ok(serde_json::from_slice(&crate::controls::read_bounded(
        &p,
        64 * 1024,
    )?)?)
}

fn acquire_defense_history_lock(dir: &Path) -> Result<fs::File> {
    reject_symlink(dir)?;
    fs::create_dir_all(dir)?;
    let lock_path = dir.join("lock");
    reject_symlink(&lock_path)?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)?
    };
    #[cfg(not(unix))]
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)?;
    #[cfg(unix)]
    crate::history::acquire_lock(&file).context("defense history directory already in use")?;
    Ok(file)
}

pub(crate) fn record_defense_audit(
    guard: &WriteGuard,
    op: &str,
    target: &str,
    result: &str,
    detail: Option<&str>,
) -> Result<()> {
    let Some(sink) = &guard.audit_sink else {
        return Ok(());
    };
    let operation = format!("{op}:{target}");
    let rec = crate::audit::AuditRecord::new(guard.effective_actor(), &operation, 0, result, true)
        .with_detail(detail);
    sink.record_event(&rec)
}

/// Deterministic ordered history backed by `index.json` + exclusive `flock` + optional
/// [`crate::history::HistoryCipher`] encryption + symlink checks.
fn save_history_revision(
    dir: &Path,
    sha: &str,
    bytes: &[u8],
    cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<()> {
    let _lock = acquire_defense_history_lock(dir)?;
    let rev = dir.join(format!("{sha}.json"));
    reject_symlink(&rev)?;
    if !rev.exists() {
        let payload = match cipher {
            Some(c) => {
                let ctx = crate::history::HistoryContext::new(dir);
                c.encrypt_with_context(bytes, &ctx)?
            }
            None => bytes.to_vec(),
        };
        atomic_write_file(&rev, &payload)?;
    }
    let mut idx = read_history_index(dir)?;
    idx.retain(|s| s != sha);
    idx.push(sha.to_owned());
    let retention = max_history_revisions();
    while idx.len() > retention {
        let old = idx.remove(0);
        if !idx.contains(&old) {
            let _ = fs::remove_file(dir.join(format!("{old}.json")));
        }
    }
    atomic_write_file(&dir.join(HISTORY_INDEX_FILE), &serde_json::to_vec(&idx)?)
}

fn load_history_revision(
    hist_dir: &Path,
    sha: &str,
    cipher: Option<&dyn crate::history::HistoryCipher>,
) -> Result<DefensePolicy> {
    let path = hist_dir.join(format!("{sha}.json"));
    reject_symlink(&path)?;
    let raw = crate::controls::read_bounded(&path, MAX_POLICY_FILE_BYTES.saturating_mul(2))?;
    let plaintext = match cipher {
        Some(c) => {
            let ctx = crate::history::HistoryContext::new(hist_dir);
            if !c.is_encrypted(&raw)
                && std::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| parse_policy_document(s).ok())
                    .is_some()
            {
                bail!(
                    "defense history revision {sha} is unencrypted plaintext; refusing to bypass configured HistoryCipher"
                );
            }
            c.decrypt_with_context(&raw, &ctx)?
        }
        None => raw,
    };
    let text = std::str::from_utf8(&plaintext).context(
        "defense history revision is not readable UTF-8 (it may be encrypted with a HistoryCipher)",
    )?;
    Ok(parse_policy_document(text)?.0)
}

#[allow(clippy::too_many_arguments)]
pub fn apply_to_file(
    target: &Path,
    cand: &DefensePolicy,
    guard: &WriteGuard,
    exp: Option<&str>,
    dry_run: bool,
    allow_down: bool,
    reload_pid: Option<u32>,
) -> Result<WriteResult> {
    let resolved = guard.check_file_target(target)?;
    let (prev, prev_sha, prev_bytes) = if resolved.exists() {
        let raw = crate::controls::read_bounded(&resolved, MAX_POLICY_FILE_BYTES)?;
        let (p, _) = parse_policy_document(std::str::from_utf8(&raw)?)?;
        let sha = p.digest()?;
        (Some(p), Some(sha), Some(raw))
    } else {
        (None, None, None)
    };
    let (verify, diff, new_sha256) = gate_write(
        prev.as_ref(),
        prev_sha.as_deref(),
        cand,
        guard,
        exp,
        allow_down,
    )?;
    if let Some(pid) = reload_pid {
        ensure!(
            (2..=i32::MAX as u32).contains(&pid),
            "invalid reload_pid {pid}: must be in 2..={}",
            i32::MAX
        );
    }
    if !dry_run {
        let target_label = resolved.display().to_string();
        record_defense_audit(
            guard,
            "defense/apply-file",
            &target_label,
            "attempt",
            Some(&new_sha256),
        )?;
        if let (Some(hd), Some(sha), Some(b)) = (&guard.history_dir, &prev_sha, &prev_bytes) {
            save_history_revision(hd, sha, b, guard.history_cipher.as_deref())?;
        }
        let mut payload = serde_json::to_vec_pretty(cand)?;
        payload.push(b'\n');
        atomic_write_file(&resolved, &payload)?;
        #[cfg(unix)]
        if let Some(pid) = reload_pid {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGHUP);
            }
        }
        #[cfg(not(unix))]
        let _ = reload_pid;
        if let Err(e) = record_defense_audit(
            guard,
            "defense/apply-file",
            &target_label,
            "committed",
            Some(&new_sha256),
        ) {
            log::error!("defense apply-file audit: {e}");
        }
    }
    Ok(WriteResult {
        applied: !dry_run,
        dry_run,
        target: resolved.display().to_string(),
        previous_sha256: prev_sha,
        new_sha256,
        diff,
        verify,
    })
}

pub fn patch_file(
    target: &Path,
    ops: &[PatchOp],
    guard: &WriteGuard,
    exp: Option<&str>,
    dry_run: bool,
    allow_down: bool,
    reload_pid: Option<u32>,
) -> Result<WriteResult> {
    let resolved = guard.check_file_target(target)?;
    let mut p = if resolved.exists() {
        load_policy_file(&resolved)?.0
    } else {
        DefensePolicy::default()
    };
    apply_patch_ops(&mut p, ops)?;
    apply_to_file(&resolved, &p, guard, exp, dry_run, allow_down, reload_pid)
}

pub fn rollback_file(
    target: &Path,
    hist_dir: &Path,
    rev: Option<&str>,
    guard: &WriteGuard,
    reload_pid: Option<u32>,
) -> Result<WriteResult> {
    let resolved = guard.check_file_target(target)?;
    let restored = {
        let _lock = acquire_defense_history_lock(hist_dir)?;
        let sha = match rev {
            Some(r) => r.to_owned(),
            None => read_history_index(hist_dir)?
                .pop()
                .context("no saved revisions in history_dir")?,
        };
        ensure!(
            sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid revision {sha:?}"
        );
        let restored = load_history_revision(hist_dir, &sha, guard.history_cipher.as_deref())?;
        let actual_sha = restored.digest()?;
        ensure!(
            actual_sha == sha,
            "DEFENSE_HISTORY_TAMPERED: revision {sha} digest mismatch (found {actual_sha})"
        );
        restored
    };
    let mut rb = guard.clone();
    rb.allow_downgrade = true;
    apply_to_file(&resolved, &restored, &rb, None, false, true, reload_pid)
}

/// Runs a short-lived single-threaded Tokio future safely whether or not the caller is
/// already inside a Tokio runtime (shared between `defense::cli` and `script::agent`).
pub(crate) fn run_k8s_blocking<F, T>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>> + Send,
    T: Send,
{
    let exec = || {
        crate::tls_policy::init_crypto_provider();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("create tokio runtime for K8s API client")?
            .block_on(fut)
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            s.spawn(exec)
                .join()
                .map_err(|_| anyhow::anyhow!("k8s thread panicked"))?
        })
    } else {
        exec()
    }
}

#[cfg(feature = "kubernetes")]
async fn k8s_api(ns: &str) -> Result<Api<DynamicObject>> {
    crate::tls_policy::init_crypto_provider();
    let ar = ApiResource::from_gvk(&GroupVersionKind::gvk(
        SECURITY_POLICY_GROUP,
        SECURITY_POLICY_VERSION,
        SECURITY_POLICY_KIND,
    ));
    Ok(Api::namespaced_with(Client::try_default().await?, ns, &ar))
}
#[cfg(feature = "kubernetes")]
fn k8s_get(ns: &str, name: &str) -> Result<DynamicObject> {
    ensure!(
        crate::tenancy::namespace_name(ns) && crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes SecurityPolicy {ns:?}/{name:?}"
    );
    run_k8s_blocking(async move {
        k8s_api(ns)
            .await?
            .get(name)
            .await
            .with_context(|| format!("get SecurityPolicy {ns}/{name}"))
    })
}
#[cfg(feature = "kubernetes")]
fn k8s_spec(obj: &DynamicObject) -> Result<K8sSpec> {
    Ok(serde_json::from_value(obj.data["spec"].clone())?)
}

fn effective_for_inspect(
    entry: &ParsedPolicyEntry,
    gw: Option<&DefensePolicy>,
) -> Result<DefensePolicy> {
    match gw {
        Some(g) => DefensePolicy::merge_gateway_and_route(g, &entry.policy),
        None => {
            entry.policy.validate()?;
            Ok(entry.policy.clone())
        }
    }
}

pub fn inspect_file(path: &Path, gw_path: Option<&Path>) -> Result<Value> {
    let manifest = load_policy_manifest(path)?;
    let ext_gw = gw_path.map(load_policy_file).transpose()?.map(|(p, _)| p);
    if manifest.policies.len() == 1 {
        let entry = &manifest.policies[0];
        let eff = effective_for_inspect(entry, ext_gw.as_ref())?;
        return Ok(json!({
            "target": path.display().to_string(),
            "kind": if entry.k8s_doc.is_some() { SECURITY_POLICY_KIND } else { "StandaloneDefensePolicy" },
            "sha256": eff.digest()?, "mode": eff.mode, "locked": eff.locked, "taint_scope": eff.taint.scope,
            "policy": entry.policy, "effective_policy": eff,
        }));
    }
    let bundled_gw = manifest
        .policies
        .iter()
        .find(|e| e.target_kind.as_deref() == Some("Gateway"))
        .map(|e| &e.policy);
    let gw = ext_gw.as_ref().or(bundled_gw);
    let mut items = Vec::with_capacity(manifest.policies.len());
    for entry in &manifest.policies {
        let is_gw = entry.target_kind.as_deref() == Some("Gateway");
        let eff = effective_for_inspect(entry, (!is_gw).then_some(gw).flatten())?;
        items.push(json!({
            "name": entry.name,
            "namespace": entry.namespace,
            "target_kind": entry.target_kind,
            "sha256": eff.digest()?,
            "mode": eff.mode,
            "locked": eff.locked,
            "taint_scope": eff.taint.scope,
            "policy": entry.policy,
            "effective_policy": eff,
        }));
    }
    Ok(json!({
        "target": path.display().to_string(),
        "kind": "MultiDocumentSecurityPolicyBundle",
        "count": items.len(),
        "reference_grants": manifest.reference_grants.len(),
        "ignored_kinds": manifest.ignored_kinds,
        "policies": items,
    }))
}

#[cfg(not(feature = "kubernetes"))]
pub fn inspect_k8s(_ns: &str, _name: &str) -> Result<Value> {
    bail!("Kubernetes SecurityPolicy inspection requires building with `--features kubernetes`")
}

#[cfg(feature = "kubernetes")]
pub fn inspect_k8s(ns: &str, name: &str) -> Result<Value> {
    let obj = k8s_get(ns, name)?;
    let spec = k8s_spec(&obj)?;
    let p = spec.to_defense_policy();
    Ok(json!({
        "target": format!("{ns}/{name}"), "kind": SECURITY_POLICY_KIND, "resource_version": obj.resource_version(),
        "sha256": p.digest()?, "mode": p.mode, "locked": p.locked, "taint_scope": p.taint.scope,
        "target_refs": spec.target_refs, "policy": p, "status": obj.data.get("status").cloned().unwrap_or(Value::Null),
    }))
}

#[cfg(feature = "kubernetes")]
fn encode_prev_spec_annotation(raw_json: &str) -> Option<String> {
    if raw_json.len() <= RAW_K8S_PREV_SPEC_PLAIN_BYTES {
        return Some(raw_json.to_owned());
    }
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(raw_json.as_bytes()).ok()?;
    let gz = enc.finish().ok()?;
    let encoded = format!(
        "{PREV_SPEC_GZIP_PREFIX}{}",
        crate::script::encode_base64(&gz)
    );
    (encoded.len() <= MAX_K8S_PREV_SPEC_ANNOTATION_BYTES).then_some(encoded)
}

#[cfg(feature = "kubernetes")]
fn decode_prev_spec_annotation(raw: &str) -> Result<K8sSpec> {
    use std::io::Read;
    if let Some(b64) = raw.strip_prefix(PREV_SPEC_GZIP_PREFIX) {
        let gz = crate::script::decode_base64(b64)
            .context("decode base64 previous-defense-spec annotation")?;
        let mut dec = flate2::read::GzDecoder::new(gz.as_slice());
        let mut out = Vec::new();
        dec.by_ref()
            .take((MAX_POLICY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .context("decompress gzip previous-defense-spec annotation")?;
        ensure!(
            out.len() <= MAX_POLICY_FILE_BYTES,
            "decompressed previous-defense-spec exceeds {MAX_POLICY_FILE_BYTES} bytes"
        );
        return serde_json::from_slice(&out).context("parse decompressed previous-defense-spec");
    }
    serde_json::from_str(raw).context("parse previous-defense-spec")
}

#[cfg(not(feature = "kubernetes"))]
#[allow(clippy::too_many_arguments)]
pub fn apply_to_k8s(
    _ns: &str,
    _name: &str,
    _spec: &K8sSpec,
    _guard: &WriteGuard,
    _exp: Option<&str>,
    _reason: &str,
    _dry_run: bool,
    _allow_down: bool,
) -> Result<WriteResult> {
    bail!("Kubernetes SecurityPolicy apply requires building with `--features kubernetes`")
}

#[cfg(feature = "kubernetes")]
#[allow(clippy::too_many_arguments)]
pub fn apply_to_k8s(
    ns: &str,
    name: &str,
    spec: &K8sSpec,
    guard: &WriteGuard,
    exp: Option<&str>,
    reason: &str,
    dry_run: bool,
    allow_down: bool,
) -> Result<WriteResult> {
    ensure!(
        !reason.trim().is_empty() && spec.target_refs.len() == 1,
        "audit reason and single targetRef required"
    );
    ensure!(
        crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes SecurityPolicy name {name:?}"
    );
    guard.check_k8s_target(ns, spec.target_refs[0].kind.as_deref().unwrap_or(""))?;
    let cand = spec.to_defense_policy();
    run_k8s_blocking(async move {
        let api = k8s_api(ns).await?;
        let (prev, prev_sha, prev_raw, prev_rv) = if let Some(obj) = api.get_opt(name).await? {
            let ps = k8s_spec(&obj)?;
            for r in &ps.target_refs {
                guard.check_k8s_target(ns, r.kind.as_deref().unwrap_or(""))?;
            }
            ensure!(
                ps.target_refs == spec.target_refs,
                "DEFENSE_TARGET_MUTATION_FORBIDDEN: cannot change targetRefs of existing SecurityPolicy {ns}/{name}"
            );
            let baseline_changed = (ps.access_baseline.is_some()
                && spec.access_baseline != ps.access_baseline)
                || (ps.mirror_baseline.is_some() && spec.mirror_baseline != ps.mirror_baseline);
            if baseline_changed {
                ensure!(
                    guard.allow_downgrade && allow_down,
                    "DEFENSE_DOWNGRADE_FORBIDDEN: modifying or removing accessBaseline/mirrorBaseline requires --allow-downgrade"
                );
            }
            let p = ps.to_defense_policy();
            (
                Some(p.clone()),
                Some(p.digest()?),
                Some(serde_json::to_string(&ps)?),
                obj.resource_version(),
            )
        } else {
            (None, None, None, None)
        };
        let (verify, diff, new_sha256) = gate_write(
            prev.as_ref(),
            prev_sha.as_deref(),
            &cand,
            guard,
            exp,
            allow_down,
        )?;
        let mut anns = serde_json::Map::from_iter([
            (ANN_CHANGE_REASON.into(), json!(reason)),
            (ANN_LAST_SHA256.into(), json!(new_sha256)),
        ]);
        if let Some(ps) = prev_raw {
            if let Some(encoded) = encode_prev_spec_annotation(&ps) {
                anns.insert(ANN_PREV_SPEC.into(), json!(encoded));
            } else {
                // Explicitly clear any stale previous-defense-spec annotation so rollback
                // can never silently revert to an older superseded revision.
                log::warn!(
                    "SecurityPolicy {ns}/{name} previous spec ({} bytes) exceeds annotation limit even after gzip; clearing {ANN_PREV_SPEC}",
                    ps.len()
                );
                anns.insert(ANN_PREV_SPEC.into(), Value::Null);
            }
        }
        let mut meta = serde_json::Map::from_iter([
            ("name".into(), json!(name)),
            ("namespace".into(), json!(ns)),
            ("annotations".into(), Value::Object(anns)),
        ]);
        if exp.is_some()
            && let Some(rv) = prev_rv
        {
            meta.insert("resourceVersion".into(), json!(rv));
        }
        let body = json!({ "apiVersion": SECURITY_POLICY_API_VERSION, "kind": SECURITY_POLICY_KIND, "metadata": Value::Object(meta), "spec": spec });
        let pp = PatchParams::apply(guard.effective_field_manager()).force();
        api.patch(name, &pp.clone().dry_run(), &Patch::Apply(&body))
            .await
            .context("K8s DryRun failed")?;
        if !dry_run {
            let target_label = format!("{ns}/{name}");
            let audit_detail = format!("sha256={new_sha256} reason={reason}");
            record_defense_audit(
                guard,
                "defense/apply-k8s",
                &target_label,
                "attempt",
                Some(&audit_detail),
            )?;
            api.patch(name, &pp, &Patch::Apply(&body))
                .await
                .context("K8s Apply failed")?;
            if let Err(e) = record_defense_audit(
                guard,
                "defense/apply-k8s",
                &target_label,
                "committed",
                Some(&audit_detail),
            ) {
                log::error!("defense apply-k8s audit: {e}");
            }
        }
        Ok(WriteResult {
            applied: !dry_run,
            dry_run,
            target: format!("{ns}/{name}"),
            previous_sha256: prev_sha,
            new_sha256,
            diff,
            verify,
        })
    })
}

#[cfg(not(feature = "kubernetes"))]
#[allow(clippy::too_many_arguments)]
pub fn patch_k8s(
    _ns: &str,
    _name: &str,
    _ops: &[PatchOp],
    _guard: &WriteGuard,
    _exp: Option<&str>,
    _reason: &str,
    _dry_run: bool,
    _allow_down: bool,
) -> Result<WriteResult> {
    bail!("Kubernetes SecurityPolicy patch requires building with `--features kubernetes`")
}

#[cfg(feature = "kubernetes")]
#[allow(clippy::too_many_arguments)]
pub fn patch_k8s(
    ns: &str,
    name: &str,
    ops: &[PatchOp],
    guard: &WriteGuard,
    exp: Option<&str>,
    reason: &str,
    dry_run: bool,
    allow_down: bool,
) -> Result<WriteResult> {
    guard.check_k8s_target(ns, "")?;
    ensure!(
        crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes SecurityPolicy name {name:?}"
    );
    let spec = k8s_spec(&k8s_get(ns, name)?)?;
    for r in &spec.target_refs {
        guard.check_k8s_target(ns, r.kind.as_deref().unwrap_or(""))?;
    }
    let mut p = spec.to_defense_policy();
    apply_patch_ops(&mut p, ops)?;
    let mut next = K8sSpec::from_defense_policy(spec.target_refs, p);
    next.access_baseline = spec.access_baseline;
    next.mirror_baseline = spec.mirror_baseline;
    apply_to_k8s(ns, name, &next, guard, exp, reason, dry_run, allow_down)
}

#[cfg(not(feature = "kubernetes"))]
pub fn rollback_k8s(
    _ns: &str,
    _name: &str,
    _to_sha: Option<&str>,
    _emergency_observe: bool,
    _reason: &str,
    _guard: &WriteGuard,
) -> Result<WriteResult> {
    bail!("Kubernetes SecurityPolicy rollback requires building with `--features kubernetes`")
}

#[cfg(feature = "kubernetes")]
pub fn rollback_k8s(
    ns: &str,
    name: &str,
    to_sha: Option<&str>,
    emergency_observe: bool,
    reason: &str,
    guard: &WriteGuard,
) -> Result<WriteResult> {
    ensure!(!reason.trim().is_empty(), "audit reason required");
    ensure!(
        !emergency_observe || guard.allow_downgrade,
        "DEFENSE_DOWNGRADE_FORBIDDEN: emergency_observe requires --allow-downgrade"
    );
    guard.check_k8s_target(ns, "")?;
    ensure!(
        crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes SecurityPolicy name {name:?}"
    );
    let existing = k8s_get(ns, name)?;
    let existing_spec = k8s_spec(&existing)?;
    let target_spec = if emergency_observe {
        let mut s = existing_spec;
        s.mode = DefenseMode::Observe;
        s
    } else {
        let prev = decode_prev_spec_annotation(
            existing
                .annotations()
                .get(ANN_PREV_SPEC)
                .context("no saved previous-defense-spec")?,
        )?;
        ensure!(
            prev.target_refs == existing_spec.target_refs,
            "previous-defense-spec targetRefs mismatch"
        );
        if let Some(exp) = to_sha {
            ensure!(
                prev.to_defense_policy().digest()? == exp,
                "previous spec digest mismatch"
            );
        }
        prev
    };
    let mut rb = guard.clone();
    rb.allow_downgrade = true;
    apply_to_k8s(ns, name, &target_spec, &rb, None, reason, false, true)
}

#[derive(Clone, Copy)]
pub(crate) enum ExpectedDigest<'a> {
    Declared(&'a str),
    DeclaredOrEffective(&'a str),
}

#[cfg(all(test, feature = "kubernetes"))]
pub(crate) fn converged_k8s_policy(
    obj: &DynamicObject,
    expected: ExpectedDigest<'_>,
    replicas: usize,
) -> Result<Option<Value>> {
    converged_k8s_policy_for_controller(obj, expected, replicas, crate::gateway::CONTROLLER)
}

#[cfg(feature = "kubernetes")]
pub(crate) fn converged_k8s_policy_for_controller(
    obj: &DynamicObject,
    expected: ExpectedDigest<'_>,
    replicas: usize,
    controller_name: &str,
) -> Result<Option<Value>> {
    let st = &obj.data["status"];
    let target = format!("{}/{}", obj.namespace().unwrap_or_default(), obj.name_any());
    let mut current = false;
    for ancestor in st["ancestors"].as_array().into_iter().flatten() {
        if ancestor["controllerName"]
            .as_str()
            .is_some_and(|name| name != controller_name)
        {
            continue;
        }
        let mut accepted = false;
        let mut converged = false;
        for c in ancestor["conditions"].as_array().into_iter().flatten() {
            if obj
                .metadata
                .generation
                .is_some_and(|g| c["observedGeneration"].as_i64() != Some(g))
            {
                continue;
            }
            match c["type"].as_str() {
                Some("Accepted") if c["status"] == "False" => {
                    bail!(
                        "SecurityPolicy {target} rejected: [{}] {}",
                        c["reason"].as_str().unwrap_or("Invalid"),
                        c["message"].as_str().unwrap_or("")
                    );
                }
                Some("Accepted") => accepted = c["status"] == "True",
                Some("Converged") => converged = c["status"] == "True",
                _ => {}
            }
        }
        if !accepted || !converged {
            return Ok(None);
        }
        current = true;
    }
    let Some(effective) = st["observedDefenseDigest"]
        .as_str()
        .filter(|d| !d.is_empty())
    else {
        return Ok(None);
    };
    let ready = st["readyReplicas"].as_u64().unwrap_or(0) as usize;
    if !current || ready < replicas.max(1) {
        return Ok(None);
    }
    // Older CRDs prune the declared digest. Acknowledgement of the current
    // generation lets us recover it from the live spec without resolving refs.
    let declared = match st["observedDeclaredDigest"].as_str() {
        Some(d) => d.to_owned(),
        None if obj.metadata.generation.is_some() => k8s_spec(obj)?.to_defense_policy().digest()?,
        None => effective.to_owned(),
    };
    let matches = match expected {
        ExpectedDigest::Declared(sha) => declared == sha,
        ExpectedDigest::DeclaredOrEffective(sha) => declared == sha || effective == sha,
    };
    if !matches {
        return Ok(None);
    }
    Ok(Some(json!({
        "converged": true, "policy": target,
        "observed_declared_digest": declared, "observed_defense_digest": effective,
        "ready_replicas": ready, "mode": st["mode"], "taint_scope": st["taintScope"],
    })))
}

/// Wait for the declaration just applied, even when another revision would
/// resolve to the same effective policy.
pub fn wait_declared_k8s(
    ns: &str,
    name: &str,
    expected_sha: &str,
    replicas: usize,
    timeout_s: u64,
) -> Result<Value> {
    wait_declared_k8s_for_controller(
        ns,
        name,
        expected_sha,
        replicas,
        timeout_s,
        crate::gateway::CONTROLLER,
    )
}

pub fn wait_declared_k8s_for_controller(
    ns: &str,
    name: &str,
    expected_sha: &str,
    replicas: usize,
    timeout_s: u64,
    controller_name: &str,
) -> Result<Value> {
    wait_for_policy(
        ns,
        name,
        ExpectedDigest::Declared(expected_sha),
        replicas,
        timeout_s,
        controller_name,
    )
}

/// Standalone waits also accept an effective digest from an existing controller.
pub fn wait_k8s(
    ns: &str,
    name: &str,
    expected_sha: &str,
    replicas: usize,
    timeout_s: u64,
) -> Result<Value> {
    wait_k8s_for_controller(
        ns,
        name,
        expected_sha,
        replicas,
        timeout_s,
        crate::gateway::CONTROLLER,
    )
}

pub fn wait_k8s_for_controller(
    ns: &str,
    name: &str,
    expected_sha: &str,
    replicas: usize,
    timeout_s: u64,
    controller_name: &str,
) -> Result<Value> {
    wait_for_policy(
        ns,
        name,
        ExpectedDigest::DeclaredOrEffective(expected_sha),
        replicas,
        timeout_s,
        controller_name,
    )
}

#[cfg(not(feature = "kubernetes"))]
fn wait_for_policy(
    _ns: &str,
    _name: &str,
    _expected: ExpectedDigest<'_>,
    _replicas: usize,
    _timeout_s: u64,
    _controller_name: &str,
) -> Result<Value> {
    bail!("Kubernetes SecurityPolicy wait requires building with `--features kubernetes`")
}

#[cfg(feature = "kubernetes")]
fn wait_for_policy(
    ns: &str,
    name: &str,
    expected: ExpectedDigest<'_>,
    replicas: usize,
    timeout_s: u64,
    controller_name: &str,
) -> Result<Value> {
    ensure!(
        crate::tenancy::namespace_name(ns) && crate::tenancy::dns_subdomain_name(name),
        "invalid Kubernetes SecurityPolicy {ns:?}/{name:?}"
    );
    ensure!(
        (1..=3600).contains(&timeout_s),
        "timeout_seconds must be within 1..=3600"
    );
    let controller_name = controller_name.to_owned();
    let k8s_call_timeout = Duration::from_secs(crate::runtime::env_parse_clamped(
        "RGNIX_K8S_CALL_TIMEOUT_SECS",
        15u64,
        1,
        300,
    ));
    run_k8s_blocking(async move {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(timeout_s))
            .context("wait timeout overflow")?;
        let api = k8s_api(ns).await?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            ensure!(!remaining.is_zero(), "timed out waiting for {ns}/{name}");
            let call_timeout = remaining.min(k8s_call_timeout);
            let obj = tokio::time::timeout(call_timeout, api.get(name))
                .await
                .with_context(|| format!("timed out getting {ns}/{name}"))?
                .with_context(|| format!("get {ns}/{name}"))?;
            if let Some(result) =
                converged_k8s_policy_for_controller(&obj, expected, replicas, &controller_name)?
            {
                return Ok(result);
            }
            let st = &obj.data["status"];
            let obs = st["observedDefenseDigest"].as_str().unwrap_or("");
            let rdy = st["readyReplicas"].as_u64().unwrap_or(0);
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for {ns}/{name} ({obs:?}, {rdy}/{replicas})"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}

// ---------------------------------------------------------------------------
// Live Admin API Clients (Shared between `defense::cli` and `script::agent`)
// ---------------------------------------------------------------------------

pub(crate) fn validate_admin_origin(admin_url: &str) -> Result<String> {
    let url_parsed =
        url::Url::parse(admin_url).with_context(|| format!("invalid admin_url {admin_url:?}"))?;
    ensure!(
        matches!(url_parsed.scheme(), "http" | "https") && url_parsed.host_str().is_some(),
        "admin_url must be http:// or https://"
    );
    ensure!(
        url_parsed.username().is_empty() && url_parsed.password().is_none(),
        "admin_url must not contain embedded credentials"
    );
    ensure!(
        url_parsed.query().is_none()
            && url_parsed.fragment().is_none()
            && (url_parsed.path().is_empty() || url_parsed.path() == "/"),
        "admin_url must be a clean origin without path, query, or fragment"
    );
    Ok(admin_url.trim_end_matches('/').to_owned())
}

/// Runs a Tokio-safe blocking Admin HTTP client session (isolating `crate::http_client::blocking::Client`
/// onto a scoped OS thread whenever invoked inside a Tokio runtime to avoid drop panics).
pub(crate) fn with_admin_http<T: Send>(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    timeout: Duration,
    f: impl FnOnce(&crate::http_client::blocking::Client, &str, Option<&str>) -> Result<T> + Send,
) -> Result<T> {
    let base = validate_admin_origin(admin_url)?;
    let token = token_file
        .map(|p| {
            Ok::<_, anyhow::Error>(
                String::from_utf8(crate::controls::read_bounded(p, 4098)?)?
                    .trim()
                    .to_owned(),
            )
        })
        .transpose()?;
    let ca_pem = ca_file
        .map(|p| crate::controls::read_bounded(p, 1024 * 1024))
        .transpose()?;
    let exec = move || -> Result<T> {
        crate::tls_policy::init_crypto_provider();
        let connect_secs = crate::runtime::env_parse_clamped(
            "RGNIX_ADMIN_CLIENT_CONNECT_TIMEOUT_SECS",
            3u64,
            1,
            60,
        );
        let respect_proxy = std::env::var("RGNIX_ADMIN_RESPECT_PROXY")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"));
        let mut b = crate::http_client::blocking::Client::builder()
            .connect_timeout(Duration::from_secs(connect_secs))
            .timeout(timeout)
            .redirect(crate::http_client::redirect::Policy::none());
        if !respect_proxy {
            b = b.no_proxy();
        }
        if let Some(pem) = &ca_pem {
            for cert in crate::http_client::Certificate::from_pem_bundle(pem)? {
                b = b.add_root_certificate(cert);
            }
        }
        let client = b.build().context("build admin HTTP client")?;
        f(&client, &base, token.as_deref())
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::scope(|s| {
            s.spawn(exec)
                .join()
                .map_err(|_| anyhow::anyhow!("admin HTTP thread panicked"))?
        })
    } else {
        exec()
    }
}

pub(crate) fn send_admin_json(
    client: &crate::http_client::blocking::Client,
    method: crate::http_client::Method,
    url: &str,
    token: Option<&str>,
    body: Option<Vec<u8>>,
    max_bytes: usize,
) -> Result<(crate::http_client::StatusCode, Value)> {
    use std::io::Read;
    let mut req = client.request(method.clone(), url);
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(payload) = body {
        req = req.header("Content-Type", "application/json").body(payload);
    }
    let mut resp = req.send().with_context(|| format!("{method} {url}"))?;
    let status = resp.status();
    let mut bytes = Vec::new();
    resp.by_ref()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .context("read admin response")?;
    ensure!(
        bytes.len() <= max_bytes,
        "admin response exceeds {max_bytes} byte limit"
    );
    let val: Value = serde_json::from_slice(&bytes).context("decode admin JSON")?;
    Ok((status, val))
}

fn admin_http_json(
    method: crate::http_client::Method,
    admin_url: &str,
    path_and_query: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
) -> Result<Value> {
    admin_http_json_with_reason(method, admin_url, path_and_query, token_file, ca_file, None)
}

fn admin_http_json_with_reason(
    method: crate::http_client::Method,
    admin_url: &str,
    path_and_query: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    reason: Option<&str>,
) -> Result<Value> {
    let timeout_secs =
        crate::runtime::env_parse_clamped("RGNIX_ADMIN_CLIENT_TIMEOUT_SECS", 15u64, 1, 300);
    let max_resp = crate::runtime::env_parse_clamped(
        "RGNIX_ADMIN_MAX_RESPONSE_BYTES",
        crate::diagnostics::DEFAULT_ADMIN_MAX_RESPONSE_BYTES,
        256 * 1024,
        128 * 1024 * 1024,
    );
    let reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
        .map(str::to_owned);
    with_admin_http(
        admin_url,
        token_file,
        ca_file,
        Duration::from_secs(timeout_secs),
        move |client, base, token| {
            use std::io::Read;
            let url = format!("{base}{path_and_query}");
            let mut req = client.request(method.clone(), &url);
            if let Some(t) = token {
                req = req.bearer_auth(t);
            }
            if let Some(r) = &reason {
                req = req.header("x-rgnix-reason", r);
            }
            let mut resp = req.send().with_context(|| format!("{method} {url}"))?;
            let status = resp.status();
            let mut bytes = Vec::new();
            resp.by_ref()
                .take((max_resp + 1) as u64)
                .read_to_end(&mut bytes)
                .context("read admin response")?;
            ensure!(
                bytes.len() <= max_resp,
                "admin response exceeds {max_resp} byte limit"
            );
            let val: Value = serde_json::from_slice(&bytes).context("decode admin JSON")?;
            ensure!(status.is_success(), "admin API returned {status}: {val}");
            Ok(val)
        },
    )
}

pub fn admin_taint_list(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    limit: usize,
) -> Result<Value> {
    let q = format!("/v1/defense/taint?limit={}", limit.clamp(1, 500));
    admin_http_json(
        crate::http_client::Method::GET,
        admin_url,
        &q,
        token_file,
        ca_file,
    )
}

pub fn parse_discriminator_hash(raw: &str) -> Result<u64> {
    let s = raw.trim();
    let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    }
    .with_context(|| {
        format!("invalid discriminator hash {raw:?} (expected decimal u64 or 0x hex)")
    })?;
    ensure!(parsed != 0, "discriminator hash must be non-zero");
    Ok(parsed)
}

pub fn admin_taint_clear(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    ip: Option<&str>,
    route_hash: Option<u64>,
    all: bool,
) -> Result<Value> {
    admin_taint_clear_full(
        admin_url, token_file, ca_file, ip, None, route_hash, all, None,
    )
}

pub fn admin_taint_clear_with_reason(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    ip: Option<&str>,
    route_hash: Option<u64>,
    all: bool,
    reason: Option<&str>,
) -> Result<Value> {
    admin_taint_clear_full(
        admin_url, token_file, ca_file, ip, None, route_hash, all, reason,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn admin_taint_clear_full(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    ip: Option<&str>,
    disc: Option<u64>,
    route_hash: Option<u64>,
    all: bool,
    reason: Option<&str>,
) -> Result<Value> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    if all {
        ser.append_pair("all", "true");
    } else {
        ensure!(
            ip.is_some() || disc.is_some(),
            "specify --ip <addr>, --disc <hash>, or --all"
        );
        if let Some(raw_ip) = ip {
            let parsed: std::net::IpAddr = raw_ip.trim().parse().context("invalid IP address")?;
            ser.append_pair("ip", &parsed.to_string());
        }
        if let Some(d) = disc {
            ensure!(d != 0, "disc must be non-zero");
            ser.append_pair("disc", &d.to_string());
        }
        if let Some(rh) = route_hash {
            ser.append_pair("route_hash", &rh.to_string());
        }
    }
    let q = format!("/v1/defense/taint?{}", ser.finish());
    admin_http_json_with_reason(
        crate::http_client::Method::DELETE,
        admin_url,
        &q,
        token_file,
        ca_file,
        reason,
    )
}

/// Verifies a manifest and optionally runs the observe-vs-enforce origin-cutoff check.
pub fn verify_manifest_with_cutoff(
    manifest: &ParsedManifest,
    explicit_gw: Option<&DefensePolicy>,
    benign: &[CorpusSample],
    attacks: &[CorpusSample],
    run_cutoff: bool,
) -> VerifyReport {
    let mut rep = verify_manifest(manifest, explicit_gw, benign, attacks);
    if !run_cutoff || manifest.policies.is_empty() {
        return rep;
    }
    let bundled_gw = manifest
        .policies
        .iter()
        .find(|e| e.target_kind.as_deref() == Some("Gateway"))
        .map(|e| &e.policy);
    let gw = explicit_gw.or(bundled_gw);
    let mut last_cut: Option<super::intel::CutoffCheckReport> = None;
    let multi = manifest.policies.len() > 1;
    let has_non_gw = manifest
        .policies
        .iter()
        .any(|e| e.target_kind.as_deref() != Some("Gateway"));
    for (idx, entry) in manifest.policies.iter().enumerate() {
        let is_gw = entry.target_kind.as_deref() == Some("Gateway");
        if multi && is_gw && has_non_gw {
            continue;
        }
        let label = entry
            .name
            .clone()
            .unwrap_or_else(|| format!("policy-{idx}"));
        let eff = match gw {
            Some(g) if !is_gw && !std::ptr::eq(g, &entry.policy) => {
                DefensePolicy::merge_gateway_and_route(g, &entry.policy)
            }
            _ => Ok(entry.policy.clone()),
        };
        match eff.and_then(|p| super::intel::verify_cutoff(&p)) {
            Ok(cut) => {
                if !cut.ok {
                    for d in &cut.diagnostics {
                        if multi {
                            rep.diagnostics.push(format!("[{label}] cutoff: {d}"));
                        } else {
                            rep.diagnostics.push(format!("cutoff: {d}"));
                        }
                    }
                    rep.ok = false;
                }
                if last_cut.as_ref().is_none_or(|prev| prev.ok) {
                    last_cut = Some(cut);
                }
            }
            Err(e) => {
                if multi {
                    rep.diagnostics.push(format!("[{label}] cutoff: {e:#}"));
                } else {
                    rep.diagnostics.push(format!("cutoff: {e:#}"));
                }
                rep.ok = false;
            }
        }
    }
    rep.cutoff = last_cut;
    rep
}

/// Fetches live taint + recent forensic events from the Admin API and exports high-confidence
/// attacker threat intelligence in the requested format.
pub fn admin_export_intel(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    format: &str,
    min_level: super::taint::TaintLevel,
    min_score: u32,
    limit: usize,
) -> Result<Value> {
    let taint_val = admin_taint_list(admin_url, token_file, ca_file, limit)?;
    let entries: Vec<super::taint::TaintEntryView> =
        serde_json::from_value(taint_val["entries"].clone()).unwrap_or_default();
    let events: Vec<super::forensic::ForensicEvent> = admin_defense_events(
        admin_url,
        token_file,
        ca_file,
        limit.min(500),
        None,
        None,
        None,
    )
    .ok()
    .and_then(|v| serde_json::from_value(v["events"].clone()).ok())
    .unwrap_or_default();
    let indicators = super::intel::build_intel_indicators(&entries, &events, min_level, min_score);
    super::intel::format_intel_export(&indicators, format)
}

pub fn admin_defense_events(
    admin_url: &str,
    token_file: Option<&Path>,
    ca_file: Option<&Path>,
    limit: usize,
    route: Option<&str>,
    action: Option<&str>,
    ip: Option<&str>,
) -> Result<Value> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("limit", &limit.clamp(1, 65_536).to_string());
    if let Some(r) = route {
        ser.append_pair("route", r);
    }
    if let Some(a) = action {
        ser.append_pair("action", a);
    }
    if let Some(x) = ip {
        ser.append_pair("ip", x);
    }
    let q = format!("/v1/defense/events?{}", ser.finish());
    admin_http_json(
        crate::http_client::Method::GET,
        admin_url,
        &q,
        token_file,
        ca_file,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::defense::waf::CustomRuleSpec;

    #[test]
    fn diff_policies_flags_custom_rule_action_weakening_as_downgrade() {
        let mut before = DefensePolicy {
            mode: DefenseMode::Enforce,
            ..Default::default()
        };
        before.waf.custom_rules.push(CustomRuleSpec {
            id: "CVE-2026-0001".into(),
            targets: vec!["path".into()],
            pattern: "exploit".into(),
            score: 10,
            action: Some("block".into()),
            ..Default::default()
        });
        for weaker in [Some("honeypot"), Some("tarpit"), Some("observe"), None] {
            let mut after = before.clone();
            after.waf.custom_rules[0].action = weaker.map(str::to_owned);
            let diff = diff_policies(&before, &after);
            assert!(
                diff.is_downgrade,
                "weakening custom rule action block -> {weaker:?} must be flagged as downgrade"
            );
        }
    }

    #[test]
    fn bare_relative_filename_maps_parent_to_dot_and_prev_spec_annotation_compresses() {
        assert_eq!(
            parent_dir_or_dot(Path::new("defense.json")),
            Some(Path::new("."))
        );
        assert_eq!(
            parent_dir_or_dot(Path::new("sub/defense.json")),
            Some(Path::new("sub"))
        );
        assert_eq!(parent_dir_or_dot(Path::new("/")), None);
        let canon =
            canon_parent(Path::new("defense.json")).expect("bare relative filename must resolve");
        assert!(canon.ends_with("defense.json"));

        // 60 KiB decoy body exceeds 48 KiB raw threshold, but compresses cleanly with gzip+base64.
        let mut policy = DefensePolicy {
            mode: DefenseMode::Enforce,
            ..Default::default()
        };
        policy.deception.decoys.push(DecoySpec {
            name: "big-decoy".into(),
            match_paths: vec!["/.env".into()],
            body: "KEY=VALUE_LINE_0123456789\n".repeat(2500),
            ..Default::default()
        });
        let spec = K8sSpec::from_defense_policy(vec![], policy);
        let raw_json = serde_json::to_string(&spec).unwrap();
        assert!(raw_json.len() > RAW_K8S_PREV_SPEC_PLAIN_BYTES);
        let encoded = encode_prev_spec_annotation(&raw_json).expect("gzip+base64 must fit");
        assert!(encoded.starts_with(PREV_SPEC_GZIP_PREFIX));
        assert!(encoded.len() < RAW_K8S_PREV_SPEC_PLAIN_BYTES);
        let decoded = decode_prev_spec_annotation(&encoded).unwrap();
        assert_eq!(
            decoded.deception.decoys[0].body,
            spec.deception.decoys[0].body
        );

        // Plain JSON backwards compatibility.
        let small = serde_json::to_string(&K8sSpec::default()).unwrap();
        assert_eq!(
            encode_prev_spec_annotation(&small).as_deref(),
            Some(small.as_str())
        );
        assert!(decode_prev_spec_annotation(&small).is_ok());

        // Truly incompressible oversized payload returns None so caller explicitly clears stale annotation.
        let mut rng_state = 0x1234_5678_9abc_def0u64;
        let mut huge_random = String::with_capacity(200_000);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for _ in 0..200_000 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            huge_random.push(HEX[((rng_state >> 60) & 0xf) as usize] as char);
        }
        assert!(encode_prev_spec_annotation(&huge_random).is_none());
    }
}
