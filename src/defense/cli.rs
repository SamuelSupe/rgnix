//! Shared CLI (`rgnix defense`) & MCP (`rgnix mcp`) read/verify/write/rollback kernel.

use super::{
    DefenseAction, DefenseMode, DefensePolicy, RuleHit,
    deception::DecoySpec,
    taint::{TaintScope, TaintTable},
    waf::{CustomRuleSpec, ExclusionSpec},
};
use crate::{
    gateway::security_policy::{
        SECURITY_POLICY_API_VERSION, SECURITY_POLICY_GROUP, SECURITY_POLICY_KIND,
        SECURITY_POLICY_VERSION, Spec as K8sSpec,
    },
    script::RequestData,
};
use anyhow::{Context, Result, bail, ensure};
use kube::{
    Api, Client, ResourceExt,
    api::{Patch, PatchParams},
    core::{ApiResource, DynamicObject, GroupVersionKind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAX_POLICY_FILE_BYTES: usize = 512 * 1024;
const MAX_HISTORY_REVISIONS: usize = 20;
const MAX_K8S_PREV_SPEC_ANNOTATION_BYTES: usize = 48 * 1024;
const HISTORY_INDEX_FILE: &str = "index.json";

pub const ANN_CHANGE_REASON: &str = "rgnix.io/last-change-reason";
pub const ANN_LAST_SHA256: &str = "rgnix.io/last-defense-sha256";
pub const ANN_PREV_SPEC: &str = "rgnix.io/previous-defense-spec";

#[derive(Clone, Debug, Default)]
pub struct WriteGuard {
    pub enabled: bool,
    pub enforce_namespace_allowlist: bool,
    pub allowed_namespaces: Vec<String>,
    pub allow_gateway_policy: bool,
    pub allow_downgrade: bool,
    pub enforce_file_allowlist: bool,
    pub allowed_files: Vec<PathBuf>,
    pub history_dir: Option<PathBuf>,
}

fn canon_parent(p: &Path) -> Option<PathBuf> {
    p.parent()
        .filter(|x| !x.as_os_str().is_empty())?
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

pub fn parse_policy_document(raw: &str) -> Result<(DefensePolicy, Option<Value>)> {
    let val: Value = if raw.trim_start().starts_with('{') {
        serde_json::from_str(raw)?
    } else {
        serde_yaml_ng::from_str(raw)?
    };
    if val.get("kind").and_then(Value::as_str) == Some(SECURITY_POLICY_KIND) {
        let spec: K8sSpec = serde_json::from_value(val["spec"].clone())?;
        return Ok((spec.to_defense_policy(), Some(val)));
    }
    Ok((serde_json::from_value(val)?, None))
}

pub fn load_policy_file(path: &Path) -> Result<(DefensePolicy, Option<Value>)> {
    reject_symlink(path)?;
    parse_policy_document(std::str::from_utf8(&crate::controls::read_bounded(
        path,
        MAX_POLICY_FILE_BYTES,
    )?)?)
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
        (bt.enabled && !at.enabled, "taint disabled"),
        (
            bt.xdp_ban.enabled && !at.xdp_ban.enabled,
            "taint.xdpBan disabled",
        ),
        (
            aw.paranoia_level < bw.paranoia_level,
            "paranoiaLevel lowered",
        ),
        (bi_weak, "bodyInspect weakened"),
    ] {
        if flag {
            down(msg.into());
        }
    }
    let (bth, ath) = (&bw.thresholds, &aw.thresholds);
    for (lbl, x, y) in [
        ("taint.trapScore", bt.trap_score, at.trap_score),
        ("taint.banScore", bt.ban_score, at.ban_score),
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
    for c in &a.bypass_cidrs {
        if !b.bypass_cidrs.contains(c) {
            down(format!("bypassCidr {c:?} added"));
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
    (
        d.added_custom_rules,
        d.removed_custom_rules,
        d.changed_custom_rules,
    ) = diff_named(
        &bw.custom_rules,
        &aw.custom_rules,
        "custom rule",
        |r| &r.id,
        |p, n| n.score < p.score,
        &mut down,
    );
    (d.added_decoys, d.removed_decoys, _) = diff_named(
        &b.deception.decoys,
        &a.deception.decoys,
        "decoy",
        |x| &x.name,
        |p, n| n.action < p.action || n.taint_points < p.taint_points,
        &mut down,
    );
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
    for (is_atk, list) in [(false, benign), (true, attacks)] {
        for (i, s) in list.iter().enumerate() {
            let mut v = super::evaluate(
                &compiled,
                "verify-route",
                &s.to_req(),
                Some(&s.path),
                &TaintTable::new(64),
                Instant::now(),
            );
            if !is_atk && v.action.is_intervening() {
                fps += 1;
                diags.push(format!(
                    "false positive #{i} ({:?}): {}, rules={}",
                    s.name,
                    v.action.as_str(),
                    v.rule_ids_csv()
                ));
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
        ttl: Option<String>,
        #[serde(default)]
        trap_score: Option<u32>,
        #[serde(default)]
        ban_score: Option<u32>,
        #[serde(default)]
        xdp_ban_enabled: Option<bool>,
        #[serde(default)]
        xdp_ban_ttl: Option<String>,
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
            } => remove_by(
                &mut p.waf.exclusions,
                |e| e.path_prefix == *path_prefix && e.target == *target,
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
                ttl,
                trap_score,
                ban_score,
                xdp_ban_enabled,
                xdp_ban_ttl,
            } => {
                set_opt! {
                    p.taint.enabled => enabled; p.taint.scope => scope; p.taint.inherit_gateway_taint => inherit_gateway_taint;
                    p.taint.ttl => ttl; p.taint.trap_score => trap_score; p.taint.ban_score => ban_score;
                    p.taint.xdp_ban.enabled => xdp_ban_enabled; p.taint.xdp_ban.ttl => xdp_ban_ttl;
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
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("missing parent dir")?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("defense.json");
    let tmp = parent.join(format!(
        ".{name}.tmp.{}.{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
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

/// Deterministic ordered history backed by `index.json` + symlink checks (BUG-8).
fn save_history_revision(dir: &Path, sha: &str, bytes: &[u8]) -> Result<()> {
    reject_symlink(dir)?;
    fs::create_dir_all(dir)?;
    let rev = dir.join(format!("{sha}.json"));
    reject_symlink(&rev)?;
    if !rev.exists() {
        atomic_write_file(&rev, bytes)?;
    }
    let mut idx = read_history_index(dir)?;
    idx.retain(|s| s != sha);
    idx.push(sha.to_owned());
    while idx.len() > MAX_HISTORY_REVISIONS {
        let old = idx.remove(0);
        if !idx.contains(&old) {
            let _ = fs::remove_file(dir.join(format!("{old}.json")));
        }
    }
    atomic_write_file(&dir.join(HISTORY_INDEX_FILE), &serde_json::to_vec(&idx)?)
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
    if !dry_run {
        if let (Some(hd), Some(sha), Some(b)) = (&guard.history_dir, &prev_sha, &prev_bytes) {
            save_history_revision(hd, sha, b)?;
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
    reject_symlink(hist_dir)?;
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
    let (restored, _) = load_policy_file(&hist_dir.join(format!("{sha}.json")))?;
    let mut rb = guard.clone();
    rb.allow_downgrade = true;
    apply_to_file(&resolved, &restored, &rb, None, false, true, reload_pid)
}

fn run_k8s<F: std::future::Future<Output = Result<T>> + Send, T: Send>(fut: F) -> Result<T> {
    let exec = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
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

async fn k8s_api(ns: &str) -> Result<Api<DynamicObject>> {
    crate::tls_policy::init_crypto_provider();
    let ar = ApiResource::from_gvk(&GroupVersionKind::gvk(
        SECURITY_POLICY_GROUP,
        SECURITY_POLICY_VERSION,
        SECURITY_POLICY_KIND,
    ));
    Ok(Api::namespaced_with(Client::try_default().await?, ns, &ar))
}
fn k8s_get(ns: &str, name: &str) -> Result<DynamicObject> {
    run_k8s(async move {
        k8s_api(ns)
            .await?
            .get(name)
            .await
            .with_context(|| format!("get SecurityPolicy {ns}/{name}"))
    })
}
fn k8s_spec(obj: &DynamicObject) -> Result<K8sSpec> {
    Ok(serde_json::from_value(obj.data["spec"].clone())?)
}

pub fn inspect_file(path: &Path, gw_path: Option<&Path>) -> Result<Value> {
    let (policy, k8s_obj) = load_policy_file(path)?;
    let eff = match gw_path.map(load_policy_file).transpose()?.map(|(p, _)| p) {
        Some(g) => DefensePolicy::merge_gateway_and_route(&g, &policy)?,
        None => {
            policy.validate()?;
            policy.clone()
        }
    };
    Ok(json!({
        "target": path.display().to_string(),
        "kind": if k8s_obj.is_some() { SECURITY_POLICY_KIND } else { "StandaloneDefensePolicy" },
        "sha256": eff.digest()?, "mode": eff.mode, "locked": eff.locked, "taint_scope": eff.taint.scope,
        "policy": policy, "effective_policy": eff,
    }))
}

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
    guard.check_k8s_target(ns, spec.target_refs[0].kind.as_deref().unwrap_or(""))?;
    let cand = spec.to_defense_policy();
    run_k8s(async move {
        let api = k8s_api(ns).await?;
        let (prev, prev_sha, prev_raw) = if let Some(obj) = api.get_opt(name).await? {
            let ps = k8s_spec(&obj)?;
            let p = ps.to_defense_policy();
            (
                Some(p.clone()),
                Some(p.digest()?),
                Some(serde_json::to_string(&ps)?),
            )
        } else {
            (None, None, None)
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
        if let Some(ps) = prev_raw
            && ps.len() <= MAX_K8S_PREV_SPEC_ANNOTATION_BYTES
        {
            anns.insert(ANN_PREV_SPEC.into(), json!(ps));
        }
        let body = json!({ "apiVersion": SECURITY_POLICY_API_VERSION, "kind": SECURITY_POLICY_KIND, "metadata": { "name": name, "namespace": ns, "annotations": anns }, "spec": spec });
        let pp = PatchParams::apply("rgnix-defense").force();
        api.patch(name, &pp.clone().dry_run(), &Patch::Apply(&body))
            .await
            .context("K8s DryRun failed")?;
        if !dry_run {
            api.patch(name, &pp, &Patch::Apply(&body))
                .await
                .context("K8s Apply failed")?;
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
    let spec = k8s_spec(&k8s_get(ns, name)?)?;
    let mut p = spec.to_defense_policy();
    apply_patch_ops(&mut p, ops)?;
    apply_to_k8s(
        ns,
        name,
        &K8sSpec::from_defense_policy(spec.target_refs, p),
        guard,
        exp,
        reason,
        dry_run,
        allow_down,
    )
}

pub fn rollback_k8s(
    ns: &str,
    name: &str,
    to_sha: Option<&str>,
    emergency_observe: bool,
    reason: &str,
    guard: &WriteGuard,
) -> Result<WriteResult> {
    let existing = k8s_get(ns, name)?;
    let target_spec = if emergency_observe {
        let mut s = k8s_spec(&existing)?;
        s.mode = DefenseMode::Observe;
        s
    } else {
        let prev: K8sSpec = serde_json::from_str(
            existing
                .annotations()
                .get(ANN_PREV_SPEC)
                .context("no saved previous-defense-spec")?,
        )?;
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

pub fn wait_k8s(
    ns: &str,
    name: &str,
    expected_sha: &str,
    replicas: usize,
    timeout_s: u64,
) -> Result<Value> {
    run_k8s(async move {
        let (api, deadline) = (
            k8s_api(ns).await?,
            Instant::now() + Duration::from_secs(timeout_s.max(1)),
        );
        loop {
            let obj = api
                .get(name)
                .await
                .with_context(|| format!("get {ns}/{name}"))?;
            let st = &obj.data["status"];
            for c in st["ancestors"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|a| a["conditions"].as_array().into_iter().flatten())
            {
                if c["type"] == "Accepted" && c["status"] == "False" {
                    bail!(
                        "SecurityPolicy {ns}/{name} rejected: [{}] {}",
                        c["reason"].as_str().unwrap_or("Invalid"),
                        c["message"].as_str().unwrap_or("")
                    );
                }
            }
            let (obs, rdy) = (
                st["observedDefenseDigest"].as_str().unwrap_or(""),
                st["readyReplicas"].as_u64().unwrap_or(0) as usize,
            );
            if obs == expected_sha && rdy >= replicas {
                return Ok(
                    json!({ "converged": true, "policy": format!("{ns}/{name}"), "observed_defense_digest": obs, "ready_replicas": rdy, "mode": st["mode"], "taint_scope": st["taintScope"] }),
                );
            }
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for {ns}/{name} ({obs:?}, {rdy}/{replicas})"
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
}
