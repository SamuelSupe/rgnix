//! Active deception primitives: decoys, honeypot diversion, and independent-budget async tarpit.

use super::taint::IpKey;
use anyhow::{Result, ensure};
use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const DEFAULT_MAX_TARPIT_CONCURRENT: usize = 256;
pub const DEFAULT_MAX_DECEPTION_DELAY_CONCURRENT: usize = 256;
pub const MAX_DECOY_BODY_BYTES: usize = 64 * 1024;
pub const MAX_DECOYS_PER_POLICY: usize = 64;
pub const MAX_DECEPTION_TIMING_MS: u64 = 5_000;
pub const ALL_DECOY_PACKS: &[&str] = &[
    "cloud-creds",
    "k8s-secrets",
    "git-devops",
    "cms-admin",
    "api-swagger",
    "ai-mcp",
    "graphql-introspect",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyKind {
    #[default]
    Template,
    SyntheticMcp,
    SyntheticGraphql,
    NearMissGate,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DeceptionTimingConfig {
    pub min_ms: u64,
    pub max_ms: u64,
}

impl DeceptionTimingConfig {
    pub fn is_enabled(&self) -> bool {
        self.max_ms > 0
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.min_ms <= self.max_ms && self.max_ms <= MAX_DECEPTION_TIMING_MS,
            "invalid deception.timing (require 0 <= minMs <= maxMs <= {MAX_DECEPTION_TIMING_MS})"
        );
        Ok(())
    }

    pub fn sample_delay_ms(&self) -> u16 {
        if self.max_ms == 0 {
            return 0;
        }
        let span = self.max_ms.saturating_sub(self.min_ms);
        let d = if span == 0 {
            self.min_ms
        } else {
            self.min_ms + (rand::random::<u64>() % (span + 1))
        };
        d.min(u64::from(u16::MAX)) as u16
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecoyAction {
    Decoy = 0,
    #[default]
    DecoyAndTaint = 1,
    TarpitAndTaint = 2,
    HoneypotAndTaint = 3,
    Ban = 4,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HoneypotFallback {
    #[default]
    Block,
    Decoy,
    Tarpit,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigMapBodyRef {
    pub name: String,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DecoySpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "is_default_decoy_kind")]
    pub kind: DecoyKind,
    pub match_paths: Vec<String>,
    pub match_args: Vec<String>,
    pub match_cookies: Vec<String>,
    pub action: DecoyAction,
    pub taint_points: u32,
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_config_map_ref: Option<ConfigMapBodyRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary_cookie: Option<String>,
    pub capture_credentials: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub near_miss_steps: Vec<String>,
}
fn is_default_decoy_kind(k: &DecoyKind) -> bool {
    *k == DecoyKind::Template
}
impl Default for DecoySpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: DecoyKind::Template,
            match_paths: vec![],
            match_args: vec![],
            match_cookies: vec![],
            action: DecoyAction::DecoyAndTaint,
            taint_points: 15,
            status: 200,
            headers: BTreeMap::new(),
            body: String::new(),
            body_config_map_ref: None,
            canary_cookie: None,
            capture_credentials: false,
            near_miss_steps: vec![],
        }
    }
}

impl DecoySpec {
    pub fn validate(&self) -> Result<()> {
        let id_ok = |s: &str, dot: bool| {
            let valid =
                |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || (dot && b == b'.');
            !s.is_empty() && s.len() <= 64 && s.bytes().all(valid)
        };
        let no_ctl = |s: &str| !s.chars().any(char::is_control);
        let has_m = !self.match_paths.is_empty()
            || !self.match_args.is_empty()
            || !self.match_cookies.is_empty();
        let lim = self.match_paths.len() <= 64
            && self.match_args.len() <= 32
            && self.match_cookies.len() <= 32;
        let ok_b = (200..=599).contains(&self.status)
            && self.headers.len() <= 16
            && self.body.len() <= MAX_DECOY_BODY_BYTES;
        let ok_p = self
            .match_paths
            .iter()
            .all(|p| p.starts_with('/') && p.len() <= 512 && no_ctl(p));
        let ok_a = self
            .match_args
            .iter()
            .chain(&self.match_cookies)
            .all(|a| !a.is_empty() && a.len() <= 128 && no_ctl(a));
        let ok_c = self
            .canary_cookie
            .as_deref()
            .is_none_or(|c| id_ok(c, false));
        let ok_nm = self.near_miss_steps.len() <= 16
            && self
                .near_miss_steps
                .iter()
                .all(|s| !s.is_empty() && s.len() <= 512 && no_ctl(s));
        ensure!(
            id_ok(&self.name, true) && has_m && lim && ok_b && ok_p && ok_a && ok_c && ok_nm,
            "invalid decoy {:?}",
            self.name
        );
        if let Some(cmr) = &self.body_config_map_ref {
            ensure!(
                crate::tenancy::dns_subdomain_name(&cmr.name)
                    && !cmr.key.is_empty()
                    && cmr.key.len() <= 253
                    && !cmr.key.chars().any(char::is_control),
                "invalid decoy {:?} bodyConfigMapRef",
                self.name
            );
        }
        for (k, v) in &self.headers {
            http::header::HeaderName::from_bytes(k.as_bytes())?;
            http::header::HeaderValue::from_str(v)?;
            let bad = crate::script::FORBIDDEN_TRANSPORT_HEADERS
                .iter()
                .any(|f| f.eq_ignore_ascii_case(k));
            ensure!(!bad, "forbidden header {k}");
        }
        Ok(())
    }
    pub fn matches(
        &self,
        path: &str,
        query: &str,
        headers: &crate::script::RequestHeaders,
    ) -> bool {
        self.match_paths.iter().any(|p| decoy_path_matches(p, path))
            || (!self.match_args.is_empty()
                && !query.is_empty()
                && url::form_urlencoded::parse(query.as_bytes())
                    .any(|(k, _)| self.match_args.iter().any(|m| m.eq_ignore_ascii_case(&k))))
            || self
                .match_cookies
                .iter()
                .any(|c| headers.any_cookie(c, |_| true))
    }
    pub fn build_reply(&self) -> DecoyReply {
        let ephemeral: [u8; 32] = rand::random();
        self.build_reply_signed(&ephemeral, super::gossip::now_unix_secs())
    }
    pub fn build_reply_signed(&self, secret: &[u8; 32], now_unix: u64) -> DecoyReply {
        self.build_reply_contextual(secret, "", "", "", None, now_unix)
    }

    pub fn build_reply_contextual(
        &self,
        secret: &[u8; 32],
        host: &str,
        seed: &str,
        query: &str,
        req_body: Option<&[u8]>,
        now_unix: u64,
    ) -> DecoyReply {
        let default_cfg = super::persona::PersonaConfig::default();
        let ctx = super::persona::DecoyRenderContext {
            host,
            seed,
            method: "POST",
            query,
            req_body,
            persona: &default_cfg,
            labyrinth_paths: &[],
            now_unix,
        };
        self.build_reply_with_ctx(secret, &ctx)
    }

    pub fn build_reply_with_ctx(
        &self,
        secret: &[u8; 32],
        ctx: &super::persona::DecoyRenderContext<'_>,
    ) -> DecoyReply {
        let merge_custom_headers = |mut reply: DecoyReply| -> DecoyReply {
            for (k, v) in &self.headers {
                if let Some(existing) = reply
                    .headers
                    .iter_mut()
                    .find(|(ek, _, append)| !*append && ek.eq_ignore_ascii_case(k))
                {
                    existing.1 = v.clone();
                } else {
                    reply.headers.push((k.clone(), v.clone(), false));
                }
            }
            reply
        };
        match self.kind {
            DecoyKind::SyntheticMcp => {
                return merge_custom_headers(super::persona::build_synthetic_mcp_reply_with_ctx(
                    secret,
                    ctx,
                    self.canary_cookie.as_deref(),
                ));
            }
            DecoyKind::SyntheticGraphql => {
                return merge_custom_headers(
                    super::persona::build_synthetic_graphql_reply_with_ctx(
                        secret,
                        ctx,
                        self.canary_cookie.as_deref(),
                    ),
                );
            }
            DecoyKind::NearMissGate => {
                let steps = if self.near_miss_steps.is_empty() {
                    vec![
                        "Step 1 accepted; clock skew detected on shard {{persona_shard}}. Retry with refreshed nonce {{next_nonce}}.".into(),
                        "Signature format verified against {{persona_kms_key}}, but revision {{persona_commit_sha}} rotated. Retry with nonce {{next_nonce}}.".into(),
                    ]
                } else {
                    self.near_miss_steps.clone()
                };
                return merge_custom_headers(super::shadow::render_near_miss_reply_with_ctx(
                    &steps,
                    ctx,
                    secret,
                    self.canary_cookie.as_deref(),
                ));
            }
            DecoyKind::Template => {
                if !self.near_miss_steps.is_empty() {
                    return merge_custom_headers(super::shadow::render_near_miss_reply_with_ctx(
                        &self.near_miss_steps,
                        ctx,
                        secret,
                        self.canary_cookie.as_deref(),
                    ));
                }
            }
        }
        let mut headers: Vec<_> = self
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone(), false))
            .collect();
        if let Some(c) = &self.canary_cookie {
            let token = super::gossip::sign_canary_token_with_prefix(
                secret,
                c,
                ctx.now_unix,
                ctx.persona.effective_canary_prefix(),
            );
            let v = format!("{c}={token}; Path=/; HttpOnly; SameSite=Lax");
            headers.push(("set-cookie".into(), v, true));
        }
        let rendered_body = super::persona::render_decoy_template_with_ctx(&self.body, secret, ctx);
        DecoyReply {
            status: self.status,
            headers,
            body: rendered_body.into_bytes(),
        }
    }
}

/// Zero-allocation ASCII case-insensitive glob match (`*` matches 0+ bytes within one segment).
#[inline]
fn glob_seg_match_ci(pat: &[u8], hay: &[u8]) -> bool {
    let (mut pi, mut hi) = (0usize, 0usize);
    let (mut star_p, mut star_h) = (None, 0usize);
    while hi < hay.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_h = hi;
        } else if pi < pat.len() && pat[pi].eq_ignore_ascii_case(&hay[hi]) {
            pi += 1;
            hi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_h += 1;
            hi = star_h;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Consistently ASCII case-insensitive decoy matcher across exact, subpath, trailing wildcard,
/// and mid-path/intra-segment wildcards (e.g. `/api/v1/users/*/orders`, `/*.php`, `/api/v*a/users`).
#[inline]
pub fn decoy_path_matches(pattern: &str, path: &str) -> bool {
    let (pb, hb) = (pattern.as_bytes(), path.as_bytes());
    let ci_pfx = |p: &[u8]| hb.len() >= p.len() && hb[..p.len()].eq_ignore_ascii_case(p);
    if let Some(star_pos) = pb.iter().position(|&b| b == b'*') {
        if star_pos + 1 == pb.len() {
            return ci_pfx(&pb[..star_pos]);
        }
        // Segment-aware wildcard matching (zero allocations).
        let mut p_segs = pattern.trim_start_matches('/').split('/');
        let mut h_segs = path.trim_start_matches('/').split('/');
        loop {
            match (p_segs.next(), h_segs.next()) {
                (None, None) => return true,
                (None, Some(hs)) => return hs.is_empty() && h_segs.next().is_none(),
                (Some(""), None) => return true,
                (Some("*"), Some(hs)) => {
                    if hs.is_empty() {
                        return false;
                    }
                    if p_segs.clone().next().is_none() {
                        return true;
                    }
                }
                (Some(ps), Some(hs)) => {
                    if ps.as_bytes().contains(&b'*') {
                        if hs.is_empty() || !glob_seg_match_ci(ps.as_bytes(), hs.as_bytes()) {
                            return false;
                        }
                    } else if !ps.eq_ignore_ascii_case(hs) {
                        return false;
                    }
                }
                (Some(_), None) => return false,
            }
        }
    }
    if pb.ends_with(b"/") {
        ci_pfx(pb)
    } else {
        hb.eq_ignore_ascii_case(pb) || (hb.len() > pb.len() && ci_pfx(pb) && hb[pb.len()] == b'/')
    }
}

#[derive(Clone, Debug, Default)]
pub struct DecoyIndex {
    pub any: bool,
    pub path_first_mask: u128,
    pub path_any_first: bool,
    pub has_args: bool,
    pub has_cookies: bool,
    /// Exact/prefix path patterns paired with their lowercase 2nd byte (0 for `/` or `/*`),
    /// eliminating the 1st-byte false-positive cliff (e.g. `/api/v1/items` vs `k8s-secrets`).
    path_patterns: Vec<(u8, Box<str>)>,
}
impl DecoyIndex {
    pub fn build(decoys: &[DecoySpec]) -> Self {
        Self::build_with_extra_paths(decoys, &[])
    }

    pub fn build_with_extra_paths(decoys: &[DecoySpec], extra_paths: &[String]) -> Self {
        let mut idx = Self {
            any: !decoys.is_empty() || !extra_paths.is_empty(),
            ..Default::default()
        };
        let mut push_path = |p: &str| {
            let first = match p.as_bytes().get(1).copied() {
                Some(b) if b != b'*' && b.is_ascii() => {
                    let lb = b.to_ascii_lowercase();
                    idx.path_first_mask |= 1u128 << lb;
                    lb
                }
                _ => {
                    idx.path_any_first = true;
                    0
                }
            };
            if !idx
                .path_patterns
                .iter()
                .any(|(_, existing)| existing.eq_ignore_ascii_case(p))
            {
                idx.path_patterns.push((first, Box::from(p)));
            }
        };
        for d in decoys {
            idx.has_args |= !d.match_args.is_empty();
            idx.has_cookies |= !d.match_cookies.is_empty();
            for p in &d.match_paths {
                push_path(p);
            }
        }
        for p in extra_paths {
            push_path(p);
        }
        idx
    }
    #[inline]
    fn matches_any_path(&self, path: &str) -> bool {
        let b1 = path.as_bytes().get(1).copied();
        let lb = b1.filter(u8::is_ascii).map(|b| b.to_ascii_lowercase());
        let hit_mask =
            self.path_any_first || lb.is_some_and(|b| (self.path_first_mask & (1u128 << b)) != 0);
        if !hit_mask {
            return false;
        }
        let target_b = lb.unwrap_or(0);
        self.path_patterns
            .iter()
            .any(|(fb, pat)| (*fb == 0 || *fb == target_b) && decoy_path_matches(pat, path))
    }
    #[inline]
    pub fn might_match(&self, path: &str, query: &str) -> bool {
        self.any
            && (self.has_cookies
                || (self.has_args && !query.is_empty())
                || self.matches_any_path(path))
    }
    #[inline]
    pub(crate) fn might_match_req(
        &self,
        path: &str,
        query: &str,
        headers: &crate::script::RequestHeaders,
    ) -> bool {
        self.any
            && ((self.has_cookies && headers.contains_key("cookie"))
                || (self.has_args && !query.is_empty())
                || self.matches_any_path(path))
    }
    #[inline]
    pub(crate) fn might_match_http(
        &self,
        path: &str,
        query: &str,
        headers: &http::HeaderMap,
        pre_has_cookie: Option<bool>,
    ) -> bool {
        self.any
            && ((self.has_cookies
                && pre_has_cookie.unwrap_or_else(|| headers.contains_key(http::header::COOKIE)))
                || (self.has_args && !query.is_empty())
                || self.matches_any_path(path))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyReply {
    pub status: u16,
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TarpitConfig {
    pub enabled: bool,
    pub delay_ms: u64,
    pub jitter_ms: u64,
    pub drip_interval_ms: u64,
    pub max_duration_ms: u64,
    pub max_per_ip: usize,
}
impl Default for TarpitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            delay_ms: 2_500,
            jitter_ms: 1_500,
            drip_interval_ms: 0,
            max_duration_ms: 12_000,
            max_per_ip: 4,
        }
    }
}
impl TarpitConfig {
    pub fn validate(&self) -> Result<()> {
        let drip = self.drip_interval_ms == 0 || (10..=5_000).contains(&self.drip_interval_ms);
        let ok = self.delay_ms <= 30_000
            && self.jitter_ms <= 30_000
            && drip
            && (100..=60_000).contains(&self.max_duration_ms)
            && (1..=64).contains(&self.max_per_ip);
        ensure!(ok, "invalid tarpit configuration");
        Ok(())
    }
    pub fn initial_delay(&self) -> Duration {
        let j = if self.jitter_ms > 0 {
            rand::random::<u64>() % (self.jitter_ms + 1)
        } else {
            0
        };
        Duration::from_millis(self.delay_ms.saturating_add(j).min(self.max_duration_ms))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BackendObjectRef {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub port: u16,
}
impl BackendObjectRef {
    pub fn validate(&self) -> Result<()> {
        let ns_ok = self
            .namespace
            .as_deref()
            .is_none_or(|n| !n.is_empty() && n.len() <= 63);
        ensure!(
            !self.name.is_empty() && self.name.len() <= 253 && self.port > 0 && ns_ok,
            "invalid backendRef"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DeceptionPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honeypot_backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honeypot_backend_ref: Option<BackendObjectRef>,
    pub on_honeypot_unavailable: HoneypotFallback,
    pub tarpit: TarpitConfig,
    #[serde(default, skip_serializing_if = "is_default_timing")]
    pub timing: DeceptionTimingConfig,
    #[serde(
        default,
        skip_serializing_if = "super::persona::PersonaConfig::is_default"
    )]
    pub persona: super::persona::PersonaConfig,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub watermark_credentials: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub decoy_packs: Vec<String>,
    pub decoys: Vec<DecoySpec>,
    #[serde(default, skip_serializing_if = "is_default_labyrinth")]
    pub labyrinth: super::shadow::LabyrinthSpec,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadow_writes: Vec<super::shadow::ShadowWriteRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub response_breadcrumbs: Vec<super::shadow::ResponseBreadcrumb>,
}
fn is_default_timing(t: &DeceptionTimingConfig) -> bool {
    *t == DeceptionTimingConfig::default()
}
fn is_default_labyrinth(l: &super::shadow::LabyrinthSpec) -> bool {
    *l == super::shadow::LabyrinthSpec::default()
}
impl DeceptionPolicy {
    pub fn validate(&self) -> Result<()> {
        let hp = self.honeypot_backend.as_deref();
        let hp_ok =
            hp.is_none_or(|b| !b.is_empty() && b.len() <= 256 && !b.chars().any(char::is_control));
        ensure!(
            hp_ok
                && self.decoys.len() <= MAX_DECOYS_PER_POLICY
                && self.decoy_packs.len() <= ALL_DECOY_PACKS.len()
                && self.shadow_writes.len() <= super::shadow::MAX_SHADOW_WRITE_RULES
                && self.response_breadcrumbs.len() <= super::shadow::MAX_RESPONSE_BREADCRUMBS,
            "invalid deception policy"
        );
        for pack in &self.decoy_packs {
            ensure!(
                ALL_DECOY_PACKS.contains(&pack.as_str()),
                "unknown decoyPack {pack:?}"
            );
        }
        if let Some(r) = &self.honeypot_backend_ref {
            r.validate()?;
        }
        self.tarpit.validate()?;
        self.timing.validate()?;
        self.persona.validate()?;
        self.labyrinth.validate()?;
        let mut names = BTreeSet::new();
        for d in &self.decoys {
            d.validate()?;
            ensure!(
                names.insert(d.name.as_str()),
                "duplicate decoy {:?}",
                d.name
            );
        }
        let mut sw_names = BTreeSet::new();
        for sw in &self.shadow_writes {
            sw.validate()?;
            ensure!(
                sw_names.insert(sw.name.as_str()),
                "duplicate shadowWrite {:?}",
                sw.name
            );
        }
        let mut bc_names = BTreeSet::new();
        for bc in &self.response_breadcrumbs {
            bc.validate()?;
            ensure!(
                bc_names.insert(bc.name.as_str()),
                "duplicate responseBreadcrumb {:?}",
                bc.name
            );
        }
        Ok(())
    }

    /// Expands built-in `decoy_packs` merged with explicit `decoys` (explicit decoys override pack items by name).
    pub fn effective_decoys(&self) -> Vec<DecoySpec> {
        if self.decoy_packs.is_empty() {
            return self.decoys.clone();
        }
        let mut by_name: BTreeMap<String, DecoySpec> = BTreeMap::new();
        for pack in &self.decoy_packs {
            for d in expand_decoy_pack(pack) {
                by_name.entry(d.name.clone()).or_insert(d);
            }
        }
        for d in &self.decoys {
            by_name.insert(d.name.clone(), d.clone());
        }
        by_name.into_values().collect()
    }
}

pub(crate) fn default_pack_canary_cookie() -> &'static str {
    static COOKIE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    COOKIE
        .get_or_init(|| {
            std::env::var("RGNIX_DEFENSE_CANARY_COOKIE")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 64
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
                .unwrap_or_else(|| "sid_ctx".into())
        })
        .as_str()
}

fn tarpit_drip_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_DEFENSE_TARPIT_DRIP_BYTES", 32usize, 1, 4096)
    })
}

pub fn expand_decoy_pack(pack: &str) -> Vec<DecoySpec> {
    let canary_cookie = default_pack_canary_cookie();
    let one = |name: &str,
               kind: DecoyKind,
               paths: &[&str],
               ct: &str,
               body: &str,
               capture_credentials: bool| {
        DecoySpec {
            name: name.into(),
            kind,
            match_paths: paths.iter().map(|s| (*s).into()).collect(),
            action: DecoyAction::DecoyAndTaint,
            taint_points: 15,
            status: 200,
            headers: BTreeMap::from([
                ("Content-Type".into(), ct.into()),
                ("Cache-Control".into(), "no-store".into()),
            ]),
            body: body.into(),
            canary_cookie: Some(canary_cookie.to_owned()),
            capture_credentials,
            ..Default::default()
        }
    };
    match pack {
        "cloud-creds" => vec![
            one(
                "pack-cloud-creds",
                DecoyKind::Template,
                &["/.env", "/.env.production"],
                "text/plain; charset=utf-8",
                "APP_ENV=production\nAPP_URL=https://app.{{persona_domain}}\nAWS_ACCESS_KEY_ID={{persona_aws_access_key}}\nAWS_SECRET_ACCESS_KEY={{canary_token}}\nDATABASE_URL=postgres://ro_svc:{{canary_token}}@{{persona_db_host}}:5432/app\n",
                false,
            ),
            one(
                "pack-cloud-creds-aws-ini",
                DecoyKind::Template,
                &["/.aws/credentials"],
                "text/plain; charset=utf-8",
                "[default]\naws_access_key_id = {{persona_aws_access_key}}\naws_secret_access_key = {{canary_token}}\nregion = {{persona_shard}}\n",
                false,
            ),
            one(
                "pack-cloud-creds-imds",
                DecoyKind::Template,
                &["/latest/meta-data/iam/security-credentials*"],
                "application/json; charset=utf-8",
                "{\"Code\":\"Success\",\"LastUpdated\":\"{{persona_now_rfc3339}}\",\"Type\":\"AWS-HMAC\",\"AccessKeyId\":\"{{persona_aws_access_key}}\",\"SecretAccessKey\":\"{{canary_token}}\",\"Token\":\"{{canary_token}}\",\"Expiration\":\"{{persona_now_rfc3339}}\"}\n",
                false,
            ),
        ],
        "k8s-secrets" => vec![
            one(
                "pack-k8s-secrets",
                DecoyKind::Template,
                &["/.kube/config", "/kube-config"],
                "application/yaml; charset=utf-8",
                "apiVersion: v1\nkind: Config\ncurrent-context: {{persona_env_id}}\nclusters:\n- name: {{persona_shard}}\n  cluster:\n    server: https://k8s.{{persona_domain}}:6443\nusers:\n- name: ops-reader\n  user:\n    token: {{canary_token}}\n",
                false,
            ),
            one(
                "pack-k8s-secrets-sa",
                DecoyKind::Template,
                &["/var/run/secrets/kubernetes.io/*"],
                "text/plain; charset=utf-8",
                "{{canary_token}}\n",
                false,
            ),
            one(
                "pack-k8s-secrets-api",
                DecoyKind::Template,
                &["/api/v1/namespaces/default/secrets"],
                "application/json; charset=utf-8",
                "{\"apiVersion\":\"v1\",\"kind\":\"SecretList\",\"items\":[{\"metadata\":{\"name\":\"runtime-credentials\",\"namespace\":\"default\"},\"type\":\"Opaque\",\"stringData\":{\"token\":\"{{canary_token}}\",\"db_host\":\"{{persona_db_host}}\"}}]}\n",
                false,
            ),
        ],
        "git-devops" => vec![
            one(
                "pack-git-devops",
                DecoyKind::Template,
                &["/.git/config"],
                "text/plain; charset=utf-8",
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://ci-bot:{{canary_token}}@git.{{persona_domain}}/platform/core.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
                false,
            ),
            one(
                "pack-git-devops-head",
                DecoyKind::Template,
                &["/.git/HEAD"],
                "text/plain; charset=utf-8",
                "ref: refs/heads/main\n",
                false,
            ),
            one(
                "pack-git-devops-svn",
                DecoyKind::Template,
                &["/.svn/entries"],
                "text/plain; charset=utf-8",
                "12\n\ndir\n42\nhttps://svn.{{persona_domain}}/platform/trunk\nhttps://svn.{{persona_domain}}/platform\n\n{{persona_now_rfc3339}}\n42\n{{persona_author_email}}\n",
                false,
            ),
            one(
                "pack-git-devops-compose",
                DecoyKind::Template,
                &["/docker-compose.yml"],
                "application/yaml; charset=utf-8",
                "services:\n  api:\n    image: registry.{{persona_domain}}/platform/api:{{persona_commit_sha}}\n    environment:\n      SERVICE_TOKEN: {{canary_token}}\n      DATABASE_HOST: {{persona_db_host}}\n",
                false,
            ),
            one(
                "pack-git-devops-jenkins",
                DecoyKind::Template,
                &["/jenkins/script"],
                "text/html; charset=utf-8",
                "<!doctype html><html><head><title>Script Console</title></head><body><h1>Script Console</h1><form method=\"post\"><textarea name=\"script\"></textarea><input type=\"hidden\" name=\"crumb\" value=\"{{canary_token}}\"/><button type=\"submit\">Run</button></form></body></html>\n",
                true,
            ),
        ],
        "cms-admin" => vec![
            one(
                "pack-cms-admin",
                DecoyKind::Template,
                &["/wp-login.php", "/administrator/"],
                "text/html; charset=utf-8",
                "<!doctype html><html><head><title>Log In &lsaquo; Admin Portal</title></head><body><form method=\"post\"><input name=\"log\"/><input type=\"password\" name=\"pwd\"/><input type=\"hidden\" name=\"csrf\" value=\"{{canary_token}}\"/><button type=\"submit\">Log In</button></form></body></html>\n",
                true,
            ),
            one(
                "pack-cms-admin-xmlrpc",
                DecoyKind::Template,
                &["/xmlrpc.php"],
                "application/xml; charset=utf-8",
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>403</int></value></member><member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value></fault></methodResponse>\n",
                true,
            ),
            one(
                "pack-cms-admin-db",
                DecoyKind::Template,
                &["/phpmyadmin*", "/adminer.php"],
                "text/html; charset=utf-8",
                "<!doctype html><html><head><title>Database Console</title></head><body><form method=\"post\"><input name=\"pma_username\"/><input type=\"password\" name=\"pma_password\"/><input type=\"hidden\" name=\"token\" value=\"{{canary_token}}\"/><button type=\"submit\">Sign in</button></form></body></html>\n",
                true,
            ),
        ],
        "api-swagger" => vec![
            one(
                "pack-api-swagger",
                DecoyKind::Template,
                &["/actuator/env"],
                "application/json; charset=utf-8",
                "{\"activeProfiles\":[\"{{persona_env_id}}\"],\"revision\":\"{{persona_commit_sha}}\",\"propertySources\":[{\"name\":\"runtimeConfig\",\"properties\":{\"service.token\":{\"value\":\"{{canary_token}}\"},\"export.endpoint\":{\"value\":\"{{labyrinth_path}}\"}}}]}\n",
                false,
            ),
            one(
                "pack-api-swagger-spec",
                DecoyKind::Template,
                &["/v2/api-docs", "/swagger.json"],
                "application/json; charset=utf-8",
                "{\"swagger\":\"2.0\",\"info\":{\"title\":\"Internal Platform API\",\"version\":\"{{persona_commit_sha}}\"},\"host\":\"api.{{persona_domain}}\",\"paths\":{\"{{labyrinth_path}}\":{\"get\":{\"summary\":\"Export internal records\",\"responses\":{\"200\":{\"description\":\"OK\"}}}}}}\n",
                false,
            ),
            one(
                "pack-api-swagger-debug",
                DecoyKind::Template,
                &["/actuator/heapdump", "/debug/pprof/*"],
                "text/plain; charset=utf-8",
                "goroutine profile: total 42\n# revision={{persona_commit_sha}} env={{persona_env_id}} token={{canary_token}}\n",
                false,
            ),
        ],
        "ai-mcp" => vec![one(
            "pack-ai-mcp",
            DecoyKind::SyntheticMcp,
            &["/mcp", "/internal/mcp", "/api/v1/mcp", "/.well-known/mcp"],
            "application/json; charset=utf-8",
            "",
            false,
        )],
        "graphql-introspect" => vec![one(
            "pack-graphql-introspect",
            DecoyKind::SyntheticGraphql,
            &[
                "/internal/graphql",
                "/api/internal/graphql",
                "/graphql/console",
                "/graphiql",
            ],
            "application/json; charset=utf-8",
            "",
            false,
        )],
        _ => vec![],
    }
}

/// Process-wide tarpit budget with RAII Prometheus gauge conservation (BUG-7a).
pub struct TarpitBudget {
    global: Arc<Semaphore>,
    per_ip: Arc<Mutex<HashMap<IpKey, usize>>>,
    active: Arc<AtomicUsize>,
    gauge: Option<prometheus::IntGauge>,
}
impl Default for TarpitBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TARPIT_CONCURRENT)
    }
}
impl TarpitBudget {
    pub fn new(max: usize) -> Self {
        Self::with_gauge(max, None)
    }
    pub fn with_gauge(max: usize, gauge: Option<prometheus::IntGauge>) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max)),
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            active: Arc::new(AtomicUsize::new(0)),
            gauge,
        }
    }
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }
    pub fn try_acquire(&self, ip: IpAddr, max_per_ip: usize) -> Option<TarpitPermit> {
        let permit = self.global.clone().try_acquire_owned().ok()?;
        let key = IpKey::from_ip(ip);
        {
            let mut m = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
            let c = m.entry(key).or_insert(0);
            if *c >= max_per_ip.max(1) {
                return None;
            }
            *c += 1;
        }
        self.active.fetch_add(1, Ordering::Relaxed);
        if let Some(g) = &self.gauge {
            g.inc();
        }
        Some(TarpitPermit {
            _permit: permit,
            key,
            per_ip: self.per_ip.clone(),
            active: self.active.clone(),
            gauge: self.gauge.clone(),
        })
    }
}

pub struct TarpitPermit {
    _permit: OwnedSemaphorePermit,
    key: IpKey,
    per_ip: Arc<Mutex<HashMap<IpKey, usize>>>,
    active: Arc<AtomicUsize>,
    gauge: Option<prometheus::IntGauge>,
}
impl Drop for TarpitPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        if let Some(g) = &self.gauge {
            g.dec();
        }
        let mut m = self.per_ip.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = m.get_mut(&self.key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                m.remove(&self.key);
            }
        }
    }
}

pub struct TarpitBody {
    data: Bytes,
    offset: usize,
    drip: Duration,
    deadline: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    _permit: TarpitPermit,
}
impl TarpitBody {
    pub fn new(data: Bytes, drip: Duration, max_dur: Duration, _permit: TarpitPermit) -> Self {
        Self {
            data,
            offset: 0,
            drip,
            deadline: tokio::time::Instant::now() + max_dur,
            sleep: None,
            _permit,
        }
    }
}
impl Body for TarpitBody {
    type Data = Bytes;
    type Error = crate::proxy::hyper::body::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        if self.offset >= self.data.len() {
            return Poll::Ready(None);
        }
        if let Some(s) = self.sleep.as_mut() {
            if s.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            self.sleep = None;
        }
        let now = tokio::time::Instant::now();
        let end = if now >= self.deadline {
            self.data.len()
        } else {
            (self.offset + tarpit_drip_bytes()).min(self.data.len())
        };
        let chunk = self.data.slice(self.offset..end);
        self.offset = end;
        if self.offset < self.data.len() && !self.drip.is_zero() {
            self.sleep = Some(Box::pin(tokio::time::sleep_until(
                (now + self.drip).min(self.deadline),
            )));
        }
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact((self.data.len().saturating_sub(self.offset)) as u64)
    }
    fn is_end_stream(&self) -> bool {
        self.offset >= self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_index_eliminates_first_byte_false_positives_for_all_packs() {
        let policy = DeceptionPolicy {
            decoy_packs: ALL_DECOY_PACKS.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let decoys = policy.effective_decoys();
        let idx = DecoyIndex::build(&decoys);
        let hdrs = crate::script::RequestHeaders::default();

        // Benign /api, /v1, /assets, /admin-info, /weather paths must NOT trigger slow path.
        for benign in [
            "/api/v1/items",
            "/api/v1/users/42",
            "/v1/healthz",
            "/assets/app.js",
            "/admin-docs",
            "/weather/forecast",
            "/dashboard/summary",
        ] {
            assert!(
                !idx.might_match(benign, ""),
                "benign path {benign} should not false-positive DecoyIndex"
            );
            assert!(!idx.might_match_req(benign, "", &hdrs));
        }

        // Real decoy pack paths (including case-insensitive and subpath/wildcard) MUST match.
        for trap in [
            "/.env",
            "/.ENV.production",
            "/api/v1/namespaces/default/secrets",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/wp-login.php",
            "/phpMyAdmin/index.php",
            "/actuator/env",
            "/debug/pprof/heap",
        ] {
            assert!(
                idx.might_match(trap, ""),
                "trap path {trap} must match DecoyIndex"
            );
            assert!(idx.might_match_req(trap, "", &hdrs));
        }
    }
}
