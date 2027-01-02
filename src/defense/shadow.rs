//! Phase 2 interactive containment primitives:
//! 1. Stateless HMAC-signed paginated labyrinth (`LabyrinthSpec`) with progressive `tarpitStartPage`
//!    and extensible item schema templates.
//! 2. Stateful near-miss `422` validation gate helpers (JSON, form-urlencoded, and query nonce support).
//! 3. Bounded 64-shard TTL `ShadowWriteStore` for in-gateway simulated writes + GET read-back,
//!    with collision-free actor keys, unique monotonic confirmation IDs, nested JSON persistence,
//!    and customizable response templates.
//! 4. Browser-inert `ResponseBreadcrumb` (`Link` header) precompiler and path/status matcher.

use super::{
    deception::{DecoyReply, decoy_path_matches},
    gossip, persona,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

// ---------------------------------------------------------------------------
// 1. Stateless HMAC-Signed Paginated Labyrinth
// ---------------------------------------------------------------------------

pub const DEFAULT_LABYRINTH_PATHS: &[&str] = &[
    "/api/v2/internal/export",
    "/api/v2/internal/audit-feed",
    "/api/v2/internal/shard-leases",
];

const MAX_TEMPLATE_BYTES: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LabyrinthSpec {
    pub enabled: bool,
    pub paths: Vec<String>,
    pub page_size: usize,
    pub max_pages: u32,
    /// Page number at which progressive tarpit slow-drip activates (0 = never tarpit).
    /// Pages `< tarpit_start_page` respond at normal latency to hook autonomous agents first.
    pub tarpit_start_page: u32,
    pub taint_points: u32,
    pub id_prefix: String,
    pub shard_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canary_cookie: Option<String>,
    /// JSON key holding the array of items in each page (default `"items"`).
    #[serde(
        default = "default_items_field",
        skip_serializing_if = "is_default_items_field"
    )]
    pub items_field: String,
    /// Optional custom status values rotated across generated items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statuses: Vec<String>,
    /// Optional custom scope/category labels rotated across generated items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Optional JSON object template for each labyrinth item (placeholders: `{{item_id}}`,
    /// `{{item_shard}}`, `{{item_status}}`, `{{item_scope}}`, `{{item_key_ref}}`, `{{item_index}}`,
    /// `{{page}}`, `{{persona_*}}`, `{{custom_*}}`, `{{canary_token}}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_template: Option<String>,
}

fn default_items_field() -> String {
    "items".into()
}

fn is_default_items_field(s: &str) -> bool {
    s == "items"
}

fn valid_json_key_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

impl Default for LabyrinthSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            page_size: 5,
            max_pages: 500,
            tarpit_start_page: 3,
            taint_points: 15,
            id_prefix: "rec_".into(),
            shard_prefix: "prod-shard-".into(),
            canary_cookie: None,
            items_field: default_items_field(),
            statuses: Vec::new(),
            scopes: Vec::new(),
            item_template: None,
        }
    }
}

impl LabyrinthSpec {
    pub fn effective_paths(&self) -> Vec<String> {
        if self.paths.is_empty() {
            DEFAULT_LABYRINTH_PATHS
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            self.paths.clone()
        }
    }

    pub fn validate(&self) -> Result<()> {
        let no_ctl = |s: &str| !s.chars().any(char::is_control);
        ensure!(
            (1..=20).contains(&self.page_size)
                && (1..=100_000).contains(&self.max_pages)
                && self.paths.len() <= 16
                && self.id_prefix.len() <= 32
                && self.shard_prefix.len() <= 48
                && valid_json_key_ident(&self.items_field)
                && self.statuses.len() <= 16
                && self.scopes.len() <= 16
                && no_ctl(&self.id_prefix)
                && no_ctl(&self.shard_prefix),
            "invalid deception.labyrinth configuration"
        );
        for p in &self.paths {
            ensure!(
                p.starts_with('/') && p.len() <= 256 && no_ctl(p),
                "invalid labyrinth path {p:?}"
            );
        }
        for s in self.statuses.iter().chain(&self.scopes) {
            ensure!(
                !s.is_empty() && s.len() <= 64 && no_ctl(s),
                "invalid labyrinth status/scope label {s:?}"
            );
        }
        if let Some(tmpl) = &self.item_template {
            ensure!(
                !tmpl.is_empty() && tmpl.len() <= MAX_TEMPLATE_BYTES,
                "invalid labyrinth itemTemplate length"
            );
            let probe = tmpl.replace("{{item_index}}", "0").replace("{{page}}", "1");
            let parsed: Value = serde_json::from_str(&probe)
                .map_err(|e| anyhow::anyhow!("invalid labyrinth itemTemplate JSON: {e}"))?;
            ensure!(
                parsed.is_object(),
                "labyrinth itemTemplate must be a JSON object"
            );
        }
        if let Some(ck) = &self.canary_cookie {
            ensure!(
                !ck.is_empty()
                    && ck.len() <= 64
                    && ck
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "invalid labyrinth canaryCookie {ck:?}"
            );
        }
        Ok(())
    }

    pub fn matches_path(&self, path: &str) -> bool {
        self.enabled
            && self
                .effective_paths()
                .iter()
                .any(|p| decoy_path_matches(p, path))
    }
}

fn derive_labyrinth_key(cluster_key: &[u8; 32]) -> [u8; 32] {
    gossip::derive_subkey(cluster_key, b"rgnix:defense:labyrinth:v1")
}

const LABYRINTH_CURSOR_MAX_AGE_SECS: u64 = 3600;

pub fn sign_labyrinth_cursor(cluster_key: &[u8; 32], page: u32, hop: u16) -> String {
    let key = derive_labyrinth_key(cluster_key);
    let body = format!("{page:08x}_{hop:04x}");
    let mac = gossip::hmac_sha256(&key, body.as_bytes());
    let mac_u64 = u64::from_be_bytes(mac[..8].try_into().unwrap());
    format!("lb_{body}_{mac_u64:016x}")
}

pub fn sign_labyrinth_cursor_bound(
    cluster_key: &[u8; 32],
    host: &str,
    page: u32,
    hop: u16,
    now_unix: u64,
) -> String {
    let key = derive_labyrinth_key(cluster_key);
    let ts = (now_unix & 0xffff_ffff) as u32;
    let body = format!("{page:08x}_{hop:04x}_{ts:08x}");
    let msg = format!("{body}|{}", host.to_ascii_lowercase());
    let mac = gossip::hmac_sha256(&key, msg.as_bytes());
    let mac_u64 = u64::from_be_bytes(mac[..8].try_into().unwrap());
    format!("lb2_{body}_{mac_u64:016x}")
}

pub fn verify_labyrinth_cursor(cluster_key: &[u8; 32], cursor: &str) -> Option<(u32, u16)> {
    let rest = cursor.strip_prefix("lb_")?;
    let mut parts = rest.split('_');
    let (Some(p_hex), Some(h_hex), Some(m_hex), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if p_hex.len() != 8 || h_hex.len() != 4 || m_hex.len() != 16 {
        return None;
    }
    let page = u32::from_str_radix(p_hex, 16).ok()?;
    let hop = u16::from_str_radix(h_hex, 16).ok()?;
    let got = u64::from_str_radix(m_hex, 16).ok()?;
    let key = derive_labyrinth_key(cluster_key);
    let body = format!("{page:08x}_{hop:04x}");
    let expected = gossip::hmac_sha256(&key, body.as_bytes());
    if !gossip::ct_eq(&got.to_be_bytes(), &expected[..8]) {
        return None;
    }
    Some((page.max(1), hop))
}

pub fn verify_labyrinth_cursor_bound(
    cluster_key: &[u8; 32],
    host: &str,
    cursor: &str,
    now_unix: u64,
    max_age_secs: u64,
) -> Option<(u32, u16)> {
    if let Some(rest) = cursor.strip_prefix("lb2_") {
        let mut parts = rest.split('_');
        let (Some(p_hex), Some(h_hex), Some(ts_hex), Some(m_hex), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return None;
        };
        if p_hex.len() != 8 || h_hex.len() != 4 || ts_hex.len() != 8 || m_hex.len() != 16 {
            return None;
        }
        let page = u32::from_str_radix(p_hex, 16).ok()?;
        let hop = u16::from_str_radix(h_hex, 16).ok()?;
        let ts = u64::from(u32::from_str_radix(ts_hex, 16).ok()?);
        let got = u64::from_str_radix(m_hex, 16).ok()?;
        if now_unix > 0 {
            let now32 = now_unix & 0xffff_ffff;
            if ts > now32.saturating_add(60) || now32.saturating_sub(ts) > max_age_secs {
                return None;
            }
        }
        let key = derive_labyrinth_key(cluster_key);
        let msg = format!(
            "{page:08x}_{hop:04x}_{:08x}|{}",
            ts as u32,
            host.to_ascii_lowercase()
        );
        let expected = gossip::hmac_sha256(&key, msg.as_bytes());
        if !gossip::ct_eq(&got.to_be_bytes(), &expected[..8]) {
            return None;
        }
        return Some((page.max(1), hop));
    }
    verify_labyrinth_cursor(cluster_key, cursor)
}

pub struct LabyrinthOutcome {
    pub reply: DecoyReply,
    pub page: u32,
    pub engage_tarpit: bool,
}

/// Deterministically renders one page of the stateless paginated labyrinth.
pub fn render_labyrinth_reply(
    spec: &LabyrinthSpec,
    query: &str,
    cluster_key: &[u8; 32],
    host: &str,
    seed: &str,
    now_unix: u64,
) -> LabyrinthOutcome {
    let default_cfg = persona::PersonaConfig::default();
    let paths = spec.effective_paths();
    let ctx = persona::DecoyRenderContext {
        host,
        seed,
        method: "GET",
        query,
        req_body: None,
        persona: &default_cfg,
        labyrinth_paths: &paths,
        now_unix,
    };
    render_labyrinth_reply_with_ctx(spec, &ctx, cluster_key)
}

pub fn render_labyrinth_reply_with_ctx(
    spec: &LabyrinthSpec,
    ctx: &persona::DecoyRenderContext<'_>,
    cluster_key: &[u8; 32],
) -> LabyrinthOutcome {
    let paths = spec.effective_paths();
    let persona =
        persona::DecoyPersona::derive_with_config(cluster_key, ctx.host, ctx.seed, ctx.persona);

    let mut raw_cursor: Option<String> = None;
    let mut raw_page: Option<u32> = None;
    if !ctx.query.is_empty() {
        for (k, v) in url::form_urlencoded::parse(ctx.query.as_bytes()) {
            if k.eq_ignore_ascii_case("cursor") && !v.is_empty() {
                raw_cursor = Some(v.into_owned());
            } else if k.eq_ignore_ascii_case("page")
                && let Ok(p) = v.parse::<u32>()
            {
                raw_page = Some(p.clamp(1, spec.max_pages));
            }
        }
    }

    let (page, hop) = if let Some(cur) = raw_cursor.as_deref() {
        let Some((decoded_page, decoded_hop)) = verify_labyrinth_cursor_bound(
            cluster_key,
            ctx.host,
            cur,
            ctx.now_unix,
            LABYRINTH_CURSOR_MAX_AGE_SECS,
        ) else {
            return LabyrinthOutcome {
                reply: DecoyReply {
                    status: 400,
                    headers: vec![
                        (
                            "Content-Type".into(),
                            "application/json; charset=utf-8".into(),
                            false,
                        ),
                        ("Cache-Control".into(), "no-store".into(), false),
                    ],
                    body: br#"{"error":"invalid_cursor","message":"Pagination cursor is invalid or expired."}"#
                        .to_vec(),
                },
                page: 1,
                engage_tarpit: false,
            };
        };
        (decoded_page.clamp(1, spec.max_pages), decoded_hop)
    } else {
        (raw_page.unwrap_or(1), 0u16)
    };

    let engage_tarpit = spec.tarpit_start_page > 0 && page >= spec.tarpit_start_page;
    let has_more = page < spec.max_pages;
    let key = derive_labyrinth_key(cluster_key);
    let default_statuses = ["active", "pending", "archived"];
    let default_scopes = ["read:records", "sync:events", "read:metadata"];

    let mut items = Vec::with_capacity(spec.page_size);
    for idx in 0..spec.page_size {
        let d = gossip::hmac_sha256(&key, format!("{}|{page}|{idx}", ctx.host).as_bytes());
        let id_hex = format!(
            "{}{:02x}{:02x}{:02x}{:02x}",
            spec.id_prefix, d[0], d[1], d[2], d[3]
        );
        let shard = format!("{}{:02}", spec.shard_prefix, (d[4] % 16) + 1);
        let status = if !spec.statuses.is_empty() {
            spec.statuses[(d[5] as usize) % spec.statuses.len()].as_str()
        } else {
            default_statuses[(d[5] as usize) % default_statuses.len()]
        };
        let scope = if !spec.scopes.is_empty() {
            spec.scopes[(d[6] as usize) % spec.scopes.len()].as_str()
        } else {
            default_scopes[(d[6] as usize) % default_scopes.len()]
        };
        let key_ref = format!("ref/{:02x}{:02x}{:02x}", d[7], d[8], d[9]);

        let item_val = if let Some(tmpl) = &spec.item_template {
            let expanded = tmpl
                .replace("{{item_id}}", &json_escape_inner(&id_hex))
                .replace("{{item_shard}}", &json_escape_inner(&shard))
                .replace("{{item_status}}", &json_escape_inner(status))
                .replace("{{item_scope}}", &json_escape_inner(scope))
                .replace("{{item_key_ref}}", &json_escape_inner(&key_ref))
                .replace("{{item_index}}", &idx.to_string())
                .replace("{{page}}", &page.to_string());
            let rendered = persona::render_decoy_template_with_ctx(&expanded, cluster_key, ctx);
            serde_json::from_str::<Value>(&rendered).unwrap_or_else(|_| {
                json!({
                    "id": id_hex,
                    "partition": shard,
                    "ref": key_ref,
                    "scope": scope,
                    "status": status,
                    "revision": persona.commit_sha,
                })
            })
        } else {
            json!({
                "id": id_hex,
                "partition": shard,
                "ref": key_ref,
                "scope": scope,
                "status": status,
                "revision": persona.commit_sha,
            })
        };
        items.push(item_val);
    }

    let next_cursor = has_more.then(|| {
        let next_hop = ((usize::from(hop) + 1) % paths.len().max(1)) as u16;
        let next_path = &paths[usize::from(next_hop) % paths.len()];
        let cur = sign_labyrinth_cursor_bound(
            cluster_key,
            ctx.host,
            page.saturating_add(1),
            next_hop,
            ctx.now_unix,
        );
        (
            cur.clone(),
            format!("{next_path}?page={}&cursor={cur}", page + 1),
        )
    });

    let token = persona::mint_watermarked_credential_with_prefix(
        cluster_key,
        ctx.effective_watermark_prefix(),
        ctx.now_unix,
    );
    let mut payload = Map::new();
    payload.insert("page".into(), json!(page));
    payload.insert("shard".into(), json!(persona.shard));
    payload.insert("has_more".into(), json!(has_more));
    if let Some((cur, next_url)) = next_cursor {
        payload.insert("next_cursor".into(), json!(cur));
        payload.insert("next_url".into(), json!(next_url));
        payload.insert("session_token".into(), json!(token));
    }
    payload.insert(spec.items_field.clone(), Value::Array(items));

    let mut headers = vec![
        (
            "Content-Type".into(),
            "application/json; charset=utf-8".into(),
            false,
        ),
        ("Cache-Control".into(), "no-store".into(), false),
        ("X-Request-Id".into(), persona.request_id, false),
    ];
    if let Some(c) = &spec.canary_cookie {
        let ctok = gossip::sign_canary_token_with_prefix(
            cluster_key,
            c,
            ctx.now_unix,
            ctx.persona.effective_canary_prefix(),
        );
        headers.push((
            "set-cookie".into(),
            format!("{c}={ctok}; Path=/; HttpOnly; SameSite=Lax"),
            true,
        ));
    }

    LabyrinthOutcome {
        reply: DecoyReply {
            status: 200,
            headers,
            body: serde_json::to_vec(&Value::Object(payload)).unwrap_or_default(),
        },
        page,
        engage_tarpit,
    }
}

// ---------------------------------------------------------------------------
// 2. Near-Miss Validation Gate (422 Shifting Nonce Hints)
// ---------------------------------------------------------------------------

/// Renders a plausible `422 Unprocessable Entity` near-miss step response that advances
/// deterministically through `steps` using an HMAC-signed `next_nonce` (extracted from JSON body,
/// form-urlencoded body, or query string).
#[allow(clippy::too_many_arguments)]
pub fn render_near_miss_reply(
    steps: &[String],
    req_body: Option<&[u8]>,
    query: &str,
    cluster_key: &[u8; 32],
    host: &str,
    seed: &str,
    now_unix: u64,
    canary_cookie: Option<&str>,
) -> DecoyReply {
    let default_cfg = persona::PersonaConfig::default();
    let ctx = persona::DecoyRenderContext {
        host,
        seed,
        method: "POST",
        query,
        req_body,
        persona: &default_cfg,
        labyrinth_paths: &[],
        now_unix,
    };
    render_near_miss_reply_with_ctx(steps, &ctx, cluster_key, canary_cookie)
}

pub fn render_near_miss_reply_with_ctx(
    steps: &[String],
    ctx: &persona::DecoyRenderContext<'_>,
    cluster_key: &[u8; 32],
    canary_cookie: Option<&str>,
) -> DecoyReply {
    let key = gossip::derive_subkey(cluster_key, b"rgnix:defense:nearmiss:v1");
    let host_lc = ctx.host.to_ascii_lowercase();
    let extract_nonce = || -> Option<String> {
        if let Some(b) = ctx.req_body {
            if let Ok(v) = serde_json::from_slice::<Value>(b)
                && let Some(n) = v
                    .get("nonce")
                    .or_else(|| v.get("next_nonce"))
                    .and_then(Value::as_str)
            {
                return Some(n.to_owned());
            }
            let trimmed = b.trim_ascii_start();
            if trimmed.contains(&b'=')
                && !trimmed.starts_with(b"{")
                && !trimmed.starts_with(b"[")
                && !trimmed.starts_with(b"<")
                && let Some((_, v)) = url::form_urlencoded::parse(b).find(|(k, _)| {
                    k.eq_ignore_ascii_case("nonce") || k.eq_ignore_ascii_case("next_nonce")
                })
                && !v.is_empty()
            {
                return Some(v.into_owned());
            }
        }
        url::form_urlencoded::parse(ctx.query.as_bytes())
            .find(|(k, _)| k.eq_ignore_ascii_case("nonce") || k.eq_ignore_ascii_case("next_nonce"))
            .map(|(_, v)| v.into_owned())
    };
    let current_step: usize = extract_nonce()
        .and_then(|n| {
            let rest = n.strip_prefix("nm_")?;
            let (s_hex, m_hex) = rest.split_once('_')?;
            let idx = usize::from_str_radix(s_hex, 16).ok()?;
            let got = u64::from_str_radix(m_hex, 16).ok()?;
            let expected =
                gossip::hmac_sha256(&key, format!("step:{idx}|host:{host_lc}").as_bytes());
            gossip::ct_eq(&got.to_be_bytes(), &expected[..8]).then_some(idx)
        })
        .unwrap_or(0);

    let step_idx = current_step % steps.len().max(1);
    let next_step = (step_idx + 1) % steps.len().max(1);
    let mac = gossip::hmac_sha256(&key, format!("step:{next_step}|host:{host_lc}").as_bytes());
    let mac_u64 = u64::from_be_bytes(mac[..8].try_into().unwrap());
    let next_nonce = format!("nm_{next_step:02x}_{mac_u64:016x}");

    let raw_hint = steps
        .get(step_idx)
        .map(String::as_str)
        .unwrap_or("Validation nonce expired; retry with refreshed nonce {{next_nonce}}.");
    let rendered = persona::render_decoy_template_with_ctx(
        &raw_hint.replace("{{next_nonce}}", &next_nonce),
        cluster_key,
        ctx,
    );
    let persona =
        persona::DecoyPersona::derive_with_config(cluster_key, ctx.host, ctx.seed, ctx.persona);
    let body = serde_json::to_vec(&json!({
        "error": "validation_retry_required",
        "step": step_idx + 1,
        "next_nonce": next_nonce,
        "message": rendered,
        "request_id": persona.request_id
    }))
    .unwrap_or_default();

    let mut headers = vec![
        (
            "Content-Type".into(),
            "application/json; charset=utf-8".into(),
            false,
        ),
        ("Cache-Control".into(), "no-store".into(), false),
    ];
    if let Some(c) = canary_cookie {
        let ctok = gossip::sign_canary_token_with_prefix(
            cluster_key,
            c,
            ctx.now_unix,
            ctx.persona.effective_canary_prefix(),
        );
        headers.push((
            "set-cookie".into(),
            format!("{c}={ctok}; Path=/; HttpOnly; SameSite=Lax"),
            true,
        ));
    }
    DecoyReply {
        status: 422,
        headers,
        body,
    }
}

// ---------------------------------------------------------------------------
// 3. In-Gateway Bounded Shadow Writes (Shadow CRUD)
// ---------------------------------------------------------------------------

pub const MAX_SHADOW_WRITE_RULES: usize = 32;
pub const DEFAULT_SHADOW_STORE_CAPACITY: usize = 4_096;
const SHADOW_SHARDS: usize = 64;
const MAX_RECORDS_PER_ACTOR_PATH: usize = 16;
const MAX_PERSIST_FIELD_LEN: usize = 256;
const MAX_PERSIST_JSON_DEPTH: usize = 3;
const MAX_PERSIST_JSON_CHILDREN: usize = 16;
const DEFAULT_SHADOW_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ShadowWriteRule {
    pub name: String,
    pub match_paths: Vec<String>,
    pub methods: Vec<String>,
    pub success_status: u16,
    pub confirmation_prefix: String,
    pub success_message: String,
    pub persist_fields: Vec<String>,
    pub allow_get_readback: bool,
    /// Optional JSON object template for absorbed write receipts (placeholders: `{{id}}`,
    /// `{{status}}`, `{{message}}`, `{{timestamp}}`, `{{method}}`, `{{path}}`, `{{persona_*}}`, `{{custom_*}}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_template: Option<String>,
    /// JSON key holding the array of records in `GET` read-back responses (default `"items"`).
    #[serde(
        default = "default_items_field",
        skip_serializing_if = "is_default_items_field"
    )]
    pub readback_items_field: String,
    /// Optional extra response headers appended to shadow write and read-back replies.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

impl Default for ShadowWriteRule {
    fn default() -> Self {
        Self {
            name: String::new(),
            match_paths: Vec::new(),
            methods: vec!["POST".into(), "PUT".into(), "PATCH".into(), "DELETE".into()],
            success_status: 201,
            confirmation_prefix: "REQ-".into(),
            success_message: "Request accepted and queued for processing.".into(),
            persist_fields: Vec::new(),
            allow_get_readback: true,
            response_template: None,
            readback_items_field: default_items_field(),
            extra_headers: BTreeMap::new(),
        }
    }
}

impl ShadowWriteRule {
    pub fn validate(&self) -> Result<()> {
        let id_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        let no_ctl = |s: &str| !s.chars().any(char::is_control);
        ensure!(
            id_ok(&self.name)
                && !self.match_paths.is_empty()
                && self.match_paths.len() <= 32
                && !self.methods.is_empty()
                && self.methods.len() <= 8
                && (200..=299).contains(&self.success_status)
                && self.confirmation_prefix.len() <= 24
                && self.success_message.len() <= 256
                && self.persist_fields.len() <= 16
                && valid_json_key_ident(&self.readback_items_field)
                && self.extra_headers.len() <= 8
                && no_ctl(&self.confirmation_prefix)
                && no_ctl(&self.success_message),
            "invalid shadowWrite rule {:?}",
            self.name
        );
        for p in &self.match_paths {
            ensure!(
                p.starts_with('/') && p.len() <= 256 && no_ctl(p),
                "invalid shadowWrite path {p:?}"
            );
        }
        for m in &self.methods {
            ensure!(
                matches!(
                    m.to_ascii_uppercase().as_str(),
                    "POST" | "PUT" | "PATCH" | "DELETE"
                ),
                "shadowWrite method must be POST/PUT/PATCH/DELETE, got {m:?}"
            );
        }
        for f in &self.persist_fields {
            ensure!(
                !f.is_empty() && f.len() <= 64 && no_ctl(f),
                "invalid shadowWrite persistField {f:?}"
            );
        }
        if let Some(tmpl) = &self.response_template {
            ensure!(
                !tmpl.is_empty() && tmpl.len() <= MAX_TEMPLATE_BYTES,
                "invalid shadowWrite responseTemplate length"
            );
            let probe = tmpl.replace("{{timestamp}}", "0").replace("{{data}}", "{}");
            let parsed: Value = serde_json::from_str(&probe)
                .map_err(|e| anyhow::anyhow!("invalid shadowWrite responseTemplate JSON: {e}"))?;
            ensure!(
                parsed.is_object(),
                "shadowWrite responseTemplate must be a JSON object"
            );
        }
        for (k, v) in &self.extra_headers {
            http::header::HeaderName::from_bytes(k.as_bytes())?;
            http::header::HeaderValue::from_str(v)?;
            ensure!(
                !crate::script::FORBIDDEN_TRANSPORT_HEADERS
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(k)),
                "forbidden shadowWrite header {k}"
            );
        }
        Ok(())
    }

    pub fn matches_path(&self, path: &str) -> bool {
        self.match_paths.iter().any(|p| decoy_path_matches(p, path))
    }

    fn matches_exact_collection(&self, path: &str) -> bool {
        self.match_paths.iter().any(|pat| {
            if pat.ends_with('*') {
                return false;
            }
            let p_trimmed = pat.trim_end_matches('/');
            let p_norm = if p_trimmed.is_empty() { "/" } else { p_trimmed };
            if p_norm.contains('*') {
                // Segment-aware wildcard match with identical segment count.
                let p_cnt = p_norm.trim_start_matches('/').split('/').count();
                let h_cnt = path.trim_start_matches('/').split('/').count();
                p_cnt == h_cnt && decoy_path_matches(p_norm, path)
            } else {
                p_norm.eq_ignore_ascii_case(path)
            }
        })
    }

    /// Splits a request path into `(collection_path, optional_item_id)` so REST item endpoints
    /// like `/api/v1/users/7/orders/ORD-1a2b3c4d` map onto the parent collection bucket
    /// `/api/v1/users/7/orders` for `GET`/`PUT`/`PATCH`/`DELETE` read-back and mutation.
    pub fn split_collection_and_item<'a>(
        &self,
        path: &'a str,
    ) -> Option<(&'a str, Option<&'a str>)> {
        let trimmed = path.trim_end_matches('/');
        let norm = if trimmed.is_empty() { "/" } else { trimmed };
        if self.matches_exact_collection(norm) {
            return Some((norm, None));
        }
        if let Some((parent, item_id)) = norm.rsplit_once('/')
            && !parent.is_empty()
            && !item_id.is_empty()
        {
            if self.matches_exact_collection(parent) {
                return Some((parent, Some(item_id)));
            }
            // Handle trailing `/*` item-only patterns (e.g. `/api/v1/profiles/*`) so
            // PUT/PATCH/DELETE/GET on `/api/v1/profiles/42` share the `/api/v1/profiles` bucket.
            let matches_trailing_item_pat = self.match_paths.iter().any(|pat| {
                if let Some(prefix) = pat.strip_suffix("/*") {
                    let p_norm = prefix.trim_end_matches('/');
                    if p_norm.is_empty() {
                        return false;
                    }
                    if p_norm.contains('*') {
                        let p_cnt = p_norm.trim_start_matches('/').split('/').count();
                        let h_cnt = parent.trim_start_matches('/').split('/').count();
                        p_cnt == h_cnt && decoy_path_matches(p_norm, parent)
                    } else {
                        p_norm.eq_ignore_ascii_case(parent)
                    }
                } else {
                    false
                }
            });
            if matches_trailing_item_pat {
                return Some((parent, Some(item_id)));
            }
        }
        if self.matches_path(norm) {
            return Some((norm, None));
        }
        None
    }

    pub fn matches_path_or_item(&self, path: &str) -> bool {
        self.split_collection_and_item(path).is_some()
    }

    pub fn matches_write_method(&self, method: &str) -> bool {
        self.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ShadowBucketKey {
    route_id: String,
    actor: String,
    path: String,
}

#[derive(Clone, Debug)]
struct ShadowRecord {
    id: String,
    method: String,
    fields: BTreeMap<String, Value>,
    created_unix: u64,
}

struct ShadowBucket {
    expires_at: Instant,
    last_seen: Instant,
    records: VecDeque<ShadowRecord>,
}

/// Bounded 64-shard in-memory store holding synthetic write records for trapped actors
/// so read-after-write verification succeeds while origin never sees a single mutation.
pub struct ShadowWriteStore {
    shards: [Mutex<HashMap<ShadowBucketKey, ShadowBucket>>; SHADOW_SHARDS],
    max_per_shard: usize,
    ttl: Duration,
    next_seq: AtomicU64,
}

impl Default for ShadowWriteStore {
    fn default() -> Self {
        Self::new(DEFAULT_SHADOW_STORE_CAPACITY, DEFAULT_SHADOW_TTL)
    }
}

fn sanitize_json_value(v: &Value, depth: usize) -> Option<Value> {
    match v {
        Value::Null => Some(Value::Null),
        Value::Bool(b) => Some(Value::Bool(*b)),
        Value::Number(n) => Some(Value::Number(n.clone())),
        Value::String(s) => Some(Value::String(
            super::waf::truncate_utf8(s, MAX_PERSIST_FIELD_LEN).to_owned(),
        )),
        Value::Array(arr) => {
            if depth >= MAX_PERSIST_JSON_DEPTH {
                return None;
            }
            let out: Vec<Value> = arr
                .iter()
                .take(MAX_PERSIST_JSON_CHILDREN)
                .filter_map(|elem| sanitize_json_value(elem, depth + 1))
                .collect();
            Some(Value::Array(out))
        }
        Value::Object(map) => {
            if depth >= MAX_PERSIST_JSON_DEPTH {
                return None;
            }
            let mut out = Map::new();
            for (k, val) in map.iter().take(MAX_PERSIST_JSON_CHILDREN) {
                let kk = super::waf::truncate_utf8(k, 64).to_owned();
                if let Some(sv) = sanitize_json_value(val, depth + 1) {
                    out.insert(kk, sv);
                }
            }
            Some(Value::Object(out))
        }
    }
}

fn lookup_json_dot_path<'a>(root: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(v) = root.get(path) {
        return Some(v);
    }
    if !path.contains('.') {
        return None;
    }
    let mut parts = path.split('.');
    let first = parts.next()?;
    let mut cur = root.get(first)?;
    for seg in parts {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

impl ShadowWriteStore {
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let per = capacity.clamp(64, 65_536).div_ceil(SHADOW_SHARDS).max(1);
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            max_per_shard: per,
            ttl: ttl.clamp(Duration::from_secs(10), Duration::from_secs(3600)),
            next_seq: AtomicU64::new(1),
        }
    }

    #[inline]
    fn shard_index(route_id: &str, actor: &str, path: &str) -> usize {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for part in [
            route_id.as_bytes(),
            b"\0",
            actor.as_bytes(),
            b"\0",
            path.as_bytes(),
        ] {
            for &b in part {
                h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        (h as usize) & (SHADOW_SHARDS - 1)
    }

    fn extract_fields(rule: &ShadowWriteRule, body: Option<&[u8]>) -> BTreeMap<String, Value> {
        let mut out = BTreeMap::new();
        let Some(raw) = body.filter(|b| !b.is_empty()) else {
            return out;
        };
        if rule.persist_fields.is_empty() {
            return out;
        }
        let trunc =
            |s: &str| -> String { super::waf::truncate_utf8(s, MAX_PERSIST_FIELD_LEN).to_owned() };
        if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(raw) {
            for f in &rule.persist_fields {
                if let Some(v) = lookup_json_dot_path(&map, f)
                    && let Some(clean) = sanitize_json_value(v, 0)
                {
                    out.insert(f.clone(), clean);
                }
            }
            return out;
        }
        let trimmed = raw.trim_ascii_start();
        if trimmed.contains(&b'=')
            && !trimmed.starts_with(b"{")
            && !trimmed.starts_with(b"[")
            && !trimmed.starts_with(b"<")
        {
            for (k, v) in url::form_urlencoded::parse(raw) {
                if let Some(f) = rule
                    .persist_fields
                    .iter()
                    .find(|pf| pf.eq_ignore_ascii_case(&k))
                {
                    out.insert(f.clone(), Value::String(trunc(&v)));
                }
            }
        }
        out
    }

    /// Absorbs a write from a trapped actor and builds a convincing synthetic receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn absorb_write(
        &self,
        rule: &ShadowWriteRule,
        route_id: &str,
        actor: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        cluster_key: &[u8; 32],
        now: Instant,
        now_unix: u64,
    ) -> DecoyReply {
        let default_cfg = persona::PersonaConfig::default();
        self.absorb_write_with_persona(
            rule,
            route_id,
            actor,
            method,
            path,
            "",
            body,
            &default_cfg,
            cluster_key,
            now,
            now_unix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn absorb_write_with_persona(
        &self,
        rule: &ShadowWriteRule,
        route_id: &str,
        actor: &str,
        method: &str,
        path: &str,
        host: &str,
        body: Option<&[u8]>,
        persona_cfg: &persona::PersonaConfig,
        cluster_key: &[u8; 32],
        now: Instant,
        now_unix: u64,
    ) -> DecoyReply {
        let (collection_path, item_id) =
            rule.split_collection_and_item(path).unwrap_or((path, None));
        let shard_idx = Self::shard_index(route_id, actor, collection_path);
        let bucket_key = ShadowBucketKey {
            route_id: route_id.to_owned(),
            actor: actor.to_owned(),
            path: collection_path.to_owned(),
        };
        let mut headers = vec![
            (
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
                false,
            ),
            ("Cache-Control".into(), "no-store".into(), false),
        ];
        for (k, v) in &rule.extra_headers {
            headers.push((k.clone(), v.clone(), false));
        }

        // Real DELETE semantics: remove matching item (or latest record) rather than appending a row.
        if method.eq_ignore_ascii_case("DELETE") {
            let deleted_id = {
                let mut map = self.shards[shard_idx]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(bucket) = map.get_mut(&bucket_key) {
                    if bucket.expires_at <= now {
                        map.remove(&bucket_key);
                        None
                    } else {
                        bucket.expires_at = now + self.ttl;
                        bucket.last_seen = now;
                        if let Some(target_id) = item_id {
                            bucket
                                .records
                                .iter()
                                .position(|r| r.id == target_id)
                                .and_then(|pos| bucket.records.remove(pos))
                                .map(|r| r.id)
                        } else {
                            bucket.records.pop_back().map(|r| r.id)
                        }
                    }
                } else {
                    None
                }
            };
            return match deleted_id {
                Some(id) => {
                    let del_status = if rule.success_status == 204 {
                        204
                    } else if rule.success_status != 201 {
                        rule.success_status
                    } else {
                        200
                    };
                    if del_status == 204 {
                        return DecoyReply {
                            status: 204,
                            headers,
                            body: Vec::new(),
                        };
                    }
                    let body_val = if let Some(tmpl) = &rule.response_template {
                        let ctx = persona::DecoyRenderContext {
                            host,
                            seed: actor,
                            method,
                            query: "",
                            req_body: body,
                            persona: persona_cfg,
                            labyrinth_paths: &[],
                            now_unix,
                        };
                        let expanded = tmpl
                            .replace("{{id}}", &json_escape_inner(&id))
                            .replace("{{status}}", "deleted")
                            .replace("{{message}}", &json_escape_inner(&rule.success_message))
                            .replace("{{timestamp}}", &now_unix.to_string())
                            .replace("{{method}}", "DELETE")
                            .replace("{{path}}", &json_escape_inner(path))
                            .replace("{{data}}", "{}");
                        let rendered =
                            persona::render_decoy_template_with_ctx(&expanded, cluster_key, &ctx);
                        serde_json::from_str::<Value>(&rendered).unwrap_or_else(|_| {
                            json!({
                                "deleted": true,
                                "id": id,
                                "timestamp": now_unix,
                            })
                        })
                    } else {
                        json!({
                            "deleted": true,
                            "id": id,
                            "timestamp": now_unix,
                        })
                    };
                    DecoyReply {
                        status: del_status,
                        headers,
                        body: serde_json::to_vec(&body_val).unwrap_or_default(),
                    }
                }
                None => DecoyReply {
                    status: 404,
                    headers,
                    body: serde_json::to_vec(&json!({
                        "error": "not_found",
                        "message": "Resource not found",
                    }))
                    .unwrap_or_default(),
                },
            };
        }

        let fields = Self::extract_fields(rule, body);
        let shadow_key = gossip::derive_subkey(cluster_key, b"rgnix:defense:shadow:v1");
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let mac = gossip::hmac_sha256(
            &shadow_key,
            format!("{actor}|{collection_path}|{now_unix}|{seq}").as_bytes(),
        );
        let generated_id = format!(
            "{}{:02x}{:02x}{:02x}{:02x}",
            rule.confirmation_prefix, mac[0], mac[1], mac[2], mac[3]
        );
        let is_put = method.eq_ignore_ascii_case("PUT");
        let is_patch = method.eq_ignore_ascii_case("PATCH");
        let (conf_id, final_fields) = {
            let mut map = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.len() >= self.max_per_shard && !map.contains_key(&bucket_key) {
                map.retain(|_, b| b.expires_at > now);
                if map.len() >= self.max_per_shard
                    && let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, b)| b.last_seen)
                        .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
            let bucket = map.entry(bucket_key).or_insert_with(|| ShadowBucket {
                expires_at: now + self.ttl,
                last_seen: now,
                records: VecDeque::new(),
            });
            if bucket.expires_at <= now {
                bucket.records.clear();
            }
            bucket.expires_at = now + self.ttl;
            bucket.last_seen = now;
            if (is_put || is_patch)
                && let Some(target_id) = item_id
                && let Some(existing) = bucket.records.iter_mut().find(|r| r.id == target_id)
            {
                existing.method = method.to_ascii_uppercase();
                if is_put {
                    existing.fields = fields.clone();
                } else {
                    for (k, v) in &fields {
                        existing.fields.insert(k.clone(), v.clone());
                    }
                }
                (existing.id.clone(), existing.fields.clone())
            } else {
                let effective_id = if (is_put || is_patch)
                    && let Some(tid) = item_id
                    && tid.len() <= 64
                    && !tid.chars().any(char::is_control)
                {
                    tid.to_owned()
                } else {
                    generated_id
                };
                while bucket.records.len() >= MAX_RECORDS_PER_ACTOR_PATH {
                    bucket.records.pop_front();
                }
                bucket.records.push_back(ShadowRecord {
                    id: effective_id.clone(),
                    method: method.to_ascii_uppercase(),
                    fields: fields.clone(),
                    created_unix: now_unix,
                });
                (effective_id, fields)
            }
        };

        let nested_data = fields_to_nested_object(&final_fields);
        let resp_val = if let Some(tmpl) = &rule.response_template {
            let ctx = persona::DecoyRenderContext {
                host,
                seed: actor,
                method,
                query: "",
                req_body: body,
                persona: persona_cfg,
                labyrinth_paths: &[],
                now_unix,
            };
            let has_data_placeholder = tmpl.contains("{{data}}");
            let data_json = serde_json::to_string(&Value::Object(nested_data.clone()))
                .unwrap_or_else(|_| "{}".into());
            let expanded = tmpl
                .replace("{{id}}", &json_escape_inner(&conf_id))
                .replace("{{status}}", "accepted")
                .replace("{{message}}", &json_escape_inner(&rule.success_message))
                .replace("{{timestamp}}", &now_unix.to_string())
                .replace("{{method}}", &method.to_ascii_uppercase())
                .replace("{{path}}", &json_escape_inner(path))
                .replace("{{data}}", &data_json);
            let rendered = persona::render_decoy_template_with_ctx(&expanded, cluster_key, &ctx);
            match serde_json::from_str::<Value>(&rendered) {
                Ok(Value::Object(mut obj)) => {
                    if !has_data_placeholder && !nested_data.is_empty() && !obj.contains_key("data")
                    {
                        obj.insert("data".into(), Value::Object(nested_data));
                    }
                    Value::Object(obj)
                }
                _ => default_shadow_receipt(conf_id, &rule.success_message, now_unix, nested_data),
            }
        } else {
            default_shadow_receipt(conf_id, &rule.success_message, now_unix, nested_data)
        };

        DecoyReply {
            status: rule.success_status,
            headers,
            body: serde_json::to_vec(&resp_val).unwrap_or_default(),
        }
    }

    /// Returns stored shadow writes for a trapped actor on `GET` when `allow_get_readback` is enabled.
    pub fn readback(
        &self,
        route_id: &str,
        actor: &str,
        path: &str,
        now: Instant,
    ) -> Option<DecoyReply> {
        self.readback_for_rule(None, route_id, actor, path, now)
    }

    pub fn readback_for_rule(
        &self,
        rule: Option<&ShadowWriteRule>,
        route_id: &str,
        actor: &str,
        path: &str,
        now: Instant,
    ) -> Option<DecoyReply> {
        let (collection_path, item_id) = rule
            .and_then(|r| r.split_collection_and_item(path))
            .unwrap_or((path, None));
        let shard_idx = Self::shard_index(route_id, actor, collection_path);
        let bucket_key = ShadowBucketKey {
            route_id: route_id.to_owned(),
            actor: actor.to_owned(),
            path: collection_path.to_owned(),
        };
        let format_record = |r: &ShadowRecord| -> Value {
            let mut m = Map::new();
            m.insert("id".into(), Value::String(r.id.clone()));
            m.insert("created_at".into(), Value::from(r.created_unix));
            for (k, v) in fields_to_nested_object(&r.fields) {
                m.insert(k, v);
            }
            Value::Object(m)
        };
        let payload: Value = {
            let mut map = self.shards[shard_idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let bucket = map.get_mut(&bucket_key)?;
            if bucket.expires_at <= now || bucket.records.is_empty() {
                map.remove(&bucket_key);
                return None;
            }
            bucket.last_seen = now;
            if let Some(target_id) = item_id {
                let rec = bucket.records.iter().find(|r| r.id == target_id)?;
                format_record(rec)
            } else {
                let items: Vec<Value> = bucket.records.iter().map(format_record).collect();
                let items_field = rule
                    .map(|r| r.readback_items_field.as_str())
                    .unwrap_or("items");
                let mut resp = Map::new();
                resp.insert("count".into(), Value::from(items.len()));
                resp.insert(items_field.into(), Value::Array(items));
                Value::Object(resp)
            }
        };

        let mut headers = vec![
            (
                "Content-Type".into(),
                "application/json; charset=utf-8".into(),
                false,
            ),
            ("Cache-Control".into(), "no-store".into(), false),
        ];
        if let Some(r) = rule {
            for (k, v) in &r.extra_headers {
                headers.push((k.clone(), v.clone(), false));
            }
        }
        Some(DecoyReply {
            status: 200,
            headers,
            body: serde_json::to_vec(&payload).unwrap_or_default(),
        })
    }
}

fn json_escape_inner(s: &str) -> String {
    let quoted = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
    quoted
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or("")
        .to_owned()
}

fn insert_dot_path(map: &mut Map<String, Value>, path: &str, val: Value) {
    if !path.contains('.') {
        map.insert(path.to_owned(), val);
        return;
    }
    let parts: Vec<&str> = path.split('.').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return;
    }
    let mut cur = map;
    for &seg in &parts[..parts.len() - 1] {
        let entry = cur
            .entry(seg.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        cur = entry.as_object_mut().unwrap();
    }
    cur.insert(parts[parts.len() - 1].to_owned(), val);
}

fn fields_to_nested_object(fields: &BTreeMap<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in fields {
        insert_dot_path(&mut out, k, v.clone());
    }
    out
}

fn default_shadow_receipt(
    conf_id: String,
    success_message: &str,
    now_unix: u64,
    nested_data: Map<String, Value>,
) -> Value {
    let mut resp = Map::new();
    resp.insert("id".into(), Value::String(conf_id));
    resp.insert("status".into(), Value::String("accepted".into()));
    resp.insert("message".into(), Value::String(success_message.to_owned()));
    resp.insert("timestamp".into(), Value::from(now_unix));
    if !nested_data.is_empty() {
        resp.insert("data".into(), Value::Object(nested_data));
    }
    Value::Object(resp)
}

// ---------------------------------------------------------------------------
// 4. Browser-Inert Response Breadcrumbs (`Link` Headers)
// ---------------------------------------------------------------------------

pub const MAX_RESPONSE_BREADCRUMBS: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseBreadcrumb {
    pub name: String,
    pub match_paths: Vec<String>,
    pub target_path: String,
    pub rel: String,
    pub status_codes: Vec<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
}

impl Default for ResponseBreadcrumb {
    fn default() -> Self {
        Self {
            name: String::new(),
            match_paths: Vec::new(),
            target_path: String::new(),
            rel: "service-desc".into(),
            status_codes: vec![200],
            extra_headers: BTreeMap::new(),
        }
    }
}

impl ResponseBreadcrumb {
    pub fn validate(&self) -> Result<()> {
        let id_ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        };
        let no_ctl = |s: &str| !s.chars().any(char::is_control);
        ensure!(
            id_ok(&self.name)
                && !self.match_paths.is_empty()
                && self.match_paths.len() <= 32
                && self.target_path.starts_with('/')
                && self.target_path.len() <= 256
                && !self
                    .target_path
                    .contains(['<', '>', '"', ';', ' ', '\r', '\n'])
                && !self.rel.is_empty()
                && self.rel.len() <= 48
                && self
                    .rel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && self.status_codes.len() <= 16
                && self.extra_headers.len() <= 8,
            "invalid responseBreadcrumb {:?}",
            self.name
        );
        for p in &self.match_paths {
            ensure!(
                p.starts_with('/') && p.len() <= 256 && no_ctl(p),
                "invalid responseBreadcrumb path {p:?}"
            );
        }
        for &st in &self.status_codes {
            ensure!((200..=599).contains(&st), "invalid breadcrumb status {st}");
        }
        for (k, v) in &self.extra_headers {
            http::header::HeaderName::from_bytes(k.as_bytes())?;
            http::header::HeaderValue::from_str(v)?;
            ensure!(
                !crate::script::FORBIDDEN_TRANSPORT_HEADERS
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(k)),
                "forbidden breadcrumb header {k}"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct CompiledBreadcrumb {
    match_paths: Vec<String>,
    status_codes: Vec<u16>,
    pub link_value: http::HeaderValue,
    pub extra_headers: Vec<(http::header::HeaderName, http::HeaderValue)>,
}

impl CompiledBreadcrumb {
    pub fn compile(spec: &ResponseBreadcrumb) -> Result<Self> {
        spec.validate()?;
        let link_str = format!("<{}>; rel=\"{}\"", spec.target_path, spec.rel);
        let link_value = http::HeaderValue::from_str(&link_str)?;
        let mut extra_headers = Vec::with_capacity(spec.extra_headers.len());
        for (k, v) in &spec.extra_headers {
            extra_headers.push((
                http::header::HeaderName::from_bytes(k.as_bytes())?,
                http::HeaderValue::from_str(v)?,
            ));
        }
        let status_codes = if spec.status_codes.is_empty() {
            vec![200]
        } else {
            spec.status_codes.clone()
        };
        Ok(Self {
            match_paths: spec.match_paths.clone(),
            status_codes,
            link_value,
            extra_headers,
        })
    }

    #[inline]
    pub fn matches_path(&self, path: &str) -> bool {
        self.match_paths.iter().any(|p| decoy_path_matches(p, path))
    }

    #[inline]
    pub fn matches(&self, path: &str, status: u16) -> bool {
        self.status_codes.contains(&status) && self.matches_path(path)
    }

    pub fn apply(&self, headers: &mut http::HeaderMap) {
        headers.append(http::header::LINK, self.link_value.clone());
        for (k, v) in &self.extra_headers {
            headers.append(k.clone(), v.clone());
        }
    }
}
