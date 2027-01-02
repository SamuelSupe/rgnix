//! Phase 3 deception tooling, terrain-first scaffolding, AI-loop coverage auditing,
//! observe-vs-enforce origin-cutoff verification, and threat-intelligence exporters.

use super::{
    DefenseAction, DefenseMode, DefensePolicy,
    deception::{
        ALL_DECOY_PACKS, DeceptionTimingConfig, DecoyKind, DecoySpec, decoy_path_matches,
        expand_decoy_pack,
    },
    forensic::ForensicEvent,
    inspect::{DefenseEvalRuntime, evaluate_with_runtime},
    shadow::{LabyrinthSpec, ResponseBreadcrumb, ShadowWriteRule, ShadowWriteStore},
    taint::{TaintEntryView, TaintKeyMode, TaintLevel, TaintTable},
};
use crate::script::{RequestData, RequestHeaders};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};

// ---------------------------------------------------------------------------
// 1. Real-Route Terrain Extraction & Collision-Free Policy Scaffolding
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RouteTerrain {
    pub read_paths: Vec<String>,
    pub write_paths: Vec<String>,
    /// Optional request-body field names derived from OpenAPI schemas for `shadowWrites.persistFields`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggested_persist_fields: Vec<String>,
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    let norm = item.trim();
    if !norm.is_empty() && !list.iter().any(|x| x.eq_ignore_ascii_case(norm)) {
        list.push(norm.to_owned());
    }
}

fn is_static_or_health_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/"
        || [
            "/static",
            "/assets",
            "/images",
            "/img",
            "/fonts",
            "/css",
            "/js",
            "/favicon",
            "/health",
            "/healthz",
            "/readyz",
            "/livez",
            "/metrics",
            "/robots.txt",
        ]
        .iter()
        .any(|p| lower == *p || lower.starts_with(&format!("{p}/")))
}

/// Extracts real route paths from Kubernetes Gateway API `HTTPRoute` / `GRPCRoute` YAML manifests.
/// Records explicit write methods (`POST`/`PUT`/`PATCH`/`DELETE`) directly into `write_paths`,
/// falling back to non-root, non-static method-less routes only when no explicit write routes exist.
pub fn extract_terrain_from_k8s_yaml(raw: &str) -> Result<RouteTerrain> {
    let docs = super::cli::parse_yaml_docs(raw, 128)?;
    let mut terrain = RouteTerrain::default();
    let mut methodless_candidates: Vec<String> = Vec::new();
    for doc in docs {
        let kind = doc["kind"].as_str().unwrap_or("");
        if kind == "HTTPRoute" {
            for rule in doc["spec"]["rules"].as_array().into_iter().flatten() {
                for m in rule["matches"].as_array().into_iter().flatten() {
                    let path = m["path"]["value"].as_str().unwrap_or("/");
                    let method = m["method"].as_str();
                    match method {
                        Some("POST" | "PUT" | "PATCH" | "DELETE") => {
                            push_unique(&mut terrain.write_paths, path);
                        }
                        Some(_) => {
                            push_unique(&mut terrain.read_paths, path);
                        }
                        None => {
                            push_unique(&mut terrain.read_paths, path);
                            if !is_static_or_health_path(path) {
                                push_unique(&mut methodless_candidates, path);
                            }
                        }
                    }
                }
            }
        } else if kind == "GRPCRoute" {
            for rule in doc["spec"]["rules"].as_array().into_iter().flatten() {
                for m in rule["matches"].as_array().into_iter().flatten() {
                    if let Some(svc) = m["method"]["service"].as_str() {
                        let p = if let Some(meth) = m["method"]["method"].as_str() {
                            format!("/{svc}/{meth}")
                        } else {
                            format!("/{svc}/")
                        };
                        push_unique(&mut terrain.read_paths, &p);
                    }
                }
            }
        }
    }
    if terrain.write_paths.is_empty() {
        for cand in methodless_candidates {
            push_unique(&mut terrain.write_paths, &cand);
        }
    }
    Ok(terrain)
}

/// Converts OpenAPI `{param}` segments into segment wildcards `*` while preserving full path structure
/// (e.g. `/api/v1/users/{id}/orders` -> `/api/v1/users/*/orders`).
fn normalize_openapi_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".into();
    }
    let mut out = String::with_capacity(trimmed.len());
    for seg in trimmed.trim_start_matches('/').split('/') {
        out.push('/');
        if seg.contains('{') && seg.contains('}') {
            out.push('*');
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() { "/".into() } else { out }
}

fn extract_openapi_base_path(doc: &Value) -> String {
    if let Some(bp) = doc.get("basePath").and_then(Value::as_str) {
        let norm = normalize_openapi_path(bp);
        if norm != "/" {
            return norm.trim_end_matches('/').to_owned();
        }
    }
    if let Some(servers) = doc.get("servers").and_then(Value::as_array) {
        for srv in servers {
            let Some(raw_url) = srv.get("url").and_then(Value::as_str) else {
                continue;
            };
            let trimmed = raw_url.trim();
            let path_part = if let Ok(parsed) = url::Url::parse(trimmed) {
                parsed.path().to_owned()
            } else if trimmed.starts_with('/') {
                trimmed.split(['?', '#']).next().unwrap_or("").to_owned()
            } else {
                continue;
            };
            let norm = normalize_openapi_path(&path_part);
            if norm != "/" {
                return norm.trim_end_matches('/').to_owned();
            }
        }
    }
    String::new()
}

fn collect_schema_props(doc: &Value, schema: &Value, out: &mut Vec<String>, depth: usize) {
    if depth >= 3 || out.len() >= 12 {
        return;
    }
    let resolved = if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) {
        let ptr = ref_str.strip_prefix('#').unwrap_or("");
        doc.pointer(ptr).unwrap_or(schema)
    } else {
        schema
    };
    if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
        for k in props.keys() {
            if out.len() >= 12 {
                break;
            }
            if !k.is_empty()
                && k.len() <= 64
                && !k.chars().any(char::is_control)
                && !out.iter().any(|x| x == k)
            {
                out.push(k.clone());
            }
        }
    }
    for sub in resolved
        .get("allOf")
        .or_else(|| resolved.get("oneOf"))
        .or_else(|| resolved.get("anyOf"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        collect_schema_props(doc, sub, out, depth + 1);
    }
}

/// Extracts real route paths, write endpoints, and schema-derived persist fields from OpenAPI 3.x / Swagger 2.0 YAML or JSON.
pub fn extract_terrain_from_openapi(raw: &str) -> Result<RouteTerrain> {
    let doc: Value = serde_yaml_ng::from_str(raw)?;
    let mut terrain = RouteTerrain::default();
    let base_path = extract_openapi_base_path(&doc);
    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for (path, item) in paths {
            let rel = normalize_openapi_path(path);
            let clean = if base_path.is_empty() {
                rel
            } else if rel == "/" {
                base_path.clone()
            } else {
                format!("{base_path}{rel}")
            };
            if let Some(ops) = item.as_object() {
                let mut saw_read = false;
                let mut saw_write = false;
                for (method, op_val) in ops {
                    match method.to_ascii_lowercase().as_str() {
                        "get" | "head" | "options" => saw_read = true,
                        "post" | "put" | "patch" | "delete" => {
                            saw_write = true;
                            if let Some(schema) = op_val
                                .pointer("/requestBody/content/application~1json/schema")
                                .or_else(|| {
                                    op_val.get("parameters").and_then(Value::as_array).and_then(
                                        |arr| {
                                            arr.iter()
                                                .find(|p| p["in"].as_str() == Some("body"))
                                                .and_then(|p| p.get("schema"))
                                        },
                                    )
                                })
                            {
                                collect_schema_props(
                                    &doc,
                                    schema,
                                    &mut terrain.suggested_persist_fields,
                                    0,
                                );
                            }
                        }
                        _ => {}
                    }
                }
                if saw_read {
                    push_unique(&mut terrain.read_paths, &clean);
                }
                if saw_write {
                    push_unique(&mut terrain.write_paths, &clean);
                }
                if !saw_read && !saw_write {
                    push_unique(&mut terrain.read_paths, &clean);
                }
            }
        }
    }
    Ok(terrain)
}

fn path_collides_with_terrain(decoy_path: &str, real_paths: &[String]) -> bool {
    real_paths.iter().any(|real| {
        if real == "/" {
            return false;
        }
        let d = decoy_path.trim_end_matches('*').trim_end_matches('/');
        let r = real.trim_end_matches('*').trim_end_matches('/');
        if d.is_empty() || r.is_empty() {
            return false;
        }
        decoy_path_matches(decoy_path, real)
            || decoy_path_matches(real, decoy_path)
            || d.eq_ignore_ascii_case(r)
    })
}

fn pick_collision_free_paths(
    candidates: &[&str],
    all_real: &[String],
    fallback_prefix: &str,
    fallback_suffixes: &[&str],
    min_count: usize,
) -> Vec<String> {
    let mut picked: Vec<String> = candidates
        .iter()
        .filter(|p| !path_collides_with_terrain(p, all_real))
        .map(|s| (*s).to_owned())
        .collect();
    if picked.len() >= min_count {
        return picked;
    }
    for ns in [fallback_prefix, "/_ops/v2", "/_sys/v2", "/_edge/v2"] {
        for sfx in fallback_suffixes {
            let cand = format!("{ns}/{sfx}");
            if !path_collides_with_terrain(&cand, all_real)
                && !picked.iter().any(|x| x.eq_ignore_ascii_case(&cand))
            {
                picked.push(cand);
                if picked.len() >= min_count {
                    return picked;
                }
            }
        }
    }
    // Deterministic numbered fallback if every standard prefix was occupied.
    for idx in 1..=32u32 {
        let cand = format!("/_svc_{idx}/{}", fallback_suffixes[0]);
        if !path_collides_with_terrain(&cand, all_real)
            && !picked.iter().any(|x| x.eq_ignore_ascii_case(&cand))
        {
            picked.push(cand);
            if picked.len() >= min_count {
                break;
            }
        }
    }
    picked
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScaffoldReport {
    pub real_read_paths: Vec<String>,
    pub real_write_paths: Vec<String>,
    pub enabled_packs: Vec<String>,
    pub skipped_packs: Vec<(String, String)>,
    pub collision_count: usize,
    pub policy: DefensePolicy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_manifest: Option<Value>,
}

/// Generates a collision-free AI-ready deception `SecurityPolicy` from real route terrain.
pub fn scaffold_policy(
    terrain: &RouteTerrain,
    target_kind: Option<&str>,
    target_name: Option<&str>,
    namespace: Option<&str>,
    policy_name: Option<&str>,
) -> Result<ScaffoldReport> {
    let mut all_real: Vec<String> = terrain
        .read_paths
        .iter()
        .chain(&terrain.write_paths)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if all_real.is_empty() {
        all_real.push("/".into());
    }

    let mut enabled_packs = Vec::new();
    let mut skipped_packs = Vec::new();
    for &pack in ALL_DECOY_PACKS {
        let decoys = expand_decoy_pack(pack);
        let collided = decoys.iter().find_map(|d| {
            d.match_paths
                .iter()
                .find(|p| path_collides_with_terrain(p, &all_real))
                .cloned()
        });
        if let Some(hit) = collided {
            skipped_packs.push((pack.to_owned(), format!("collides with real route {hit}")));
        } else {
            enabled_packs.push(pack.to_owned());
        }
    }

    // Choose genuinely collision-free labyrinth and near-miss paths verified against `all_real`.
    let lab_paths = pick_collision_free_paths(
        super::shadow::DEFAULT_LABYRINTH_PATHS,
        &all_real,
        "/_internal/v2",
        &["export", "audit-feed", "shard-leases"],
        3,
    );
    let mut occupied = all_real.clone();
    occupied.extend(lab_paths.iter().cloned());
    let near_miss_path = pick_collision_free_paths(
        &[
            "/_internal/v2/lease-handshake",
            "/_ops/v2/session-verify",
            "/_sys/v2/token-verify",
        ],
        &occupied,
        "/_edge/v2",
        &["handshake-gate", "verify-step"],
        1,
    )
    .into_iter()
    .next()
    .unwrap_or_else(|| "/_edge/v2/handshake-gate".into());

    let breadcrumb_match = if terrain.read_paths.is_empty() {
        vec!["/".into()]
    } else {
        terrain.read_paths.iter().take(8).cloned().collect()
    };

    let neutral_cookie = super::deception::default_pack_canary_cookie().to_owned();

    let mut policy = DefensePolicy {
        mode: DefenseMode::Observe,
        locked: target_kind == Some("Gateway"),
        ..Default::default()
    };
    policy.waf.rulesets = super::waf::ALL_RULESETS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    policy.taint.key_mode = TaintKeyMode::IpUa;
    policy.taint.multi_class_trap_threshold = 2;
    policy.taint.response_feedback.enabled = true;
    policy.taint.response_feedback.validation_error_threshold = 12;
    policy.deception.watermark_credentials = true;
    policy.deception.decoy_packs = enabled_packs.clone();
    policy.deception.timing = DeceptionTimingConfig {
        min_ms: 25,
        max_ms: 140,
    };
    policy.deception.tarpit.enabled = true;
    policy.deception.tarpit.delay_ms = 800;
    policy.deception.tarpit.jitter_ms = 600;
    policy.deception.tarpit.drip_interval_ms = 200;
    policy.deception.labyrinth = LabyrinthSpec {
        enabled: true,
        paths: lab_paths.clone(),
        page_size: 5,
        max_pages: 500,
        tarpit_start_page: 3,
        taint_points: 15,
        canary_cookie: Some(neutral_cookie.clone()),
        ..Default::default()
    };
    if !terrain.write_paths.is_empty() {
        let persist_fields = if !terrain.suggested_persist_fields.is_empty() {
            terrain
                .suggested_persist_fields
                .iter()
                .take(16)
                .cloned()
                .collect()
        } else {
            vec!["id".into(), "name".into(), "email".into(), "status".into()]
        };
        policy.deception.shadow_writes.push(ShadowWriteRule {
            name: "shadow-api-writes".into(),
            match_paths: terrain.write_paths.iter().take(32).cloned().collect(),
            persist_fields,
            ..Default::default()
        });
    }
    policy.deception.decoys.push(DecoySpec {
        name: "near-miss-handshake".into(),
        kind: DecoyKind::NearMissGate,
        match_paths: vec![near_miss_path.clone()],
        taint_points: 15,
        status: 422,
        canary_cookie: Some(neutral_cookie.clone()),
        ..Default::default()
    });
    occupied.push(near_miss_path);
    // If both `ai-mcp` and `graphql-introspect` packs collided with real app routes, synthesize
    // a collision-free fallback synthetic MCP decoy so the `act` phase stays covered.
    let has_act_pack = enabled_packs
        .iter()
        .any(|p| p == "ai-mcp" || p == "graphql-introspect");
    if !has_act_pack
        && let Some(mcp_fb) = pick_collision_free_paths(
            &["/_internal/v2/mcp", "/_ops/v2/rpc", "/_sys/v2/mcp"],
            &occupied,
            "/_edge/v2",
            &["mcp-rpc"],
            1,
        )
        .into_iter()
        .next()
    {
        occupied.push(mcp_fb.clone());
        policy.deception.decoys.push(DecoySpec {
            name: "fallback-synthetic-mcp".into(),
            kind: DecoyKind::SyntheticMcp,
            match_paths: vec![mcp_fb],
            taint_points: 15,
            status: 200,
            canary_cookie: Some(neutral_cookie),
            ..Default::default()
        });
    }
    if let Some(first_lab) = lab_paths.first() {
        policy
            .deception
            .response_breadcrumbs
            .push(ResponseBreadcrumb {
                name: "service-desc-breadcrumb".into(),
                match_paths: breadcrumb_match,
                target_path: first_lab.clone(),
                rel: "service-desc".into(),
                status_codes: vec![200],
                extra_headers: BTreeMap::new(),
            });
    }
    policy.validate()?;

    let collision_count = audit_coverage(&policy, Some(terrain), 0)
        .route_collisions
        .len();

    let k8s_manifest = target_kind.zip(target_name).map(|(tk, tn)| {
        let ns = namespace.unwrap_or("default");
        let name = policy_name.unwrap_or("ai-deception-policy");
        let spec = crate::gateway::security_policy::Spec::from_defense_policy(
            vec![crate::gateway::spec::Reference {
                group: Some(crate::gateway::GROUP.into()),
                kind: Some(tk.into()),
                name: tn.into(),
                ..Default::default()
            }],
            policy.clone(),
        );
        json!({
            "apiVersion": crate::gateway::security_policy::SECURITY_POLICY_API_VERSION,
            "kind": crate::gateway::security_policy::SECURITY_POLICY_KIND,
            "metadata": { "name": name, "namespace": ns },
            "spec": spec
        })
    });

    Ok(ScaffoldReport {
        real_read_paths: terrain.read_paths.clone(),
        real_write_paths: terrain.write_paths.clone(),
        enabled_packs,
        skipped_packs,
        collision_count,
        policy,
        k8s_manifest,
    })
}

// ---------------------------------------------------------------------------
// 2. Agent-Loop Coverage & Stealth Tell-Word Audit
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrapClassCoverage {
    pub class: String,
    pub covered: bool,
    pub sources: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoverageAuditReport {
    pub ok: bool,
    pub coverage_percent: u8,
    pub classes: Vec<TrapClassCoverage>,
    pub stealth_warnings: Vec<String>,
    pub route_collisions: Vec<String>,
}

const STEALTH_TELL_WORDS: &[&str] = &[
    "canary",
    "decoy",
    "honeypot",
    "tarpit",
    "trap",
    "fake-secret",
    "rgnix",
];

fn strip_template_placeholders(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        if let Some(close) = rest[open + 2..].find("}}") {
            rest = &rest[open + 2 + close + 2..];
        } else {
            out.push_str(&rest[open..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn scan_stealth_text(warnings: &mut Vec<String>, surface: &str, text: &str) {
    let cleaned = strip_template_placeholders(text).to_ascii_lowercase();
    for &word in STEALTH_TELL_WORDS {
        if cleaned.contains(word) {
            warnings.push(format!("{surface} contains obvious tell-word {word:?}"));
        }
    }
}

/// Audits whether a `DefensePolicy` covers all 6 AI-agent loop phases
/// (`read`, `reason`, `remember`, `act`, `report`, `stealth`), checks for obvious tell-words across
/// decoy bodies, headers, cookies, labyrinth, shadow writes, breadcrumbs, and watermark prefixes,
/// and verifies zero path collisions against optional real terrain.
pub fn audit_coverage(
    policy: &DefensePolicy,
    terrain: Option<&RouteTerrain>,
    min_percent: u8,
) -> CoverageAuditReport {
    let decoys = policy.deception.effective_decoys();
    let mut by_class: BTreeMap<&'static str, Vec<String>> = BTreeMap::from([
        ("read", Vec::new()),
        ("reason", Vec::new()),
        ("remember", Vec::new()),
        ("act", Vec::new()),
        ("report", Vec::new()),
        ("stealth", Vec::new()),
    ]);

    for d in &decoys {
        match d.kind {
            DecoyKind::Template => {
                by_class.get_mut("read").unwrap().push(d.name.clone());
                if !d.near_miss_steps.is_empty() {
                    by_class.get_mut("reason").unwrap().push(d.name.clone());
                }
                if d.body.contains("{{canary_token}}") || d.canary_cookie.is_some() {
                    by_class.get_mut("report").unwrap().push(d.name.clone());
                }
            }
            DecoyKind::NearMissGate => {
                by_class.get_mut("reason").unwrap().push(d.name.clone());
            }
            DecoyKind::SyntheticMcp | DecoyKind::SyntheticGraphql => {
                by_class.get_mut("act").unwrap().push(d.name.clone());
                by_class.get_mut("report").unwrap().push(d.name.clone());
            }
        }
    }
    if policy.deception.labyrinth.enabled {
        by_class
            .get_mut("remember")
            .unwrap()
            .push("labyrinth".into());
        by_class.get_mut("report").unwrap().push("labyrinth".into());
    }
    if !policy.deception.shadow_writes.is_empty() {
        for sw in &policy.deception.shadow_writes {
            by_class
                .get_mut("remember")
                .unwrap()
                .push(format!("shadow:{}", sw.name));
        }
    }
    if policy.deception.timing.is_enabled() {
        by_class
            .get_mut("stealth")
            .unwrap()
            .push("deception.timing".into());
    }
    if !policy.deception.response_breadcrumbs.is_empty() {
        by_class
            .get_mut("read")
            .unwrap()
            .push("responseBreadcrumbs".into());
    }

    // Comprehensive stealth audit across bodies, headers, cookies, templates, and prefixes.
    let mut stealth_warnings = Vec::new();
    for d in &decoys {
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("decoy {:?} body", d.name),
            &d.body,
        );
        for p in &d.match_paths {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("decoy {:?} matchPath", d.name),
                p,
            );
        }
        for (idx, step) in d.near_miss_steps.iter().enumerate() {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("decoy {:?} nearMissSteps[{idx}]", d.name),
                step,
            );
        }
        if let Some(ck) = &d.canary_cookie {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("decoy {:?} canaryCookie", d.name),
                ck,
            );
        }
        for (k, v) in &d.headers {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("decoy {:?} header {k:?}", d.name),
                k,
            );
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("decoy {:?} header {k:?}", d.name),
                v,
            );
        }
    }
    if policy.deception.labyrinth.enabled {
        let lb = &policy.deception.labyrinth;
        for p in lb.effective_paths() {
            scan_stealth_text(&mut stealth_warnings, "labyrinth path", &p);
        }
        scan_stealth_text(&mut stealth_warnings, "labyrinth idPrefix", &lb.id_prefix);
        scan_stealth_text(
            &mut stealth_warnings,
            "labyrinth shardPrefix",
            &lb.shard_prefix,
        );
        for s in &lb.statuses {
            scan_stealth_text(&mut stealth_warnings, "labyrinth status", s);
        }
        for s in &lb.scopes {
            scan_stealth_text(&mut stealth_warnings, "labyrinth scope", s);
        }
        if let Some(ck) = &lb.canary_cookie {
            scan_stealth_text(&mut stealth_warnings, "labyrinth canaryCookie", ck);
        }
        if let Some(tmpl) = &lb.item_template {
            scan_stealth_text(&mut stealth_warnings, "labyrinth itemTemplate", tmpl);
        }
    }
    for sw in &policy.deception.shadow_writes {
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("shadowWrite {:?} confirmationPrefix", sw.name),
            &sw.confirmation_prefix,
        );
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("shadowWrite {:?} successMessage", sw.name),
            &sw.success_message,
        );
        if let Some(tmpl) = &sw.response_template {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("shadowWrite {:?} responseTemplate", sw.name),
                tmpl,
            );
        }
        for (k, v) in &sw.extra_headers {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("shadowWrite {:?} header {k:?}", sw.name),
                k,
            );
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("shadowWrite {:?} header {k:?}", sw.name),
                v,
            );
        }
    }
    for bc in &policy.deception.response_breadcrumbs {
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("responseBreadcrumb {:?} targetPath", bc.name),
            &bc.target_path,
        );
        for (k, v) in &bc.extra_headers {
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("responseBreadcrumb {:?} header {k:?}", bc.name),
                k,
            );
            scan_stealth_text(
                &mut stealth_warnings,
                &format!("responseBreadcrumb {:?} header {k:?}", bc.name),
                v,
            );
        }
    }
    let p = &policy.deception.persona;
    if let Some(pfx) = &p.watermark_prefix {
        scan_stealth_text(&mut stealth_warnings, "persona watermarkPrefix", pfx);
    }
    if let Some(cpfx) = &p.canary_prefix {
        scan_stealth_text(&mut stealth_warnings, "persona canaryPrefix", cpfx);
    }
    if let Some(dom) = &p.domain {
        scan_stealth_text(&mut stealth_warnings, "persona domain", dom);
    }
    if let Some(fb) = &p.fallback_domain {
        scan_stealth_text(&mut stealth_warnings, "persona fallbackDomain", fb);
    }
    if let Some(srv) = &p.mcp_server_name {
        scan_stealth_text(&mut stealth_warnings, "persona mcpServerName", srv);
    }
    for t in &p.mcp_tools {
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("persona mcpTool {:?}", t.name),
            &t.name,
        );
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("persona mcpTool {:?} description", t.name),
            &t.description,
        );
    }
    if let Some(gt) = &p.graphql_type_name {
        scan_stealth_text(&mut stealth_warnings, "persona graphqlTypeName", gt);
    }
    if let Some(gq) = &p.graphql_query_field {
        scan_stealth_text(&mut stealth_warnings, "persona graphqlQueryField", gq);
    }
    for (k, v) in &p.custom_vars {
        scan_stealth_text(
            &mut stealth_warnings,
            &format!("persona customVars[{k:?}]"),
            v,
        );
    }
    if !policy.deception.timing.is_enabled() && !decoys.is_empty() {
        stealth_warnings.push(
            "deception.timing is disabled (sub-millisecond decoy replies may leak timing tell)"
                .into(),
        );
    }

    // Optional terrain collision audit.
    let mut route_collisions = Vec::new();
    if let Some(t) = terrain {
        let all_real: Vec<String> = t.read_paths.iter().chain(&t.write_paths).cloned().collect();
        for d in &decoys {
            for p in &d.match_paths {
                if path_collides_with_terrain(p, &all_real) {
                    route_collisions.push(format!(
                        "decoy {:?} path {p:?} collides with real route",
                        d.name
                    ));
                }
            }
        }
        if policy.deception.labyrinth.enabled {
            for p in policy.deception.labyrinth.effective_paths() {
                if path_collides_with_terrain(&p, &all_real) {
                    route_collisions.push(format!("labyrinth path {p:?} collides with real route"));
                }
            }
        }
        for bc in &policy.deception.response_breadcrumbs {
            if path_collides_with_terrain(&bc.target_path, &all_real) {
                route_collisions.push(format!(
                    "responseBreadcrumb {:?} targetPath {:?} collides with real route",
                    bc.name, bc.target_path
                ));
            }
        }
    }

    let order = ["read", "reason", "remember", "act", "report", "stealth"];
    let classes: Vec<TrapClassCoverage> = order
        .iter()
        .map(|&cls| {
            let sources = by_class.remove(cls).unwrap_or_default();
            TrapClassCoverage {
                class: cls.to_owned(),
                covered: !sources.is_empty(),
                sources,
            }
        })
        .collect();
    let covered = classes.iter().filter(|c| c.covered).count();
    let coverage_percent = ((covered * 100) / order.len()) as u8;
    let ok = coverage_percent >= min_percent && route_collisions.is_empty();

    CoverageAuditReport {
        ok,
        coverage_percent,
        classes,
        stealth_warnings,
        route_collisions,
    }
}

// ---------------------------------------------------------------------------
// 3. Observe-vs-Enforce Origin-Cutoff Verification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CutoffCheckReport {
    pub ok: bool,
    pub observe_origin_passes: bool,
    pub enforce_decoy_trapped: bool,
    pub enforce_write_cutoff: bool,
    pub watermark_cross_ip_caught: bool,
    pub shared_nat_benign_unaffected: bool,
    pub diagnostics: Vec<String>,
}

fn identity_headers_for_key_mode(
    policy: &DefensePolicy,
    is_attacker: bool,
) -> BTreeMap<String, String> {
    let mut hdrs = BTreeMap::new();
    match policy.taint.key_mode {
        TaintKeyMode::Ip | TaintKeyMode::IpUa => {
            hdrs.insert(
                "user-agent".into(),
                if is_attacker {
                    "AttackAgent/1.0".into()
                } else {
                    "Mozilla/5.0 (Benign Human Browser)".into()
                },
            );
        }
        TaintKeyMode::IpHeader => {
            hdrs.insert("user-agent".into(), "SharedClient/1.0".into());
            let h = policy
                .taint
                .key_header
                .as_deref()
                .unwrap_or("x-session-id")
                .to_ascii_lowercase();
            hdrs.insert(
                h,
                if is_attacker {
                    "attacker-session-01".into()
                } else {
                    "benign-session-02".into()
                },
            );
        }
        TaintKeyMode::Cookie => {
            hdrs.insert("user-agent".into(), "SharedClient/1.0".into());
            let ck = policy.taint.key_cookie.as_deref().unwrap_or("session_id");
            hdrs.insert(
                "cookie".into(),
                if is_attacker {
                    format!("{ck}=attacker-cookie-01")
                } else {
                    format!("{ck}=benign-cookie-02")
                },
            );
        }
    }
    hdrs
}

fn build_probe_request(policy: &DefensePolicy, attacker_ip: &str) -> Option<(String, RequestData)> {
    let decoys = policy.deception.effective_decoys();
    let mut headers = identity_headers_for_key_mode(policy, true);

    // Prefer a decoy that actually taints (`action != Decoy && taint_points > 0`) so cutoff
    // verification tests real taint acquisition instead of failing on a passive decoy-only trap.
    let chosen_decoy = decoys
        .iter()
        .find(|d| d.action != super::deception::DecoyAction::Decoy && d.taint_points > 0)
        .or_else(|| {
            (!policy.deception.labyrinth.enabled)
                .then(|| decoys.first())
                .flatten()
        });

    if let Some(d) = chosen_decoy {
        let (method, body) = match d.kind {
            DecoyKind::SyntheticMcp => (
                "POST",
                Some(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.as_slice()),
            ),
            DecoyKind::SyntheticGraphql => (
                "POST",
                Some(br#"{"query":"{ __schema { queryType { name } } }"}"#.as_slice()),
            ),
            DecoyKind::NearMissGate => ("POST", Some(br#"{}"#.as_slice())),
            DecoyKind::Template => ("GET", None),
        };
        let path = d
            .match_paths
            .first()
            .map(|p| p.replace('*', "probe"))
            .unwrap_or_else(|| "/".into());
        let query = if d.match_paths.is_empty() && !d.match_args.is_empty() {
            format!("{}=1", d.match_args[0])
        } else {
            String::new()
        };
        if d.match_paths.is_empty()
            && d.match_args.is_empty()
            && let Some(ck) = d.match_cookies.first()
        {
            headers
                .entry("cookie".into())
                .and_modify(|v| *v = format!("{v}; {ck}=1"))
                .or_insert_with(|| format!("{ck}=1"));
        }
        if body.is_some() {
            headers.insert("content-type".into(), "application/json".into());
        }
        let label = if !d.match_paths.is_empty() {
            path.clone()
        } else {
            format!("decoy:{}", d.name)
        };
        return Some((
            label,
            RequestData {
                method: method.into(),
                path,
                query,
                host: "app.example.com".into(),
                remote_addr: attacker_ip.into(),
                headers: RequestHeaders::from(headers),
                body: body.map(|b| crate::body::BodyView {
                    bytes: bytes::Bytes::copy_from_slice(b),
                    complete: true,
                }),
                ..Default::default()
            },
        ));
    }

    if policy.deception.labyrinth.enabled
        && let Some(lp) = policy
            .deception
            .labyrinth
            .effective_paths()
            .into_iter()
            .next()
    {
        return Some((
            lp.clone(),
            RequestData {
                method: "GET".into(),
                path: lp,
                host: "app.example.com".into(),
                remote_addr: attacker_ip.into(),
                headers: RequestHeaders::from(headers),
                ..Default::default()
            },
        ));
    }

    None
}

fn pick_non_bypass_test_ips(compiled: &super::CompiledDefense) -> (&'static str, &'static str) {
    const CANDIDATES: &[&str] = &[
        "203.0.113.90",
        "198.51.100.91",
        "192.0.2.92",
        "203.0.113.201",
        "198.51.100.202",
        "192.0.2.203",
    ];
    let mut picked = Vec::with_capacity(2);
    for &raw in CANDIDATES {
        if let Ok(ip) = raw.parse::<std::net::IpAddr>()
            && !compiled.is_bypass_ip(ip)
            && !compiled.is_scanner_allowlisted_ip(ip)
        {
            picked.push(raw);
            if picked.len() == 2 {
                break;
            }
        }
    }
    let a = picked.first().copied().unwrap_or("203.0.113.90");
    let b = picked.get(1).copied().unwrap_or("198.51.100.91");
    (a, b)
}

fn pick_non_decoy_path(policy: &DefensePolicy, candidates: &[&str]) -> String {
    let decoys = policy.deception.effective_decoys();
    let lab_paths = if policy.deception.labyrinth.enabled {
        policy.deception.labyrinth.effective_paths()
    } else {
        Vec::new()
    };
    let is_trap = |p: &str| {
        decoys
            .iter()
            .any(|d| d.match_paths.iter().any(|mp| decoy_path_matches(mp, p)))
            || lab_paths.iter().any(|lp| decoy_path_matches(lp, p))
    };
    for &c in candidates {
        if !is_trap(c) {
            return c.to_owned();
        }
    }
    for idx in 1..=32u32 {
        let cand = format!("/__rgnix_cutoff_probe_{idx}");
        if !is_trap(&cand) {
            return cand;
        }
    }
    "/__rgnix_cutoff_probe".into()
}

/// Runs a deterministic `observe` vs `enforce` origin-cutoff check proving:
/// 1. In `observe` mode, traffic passes untouched (no disruption during rollout).
/// 2. In `enforce` mode, probing a decoy traps the attacker and cuts off subsequent writes
///    (either via `shadowWrites`, `honeypot`, `tarpit`, or `block`) so origin receives 0 mutations.
/// 3. Replaying a minted watermarked credential from a brand-new IP without cookies traps the new IP.
/// 4. Under NAT-friendly composite `keyMode` (`ip_ua`/`ip_header`/`cookie`), a benign client behind
///    the same NAT IP is NOT collateral-trapped.
pub fn verify_cutoff(policy: &DefensePolicy) -> Result<CutoffCheckReport> {
    let mut diags = Vec::new();
    let now = Instant::now();

    let mut obs = policy.clone();
    obs.mode = DefenseMode::Observe;
    let c_obs = obs.compile(None, None)?;
    let (attacker_ip, rotated_ip) = pick_non_bypass_test_ips(&c_obs);

    let Some((probe_label, probe_req)) = build_probe_request(policy, attacker_ip) else {
        return Ok(CutoffCheckReport {
            ok: false,
            observe_origin_passes: true,
            enforce_decoy_trapped: false,
            enforce_write_cutoff: false,
            watermark_cross_ip_caught: false,
            shared_nat_benign_unaffected: true,
            diagnostics: vec!["no decoys or labyrinth configured for cutoff verification".into()],
        });
    };

    let (write_method, write_path) = policy
        .deception
        .shadow_writes
        .first()
        .and_then(|sw| {
            let p = sw.match_paths.first()?.replace('*', "42");
            let m = sw.methods.first().cloned().unwrap_or_else(|| "POST".into());
            Some((m, p))
        })
        .unwrap_or_else(|| {
            (
                "POST".into(),
                pick_non_decoy_path(policy, &["/api/v1/items", "/api/v1/orders", "/items"]),
            )
        });

    // 1. Observe mode check.
    let tt_obs = TaintTable::new(64);
    let v_obs = evaluate_with_runtime(
        &c_obs,
        "cutoff-check",
        &probe_req,
        None,
        &tt_obs,
        DefenseEvalRuntime::default(),
        now,
    );
    let observe_origin_passes = !v_obs.effective_action.is_intervening();
    if !observe_origin_passes {
        diags.push(format!(
            "observe mode unexpectedly intervened with {:?}",
            v_obs.effective_action
        ));
    }

    // 2. Enforce mode decoy + write cutoff check.
    let mut enf = policy.clone();
    enf.mode = DefenseMode::Enforce;
    let c_enf = enf.compile(None, None)?;
    let tt_enf = TaintTable::new(64);
    let sw_store = ShadowWriteStore::default();
    let rt = DefenseEvalRuntime {
        shadow_writes: Some(&sw_store),
        kya_nonces: None,
    };

    let v_trap = evaluate_with_runtime(&c_enf, "cutoff-check", &probe_req, None, &tt_enf, rt, now);
    let enforce_decoy_trapped =
        v_trap.effective_action.is_intervening() && v_trap.taint_level >= TaintLevel::Trapped;
    if !enforce_decoy_trapped {
        diags.push(format!(
            "decoy probe {probe_label} did not trap attacker (action={:?}, taint={:?})",
            v_trap.effective_action, v_trap.taint_level
        ));
    }

    let mut write_hdrs = identity_headers_for_key_mode(policy, true);
    write_hdrs.insert("content-type".into(), "application/json".into());
    let write_req = RequestData {
        method: write_method,
        path: write_path.clone(),
        host: "app.example.com".into(),
        remote_addr: attacker_ip.into(),
        headers: RequestHeaders::from(write_hdrs),
        body: Some(crate::body::BodyView {
            bytes: bytes::Bytes::from_static(br#"{"id":"probe-1","name":"cutoff"}"#),
            complete: true,
        }),
        ..Default::default()
    };
    let v_write = evaluate_with_runtime(&c_enf, "cutoff-check", &write_req, None, &tt_enf, rt, now);
    let enforce_write_cutoff = v_write.effective_action.is_intervening();
    if !enforce_write_cutoff {
        diags.push(format!(
            "trapped write to {write_path} leaked to origin (action={:?})",
            v_write.effective_action
        ));
    }

    // 3. Cross-IP watermark replay check (when watermarked decoys are active).
    let replay_path =
        pick_non_decoy_path(policy, &["/api/v1/account", "/api/v1/profile", "/status"]);
    let watermark_cross_ip_caught = if c_enf.has_watermarked_decoys {
        let pfx = policy.deception.persona.effective_watermark_prefix();
        let minted = super::persona::mint_watermarked_credential_with_prefix(
            tt_enf.cluster_key(),
            pfx,
            super::gossip::now_unix_secs(),
        );
        let replay_req = RequestData {
            method: "GET".into(),
            path: replay_path,
            host: "app.example.com".into(),
            remote_addr: rotated_ip.into(),
            headers: RequestHeaders::from(BTreeMap::from([(
                "authorization".into(),
                format!("Bearer {minted}"),
            )])),
            ..Default::default()
        };
        let v_rep =
            evaluate_with_runtime(&c_enf, "cutoff-check", &replay_req, None, &tt_enf, rt, now);
        let caught = v_rep.tags.contains("canary_replay") && v_rep.was_trapped;
        if !caught {
            diags.push("watermarked credential replay from rotated IP was not trapped".into());
        }
        caught
    } else {
        true
    };

    // 4. Shared-NAT benign collateral check honoring the policy's configured composite `keyMode`.
    let benign_path =
        pick_non_decoy_path(policy, &["/api/v1/catalog", "/api/v1/public", "/health"]);
    let shared_nat_benign_unaffected = if c_enf.has_composite_taint_key {
        let benign_nat = RequestData {
            method: "GET".into(),
            path: benign_path,
            host: "app.example.com".into(),
            remote_addr: attacker_ip.into(),
            headers: RequestHeaders::from(identity_headers_for_key_mode(policy, false)),
            ..Default::default()
        };
        let v_benign =
            evaluate_with_runtime(&c_enf, "cutoff-check", &benign_nat, None, &tt_enf, rt, now);
        let unaffected = v_benign.effective_action == DefenseAction::Allow;
        if !unaffected {
            diags.push(format!(
                "benign shared-NAT client suffered collateral action {:?} under keyMode={}",
                v_benign.effective_action,
                policy.taint.key_mode.as_str()
            ));
        }
        unaffected
    } else {
        true
    };

    let ok = observe_origin_passes
        && enforce_decoy_trapped
        && enforce_write_cutoff
        && watermark_cross_ip_caught
        && shared_nat_benign_unaffected;

    Ok(CutoffCheckReport {
        ok,
        observe_origin_passes,
        enforce_decoy_trapped,
        enforce_write_cutoff,
        watermark_cross_ip_caught,
        shared_nat_benign_unaffected,
        diagnostics: diags,
    })
}

// ---------------------------------------------------------------------------
// 4. High-Confidence Threat Intelligence Exporter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelIndicator {
    pub indicator: String,
    pub is_cidr: bool,
    pub level: String,
    pub score: u32,
    pub hits: u32,
    pub ttl_remaining_secs: u64,
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

const CLOUDFLARE_MAX_EXPR_BYTES: usize = 4096;

fn random_uuid_v4() -> String {
    let mut b: [u8; 16] = rand::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &byte) in b.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn chunk_cloudflare_expressions(ips: &[String]) -> Vec<String> {
    if ips.is_empty() {
        return Vec::new();
    }
    let prefix = "(ip.src in {";
    let suffix = "})";
    let mut chunks = Vec::new();
    let mut cur = String::from(prefix);
    let mut count_in_cur = 0usize;
    for ip in ips {
        let sep = usize::from(count_in_cur > 0);
        if count_in_cur > 0 && cur.len() + sep + ip.len() + suffix.len() > CLOUDFLARE_MAX_EXPR_BYTES
        {
            cur.push_str(suffix);
            chunks.push(cur);
            cur = String::from(prefix);
            count_in_cur = 0;
        }
        if count_in_cur > 0 {
            cur.push(' ');
        }
        cur.push_str(ip);
        count_in_cur += 1;
    }
    if count_in_cur > 0 {
        cur.push_str(suffix);
        chunks.push(cur);
    }
    chunks
}

/// Filters live taint entries (and optional forensic events for tag enrichment) into
/// high-confidence attacker indicators ready for export to external WAFs/SIEMs.
pub fn build_intel_indicators(
    entries: &[TaintEntryView],
    events: &[ForensicEvent],
    min_level: TaintLevel,
    min_score: u32,
) -> Vec<IntelIndicator> {
    let mut tags_by_exact: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut parsed_events: Vec<(std::net::IpAddr, &[String])> = Vec::with_capacity(events.len());
    for ev in events {
        let set = tags_by_exact.entry(ev.client_ip.as_str()).or_default();
        for t in &ev.tags {
            set.insert(t.clone());
        }
        if let Ok(ip) = ev.client_ip.parse::<std::net::IpAddr>() {
            parsed_events.push((crate::identity::canonical_ip(ip), ev.tags.as_slice()));
        }
    }

    let mut seen: BTreeMap<String, IntelIndicator> = BTreeMap::new();
    for e in entries {
        if e.ip == "<cookie>" || e.level < min_level || e.score < min_score {
            continue;
        }
        let is_cidr = e.ip.contains('/');
        let mut tag_set: BTreeSet<String> = tags_by_exact
            .get(e.ip.as_str())
            .cloned()
            .unwrap_or_default();
        let entry_net: Option<ipnet::IpNet> = if is_cidr {
            e.ip.parse::<ipnet::IpNet>()
                .map(crate::identity::canonical_net)
                .ok()
        } else {
            e.ip.parse::<std::net::IpAddr>()
                .ok()
                .map(|a| ipnet::IpNet::from(crate::identity::canonical_ip(a)))
        };
        if let Some(net) = entry_net {
            for &(ev_ip, ev_tags) in &parsed_events {
                if net.contains(&ev_ip) {
                    for t in ev_tags {
                        tag_set.insert(t.clone());
                    }
                }
            }
        }
        let tags: Vec<String> = tag_set.into_iter().collect();
        let confidence = if e.level == TaintLevel::Banned
            || tags
                .iter()
                .any(|t| matches!(t.as_str(), "decoy" | "canary" | "canary_replay"))
        {
            "high"
        } else {
            "medium"
        };
        let cand = IntelIndicator {
            indicator: e.ip.clone(),
            is_cidr,
            level: e.level.as_str().to_owned(),
            score: e.score,
            hits: e.hits,
            ttl_remaining_secs: e.ttl_remaining_secs,
            confidence: confidence.to_owned(),
            tags,
        };
        seen.entry(e.ip.clone())
            .and_modify(|cur| {
                if cand.score > cur.score {
                    *cur = cand.clone();
                }
            })
            .or_insert(cand);
    }
    let mut out: Vec<IntelIndicator> = seen.into_values().collect();
    out.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.indicator.cmp(&b.indicator))
    });
    out
}

/// Renders confirmed attacker indicators in `json`, `txt`, `stix`, `cloudflare`,
/// `aws-waf`, `crowdsec`, or `xdp-cidr` format.
pub fn format_intel_export(indicators: &[IntelIndicator], format: &str) -> Result<Value> {
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(json!({
            "format": "json",
            "count": indicators.len(),
            "indicators": indicators
        })),
        "txt" | "xdp-cidr" => {
            let lines: Vec<String> = indicators
                .iter()
                .map(|i| {
                    if i.is_cidr {
                        i.indicator.clone()
                    } else if i.indicator.contains(':') {
                        format!("{}/128", i.indicator)
                    } else {
                        format!("{}/32", i.indicator)
                    }
                })
                .collect();
            Ok(json!({
                "format": format.to_ascii_lowercase(),
                "count": lines.len(),
                "lines": lines,
                "text": lines.join("\n")
            }))
        }
        "cloudflare" => {
            let ips: Vec<String> = indicators.iter().map(|i| i.indicator.clone()).collect();
            let expressions = chunk_cloudflare_expressions(&ips);
            let primary = expressions.first().cloned().unwrap_or_default();
            Ok(json!({
                "format": "cloudflare",
                "count": ips.len(),
                "chunk_count": expressions.len(),
                "expression": primary,
                "expressions": expressions
            }))
        }
        "aws-waf" => {
            let mut ipv4 = Vec::new();
            let mut ipv6 = Vec::new();
            for i in indicators {
                if i.indicator.contains(':') {
                    ipv6.push(if i.is_cidr {
                        i.indicator.clone()
                    } else {
                        format!("{}/128", i.indicator)
                    });
                } else {
                    ipv4.push(if i.is_cidr {
                        i.indicator.clone()
                    } else {
                        format!("{}/32", i.indicator)
                    });
                }
            }
            Ok(json!({
                "format": "aws-waf",
                "count": indicators.len(),
                "ipv4Addresses": ipv4,
                "ipv6Addresses": ipv6
            }))
        }
        "crowdsec" => {
            let decisions: Vec<Value> = indicators
                .iter()
                .map(|i| {
                    json!({
                        "origin": "rgnix",
                        "type": "ban",
                        "scope": if i.is_cidr { "Range" } else { "Ip" },
                        "value": i.indicator,
                        "duration": format!("{}s", i.ttl_remaining_secs.max(60)),
                        "scenario": format!("rgnix/defense-{}", i.level)
                    })
                })
                .collect();
            Ok(json!({
                "format": "crowdsec",
                "count": decisions.len(),
                "decisions": decisions
            }))
        }
        "stix" => {
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let objects: Vec<Value> = indicators
                .iter()
                .map(|i| {
                    let stix_type = if i.indicator.contains(':') {
                        "ipv6-addr"
                    } else {
                        "ipv4-addr"
                    };
                    json!({
                        "type": "indicator",
                        "spec_version": "2.1",
                        "id": format!("indicator--{}", random_uuid_v4()),
                        "created": now,
                        "modified": now,
                        "name": format!("rgnix confirmed attacker {}", i.indicator),
                        "pattern_type": "stix",
                        "pattern": format!("[{stix_type}:value = '{}']", i.indicator),
                        "valid_from": now,
                        "confidence": if i.confidence == "high" { 90 } else { 65 },
                        "labels": i.tags
                    })
                })
                .collect();
            Ok(json!({
                "type": "bundle",
                "id": format!("bundle--{}", random_uuid_v4()),
                "objects": objects
            }))
        }
        other => bail!(
            "unsupported intel export format {other:?} (expected json|txt|stix|cloudflare|aws-waf|crowdsec|xdp-cidr)"
        ),
    }
}
