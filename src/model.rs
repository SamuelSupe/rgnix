use crate::script::CompiledScript;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct Listener {
    pub address: SocketAddr,
    pub tls: bool,
    pub http2: bool,
    pub proxy_protocol: bool,
    pub proxy_trusted: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub tls_policy: crate::tls_policy::TlsPolicy,
}

impl Listener {
    /// Controller bindings are fixed at startup. Each reconciliation derives
    /// the TLS policy afresh from the currently selected Kubernetes objects.
    pub(crate) fn controller_bindings(current: &[Self]) -> Vec<Self> {
        current
            .iter()
            .map(|listener| Self {
                tls_policy: Default::default(),
                ..listener.clone()
            })
            .collect()
    }

    /// Returns true when two listeners share the exact same socket binding and
    /// transport framing options (ignoring hot-reloadable `tls_policy`).
    pub fn same_binding(&self, other: &Self) -> bool {
        self.address == other.address
            && self.tls == other.tls
            && self.http2 == other.http2
            && self.proxy_protocol == other.proxy_protocol
            && self.proxy_trusted == other.proxy_trusted
    }

    pub fn same_bindings(a: &[Self], b: &[Self]) -> bool {
        a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same_binding(y))
    }

    #[cfg(test)]
    pub(crate) fn for_test(addr: &str, tls: bool) -> Self {
        Self {
            address: addr.parse().unwrap(),
            tls,
            http2: true,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub weight: u32,
}

pub use crate::backend::Backend;

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum PathMatch {
    Exact(String),
    NginxPrefixPriority(String),
    NginxPrefix(String),
    NginxRegex(crate::regex_util::BoundedRegex),
    IngressPrefix(String),
    GatewayPrefix(String),
    GatewayRegex(crate::regex_util::BoundedRegex),
    IngressDefault,
}

impl PathMatch {
    pub fn path(&self) -> &str {
        match self {
            Self::Exact(p)
            | Self::NginxPrefixPriority(p)
            | Self::NginxPrefix(p)
            | Self::IngressPrefix(p)
            | Self::GatewayPrefix(p) => p,
            Self::NginxRegex(re) | Self::GatewayRegex(re) => re.pattern(),
            Self::IngressDefault => "/",
        }
    }
    pub fn is_regex(&self) -> bool {
        matches!(self, Self::NginxRegex(_) | Self::GatewayRegex(_))
    }
    pub fn identity_key(&self) -> (u8, String) {
        match self {
            Self::Exact(p) => (0, p.clone()),
            Self::NginxPrefixPriority(p) => (1, p.clone()),
            Self::NginxPrefix(p) => (2, p.clone()),
            Self::NginxRegex(re) => (
                if re.case_insensitive() { 4 } else { 3 },
                re.pattern().to_owned(),
            ),
            Self::IngressPrefix(p) => (5, p.clone()),
            Self::GatewayRegex(re) => (6, re.pattern().to_owned()),
            Self::IngressDefault => (7, String::new()),
            Self::GatewayPrefix(p) => (8, p.clone()),
        }
    }
    pub fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(p) => path == p,
            Self::NginxPrefixPriority(p) | Self::NginxPrefix(p) => path.starts_with(p),
            Self::NginxRegex(re) | Self::GatewayRegex(re) => re.is_match(path),
            Self::IngressPrefix(p) => {
                let p = p.trim_end_matches('/');
                p.is_empty()
                    || path == p
                    || path.strip_prefix(p).is_some_and(|s| s.starts_with('/'))
            }
            Self::GatewayPrefix(p) => {
                if p == "/" {
                    true
                } else if p.ends_with('/') {
                    // Gateway API v1.6.1: a PathPrefix with a trailing `/` matches
                    // paths with that exact trailing slash (e.g. `/api/` matches
                    // `/api/` and `/api/v1`, but not `/api`).
                    path.starts_with(p)
                } else {
                    path == p || path.strip_prefix(p).is_some_and(|s| s.starts_with('/'))
                }
            }
            Self::IngressDefault => true,
        }
    }
    pub fn rank(&self) -> (usize, bool) {
        match self {
            Self::IngressDefault => (0, false),
            Self::NginxRegex(re) | Self::GatewayRegex(re) => (re.pattern().len(), false),
            Self::IngressPrefix(p) => {
                let trimmed = p.trim_end_matches('/');
                (trimmed.len().max(1), false)
            }
            _ => (self.path().len(), matches!(self, Self::Exact(_))),
        }
    }
    /// Gateway API v1.6.1 match precedence tier: Exact (3) > PathPrefix (2) > RegularExpression (1) > Default (0).
    pub fn gateway_tier(&self) -> u8 {
        match self {
            Self::Exact(_) => 3,
            Self::IngressPrefix(_)
            | Self::GatewayPrefix(_)
            | Self::NginxPrefix(_)
            | Self::NginxPrefixPriority(_) => 2,
            Self::GatewayRegex(_) | Self::NginxRegex(_) => 1,
            Self::IngressDefault => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub enum RewriteFlag {
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize)]
pub struct RewriteRule {
    pub regex: crate::regex_util::BoundedRegex,
    pub replacement: String,
    pub flag: RewriteFlag,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewriteOutcome {
    None,
    Continue {
        path: String,
        query: Option<String>,
        last: bool,
    },
    Redirect {
        status: u16,
        location: String,
    },
}

#[derive(Clone)]
pub enum ResolvedRoute {
    NotFound,
    Redirect {
        status: u16,
        location: String,
        route: Option<Arc<Route>>,
    },
    Matched(Arc<Route>),
}

fn external_redirect(
    mut target: String,
    replacement_query: Option<String>,
    query: &str,
    drop_original_query: bool,
    flag: RewriteFlag,
) -> Result<RewriteOutcome> {
    anyhow::ensure!(
        !target.contains(['\r', '\n', '\0']),
        "rewrite redirect contains invalid control characters"
    );
    let status = match flag {
        RewriteFlag::Permanent => 301,
        _ => 302,
    };
    let append_orig = !drop_original_query && !query.is_empty();
    if append_orig {
        anyhow::ensure!(
            !query.contains(['\r', '\n', '\0']),
            "rewrite query contains invalid control characters"
        );
    }
    match replacement_query {
        Some(q) => {
            anyhow::ensure!(
                !q.contains(['\r', '\n', '\0']),
                "rewrite query contains invalid control characters"
            );
            if !q.is_empty() && append_orig {
                target.push('?');
                target.push_str(&q);
                target.push('&');
                target.push_str(query);
            } else if !q.is_empty() {
                target.push('?');
                target.push_str(&q);
            } else if append_orig {
                target.push('?');
                target.push_str(query);
            }
        }
        None if append_orig => {
            target.push(if target.contains('?') { '&' } else { '?' });
            target.push_str(query);
        }
        None => {}
    }
    anyhow::ensure!(
        target.len() <= crate::regex_util::MAX_REWRITE_OUTPUT,
        "rewrite redirect exceeds 8 KiB"
    );
    Ok(RewriteOutcome::Redirect {
        status,
        location: target,
    })
}

pub fn apply_rewrites(rules: &[RewriteRule], path: &str, query: &str) -> Result<RewriteOutcome> {
    for rule in rules {
        if rule.replacement.starts_with("http://") || rule.replacement.starts_with("https://") {
            let (target, rep_query, drop_original_query) = if let Some((rep_prefix, rep_query)) =
                rule.replacement.split_once('?')
            {
                let drop_original_query = rule.replacement.ends_with('?');
                let q_tmpl = rep_query.strip_suffix('?').unwrap_or(rep_query);
                let Some((prefix, q)) = rule
                    .regex
                    .replace_first_external_split(path, rep_prefix, q_tmpl)?
                else {
                    continue;
                };
                (prefix, Some(q), drop_original_query)
            } else {
                let Some(target) = rule.regex.replace_first_external(path, &rule.replacement)?
                else {
                    continue;
                };
                (target, None, false)
            };
            return external_redirect(target, rep_query, query, drop_original_query, rule.flag);
        }

        // Split rule replacement on literal `?` *before* capture substitution so a percent-decoded
        // `%3F` captured in `$1` stays path data and cannot inject or wipe query parameters (CE-14).
        let (raw_path, new_query) = if let Some((rep_path, rep_query)) =
            rule.replacement.split_once('?')
        {
            let drop_original_query = rule.replacement.ends_with('?');
            let q_tmpl = rep_query.strip_suffix('?').unwrap_or(rep_query);
            let Some((p, q)) = rule.regex.replace_first_split(path, rep_path, q_tmpl)? else {
                continue;
            };
            if p.starts_with("http://") || p.starts_with("https://") {
                let Some((encoded_prefix, encoded_q)) = rule
                    .regex
                    .replace_first_external_split(path, rep_path, q_tmpl)?
                else {
                    continue;
                };
                return external_redirect(
                    encoded_prefix,
                    Some(encoded_q),
                    query,
                    drop_original_query,
                    rule.flag,
                );
            }
            let combined = if drop_original_query || query.is_empty() {
                q
            } else if q.is_empty() {
                query.to_owned()
            } else {
                format!("{q}&{query}")
            };
            anyhow::ensure!(
                combined.len() <= crate::regex_util::MAX_REWRITE_OUTPUT,
                "rewrite query exceeds 8 KiB"
            );
            (p, Some(combined))
        } else {
            let Some(p) = rule.regex.replace_first(path, &rule.replacement)? else {
                continue;
            };
            // Guard against dynamically matched scheme captures becoming external redirects;
            // re-substitute with ExternalPath capture encoding so raw `?`/`#`/`@` cannot inject.
            if p.starts_with("http://") || p.starts_with("https://") {
                let Some(encoded) = rule.regex.replace_first_external(path, &rule.replacement)?
                else {
                    continue;
                };
                return external_redirect(encoded, None, query, false, rule.flag);
            }
            (p, None)
        };
        let normalized = crate::proxy::normalized_decoded_path(&raw_path)?;
        match rule.flag {
            RewriteFlag::Redirect | RewriteFlag::Permanent => {
                let status = if rule.flag == RewriteFlag::Permanent {
                    301
                } else {
                    302
                };
                let effective_query = new_query.as_deref().unwrap_or(query);
                let mut location = crate::proxy::encode_path(&normalized);
                if !effective_query.is_empty() {
                    anyhow::ensure!(
                        !effective_query.contains(['\r', '\n', '\0']),
                        "rewrite query contains invalid control characters"
                    );
                    location.push('?');
                    location.push_str(effective_query);
                }
                anyhow::ensure!(
                    location.len() <= crate::regex_util::MAX_REWRITE_OUTPUT,
                    "rewrite redirect exceeds 8 KiB"
                );
                return Ok(RewriteOutcome::Redirect { status, location });
            }
            RewriteFlag::Break | RewriteFlag::Last => {
                return Ok(RewriteOutcome::Continue {
                    path: normalized,
                    query: new_query,
                    last: rule.flag == RewriteFlag::Last,
                });
            }
        }
    }
    Ok(RewriteOutcome::None)
}

#[derive(Clone, Debug, serde::Serialize)]
pub enum Action {
    Proxy {
        backend: String,
        uri: Option<String>,
    },
    Static,
    Return {
        status: u16,
        text: String,
    },
    Unavailable,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ScriptErrorMode {
    #[default]
    FailClosed,
    FailOpen,
    Fallback,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScriptCapabilities {
    #[serde(default = "default_true")]
    pub allow_reply: bool,
    #[serde(default = "default_true")]
    pub allow_path_rewrite: bool,
    #[serde(default = "default_true")]
    pub allow_mirror: bool,
    #[serde(default = "default_true")]
    pub allow_proxy: bool,
    #[serde(default = "default_max_mirrors")]
    pub max_mirrors_per_request: usize,
    #[serde(default)]
    pub protected_headers: Vec<String>,
    /// Default false: ordinary experiment scripts cannot mutate security defense state.
    #[serde(default)]
    pub allow_security_write: bool,
}

fn default_true() -> bool {
    true
}
fn default_max_mirrors() -> usize {
    3
}

impl Default for ScriptCapabilities {
    fn default() -> Self {
        Self {
            allow_reply: true,
            allow_path_rewrite: true,
            allow_mirror: true,
            allow_proxy: true,
            max_mirrors_per_request: default_max_mirrors(),
            protected_headers: Vec::new(),
            allow_security_write: false,
        }
    }
}

impl ScriptCapabilities {
    /// Zero-allocation case-insensitive check against `x-rgnix-*` and configured patterns.
    #[inline]
    pub fn is_header_protected(&self, name: &str) -> bool {
        if name.len() >= 8 && name.as_bytes()[..8].eq_ignore_ascii_case(b"x-rgnix-") {
            return true;
        }
        self.protected_headers.iter().any(|pat| {
            if let Some(prefix) = pat.strip_suffix('*') {
                name.len() >= prefix.len()
                    && name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
            } else {
                name.eq_ignore_ascii_case(pat)
            }
        })
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.max_mirrors_per_request <= 4,
            "RoutePolicy script.capabilities.maxMirrorsPerRequest must be <= 4"
        );
        anyhow::ensure!(
            self.protected_headers.len() <= 32,
            "RoutePolicy script.capabilities.protectedHeaders allows at most 32 entries"
        );
        for h in &self.protected_headers {
            anyhow::ensure!(
                !h.is_empty() && h.len() <= 128 && !h.chars().any(char::is_control),
                "invalid protected header pattern {h:?}"
            );
        }
        Ok(())
    }

    /// Canonical runtime capability & backend check shared by live proxy (`policy.rs`)
    /// and offline verification (`agent.rs`) so both enforce identical invariants.
    pub fn validate_request_outcome(
        &self,
        outcome: &crate::script::RequestOutcome,
        backend_allowed: impl Fn(&str) -> bool,
    ) -> anyhow::Result<()> {
        if !self.allow_reply && matches!(outcome.decision, crate::script::Decision::Reply { .. }) {
            anyhow::bail!("capability: resp.reply forbidden by RoutePolicy");
        }
        if !self.allow_proxy && matches!(outcome.decision, crate::script::Decision::Proxy(_)) {
            anyhow::bail!("capability: route.proxy forbidden by RoutePolicy");
        }
        if !self.allow_path_rewrite
            && (outcome.edits.path.is_some() || outcome.edits.query.is_some())
        {
            anyhow::bail!("capability: path/query rewrite forbidden by RoutePolicy");
        }
        if !self.allow_mirror && !outcome.mirrors.is_empty() {
            anyhow::bail!("capability: route.add_mirror forbidden by RoutePolicy");
        }
        let cap = self.max_mirrors_per_request.min(4);
        if outcome.mirrors.len() > cap {
            anyhow::bail!(
                "capability: {} mirrors exceeds maxMirrorsPerRequest ({cap})",
                outcome.mirrors.len()
            );
        }
        for op in &outcome.edits.headers {
            if self.is_header_protected(op.name()) {
                anyhow::bail!(
                    "capability: modifying protected header {} forbidden",
                    op.name()
                );
            }
        }
        if let crate::script::Decision::Reply { headers, .. } = &outcome.decision {
            for (name, _, _) in headers {
                if self.is_header_protected(name) {
                    anyhow::bail!("capability: setting protected reply header {name} forbidden");
                }
            }
        }
        if let crate::script::Decision::Proxy(name) = &outcome.decision
            && !backend_allowed(name)
        {
            anyhow::bail!("bad_backend: plugin selected undeclared backend {name}");
        }
        for m in &outcome.mirrors {
            if !backend_allowed(m) {
                anyhow::bail!("bad_backend: plugin selected undeclared mirror backend {m}");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptPolicy {
    #[serde(default)]
    pub on_error: ScriptErrorMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_backend: Option<String>,
    #[serde(default)]
    pub strict_null_check: bool,
    #[serde(default)]
    pub capabilities: ScriptCapabilities,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MirrorBudgetScope {
    #[default]
    PerReplica,
    Cluster,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorGuard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_qps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
    #[serde(default)]
    pub budget_scope: MirrorBudgetScope,
    #[serde(default = "default_mirror_guard_body")]
    pub max_body_bytes: usize,
    #[serde(default = "default_mirror_guard_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub new_trace_id: bool,
    #[serde(default)]
    pub allow_self_mirror: bool,
    #[serde(default)]
    pub strip_headers: Vec<String>,
    #[serde(default)]
    pub allow_headers: Vec<String>,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub allowed_path_prefixes: Vec<String>,
    #[serde(skip_serializing, default)]
    pub replace_headers: Vec<(String, String)>,
    /// Platform-locked headers stripped unconditionally even if listed in `allow_headers`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mandatory_strip_headers: Vec<String>,
    /// Query parameter keys redacted (`key=[REDACTED]`) in mirrored URIs before forwarding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redact_query_keys: Vec<String>,
    /// When true, request bodies are omitted completely on mirrored shadow requests.
    #[serde(default)]
    pub omit_body: bool,
    /// RFC 6901 JSON pointers redacted to `"[REDACTED]"` in mirrored JSON request bodies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redact_json_pointers: Vec<String>,
    /// Declared platform data classification header (`X-Rgnix-Mirror-Classification`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_classification: Option<String>,
    /// Platform-allowed destination namespaces for shadow targets (empty = unrestricted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_target_namespaces: Vec<String>,
    /// Platform-allowed destination service patterns (`svc`, `ns/svc`, or prefix `ns/shadow-*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_target_services: Vec<String>,
    /// Whether this guard is also enforced on standard Gateway API `RequestMirror` filters.
    #[serde(default = "default_true")]
    pub enforce_on_gateway_api_mirrors: bool,
}

fn default_mirror_guard_body() -> usize {
    262_144
}
fn default_mirror_guard_timeout() -> u64 {
    5_000
}

impl Default for MirrorGuard {
    fn default() -> Self {
        Self {
            max_qps: None,
            max_concurrency: None,
            budget_scope: MirrorBudgetScope::PerReplica,
            max_body_bytes: default_mirror_guard_body(),
            timeout_ms: default_mirror_guard_timeout(),
            new_trace_id: false,
            allow_self_mirror: false,
            strip_headers: Vec::new(),
            allow_headers: Vec::new(),
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            replace_headers: Vec::new(),
            mandatory_strip_headers: Vec::new(),
            redact_query_keys: Vec::new(),
            omit_body: false,
            redact_json_pointers: Vec::new(),
            data_classification: None,
            allowed_target_namespaces: Vec::new(),
            allowed_target_services: Vec::new(),
            enforce_on_gateway_api_mirrors: true,
        }
    }
}

/// Platform-owned confidentiality and target-boundary policy enforced across all shadow mirror paths
/// (standard Gateway API `RequestMirror`, `RoutePolicy.traffic.mirror(s)`, and RGL `route.mirror`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorPlatformPolicy {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_classification: Option<String>,
    pub allowed_target_namespaces: Vec<String>,
    pub allowed_target_services: Vec<String>,
    pub require_header_allowlist: bool,
    pub default_allow_headers: Vec<String>,
    pub mandatory_strip_headers: Vec<String>,
    pub redact_query_keys: Vec<String>,
    pub omit_body: bool,
    pub redact_json_pointers: Vec<String>,
    pub require_replacement_identity: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_timeout_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub enforce_on_gateway_api_mirrors: bool,
}

impl Default for MirrorPlatformPolicy {
    fn default() -> Self {
        Self {
            data_classification: None,
            allowed_target_namespaces: Vec::new(),
            allowed_target_services: Vec::new(),
            require_header_allowlist: false,
            default_allow_headers: Vec::new(),
            mandatory_strip_headers: Vec::new(),
            redact_query_keys: Vec::new(),
            omit_body: false,
            redact_json_pointers: Vec::new(),
            require_replacement_identity: false,
            max_body_bytes: None,
            max_timeout_ms: None,
            enforce_on_gateway_api_mirrors: true,
        }
    }
}

fn extract_mirror_target_ns_svc(backend_key: &str) -> (Option<&str>, &str) {
    // Handles keys like `gateway:<uid>:<ns>/<svc>:<port>`, `gateway:l4:<uid>:<ns>/<svc>:<port>`,
    // `ingress:<ns>/<svc>:<port>`, `<ns>/<ingress>/<svc>:<port-or-name>`, `<ns>/<svc>:<port>`,
    // `<svc>:<port>`, or bare `<svc>`.
    let tail = backend_key
        .strip_prefix("gateway:")
        .and_then(|rest| {
            let rest = rest.strip_prefix("l4:").unwrap_or(rest);
            rest.split_once(':').map(|(_, r)| r)
        })
        .or_else(|| backend_key.strip_prefix("ingress:"))
        .unwrap_or(backend_key);
    let without_port = tail.rsplit_once(':').map_or(tail, |(lhs, p)| {
        let is_port = !lhs.is_empty()
            && !p.is_empty()
            && p.len() <= 15
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if is_port { lhs } else { tail }
    });
    if let Some((ns, rest)) = without_port.split_once('/') {
        let svc = rest.rsplit_once('/').map_or(rest, |(_, s)| s);
        (Some(ns), svc)
    } else {
        (None, without_port)
    }
}

fn match_service_pattern(pattern: &str, ns: Option<&str>, svc: &str) -> bool {
    let matches_pat = |pat: &str, val: &str| {
        if let Some(prefix) = pat.strip_suffix('*') {
            val.starts_with(prefix)
        } else {
            val == pat
        }
    };
    if let Some((pat_ns, pat_svc)) = pattern.split_once('/') {
        ns.is_some_and(|n| matches_pat(pat_ns, n)) && matches_pat(pat_svc, svc)
    } else {
        matches_pat(pattern, svc)
    }
}

pub fn mirror_target_allowed(
    backend_key: &str,
    allowed_namespaces: &[String],
    allowed_services: &[String],
) -> bool {
    let (ns, svc) = extract_mirror_target_ns_svc(backend_key);
    if !allowed_namespaces.is_empty()
        && !ns.is_some_and(|n| allowed_namespaces.iter().any(|a| a == n))
    {
        return false;
    }
    if !allowed_services.is_empty()
        && !allowed_services
            .iter()
            .any(|pat| match_service_pattern(pat, ns, svc))
    {
        return false;
    }
    true
}

impl MirrorPlatformPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(cls) = &self.data_classification {
            anyhow::ensure!(
                !cls.is_empty()
                    && cls.len() <= 64
                    && cls
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b)),
                "invalid mirror dataClassification {cls:?}"
            );
        }
        anyhow::ensure!(
            self.allowed_target_namespaces.len() <= 64
                && self.allowed_target_services.len() <= 128
                && self.default_allow_headers.len() <= 64
                && self.mandatory_strip_headers.len() <= 64
                && self.redact_query_keys.len() <= 64
                && self.redact_json_pointers.len() <= 64,
            "mirror platform policy list exceeds bounds"
        );
        for ns in &self.allowed_target_namespaces {
            anyhow::ensure!(
                crate::tenancy::namespace_name(ns),
                "invalid mirror allowedTargetNamespace {ns:?}"
            );
        }
        for svc in &self.allowed_target_services {
            anyhow::ensure!(
                !svc.is_empty() && svc.len() <= 128 && !svc.chars().any(char::is_control),
                "invalid mirror allowedTargetService pattern {svc:?}"
            );
        }
        for h in self
            .default_allow_headers
            .iter()
            .chain(&self.mandatory_strip_headers)
        {
            http::header::HeaderName::from_bytes(h.as_bytes())
                .map_err(|e| anyhow::anyhow!("invalid mirror policy header {h:?}: {e}"))?;
        }
        for k in &self.redact_query_keys {
            anyhow::ensure!(
                !k.is_empty() && k.len() <= 128 && !k.chars().any(char::is_control),
                "invalid mirror redactQueryKeys entry {k:?}"
            );
        }
        for ptr in &self.redact_json_pointers {
            anyhow::ensure!(
                ptr.starts_with('/') && ptr.len() <= 256 && !ptr.chars().any(char::is_control),
                "invalid mirror redactJsonPointers entry {ptr:?}"
            );
        }
        if let Some(max_b) = self.max_body_bytes {
            let cap = crate::proxy::mirror::max_mirror_body_bytes();
            anyhow::ensure!(
                max_b <= cap,
                "mirror policy maxBodyBytes exceeds {cap} bytes"
            );
        }
        if let Some(max_t) = self.max_timeout_ms {
            let max_ms = crate::proxy::mirror::MAX_MIRROR_TIMEOUT_MS;
            anyhow::ensure!(
                (1..=max_ms).contains(&max_t),
                "mirror policy maxTimeoutMs must be 1..={max_ms}"
            );
        }
        Ok(())
    }

    pub fn allows_target(&self, backend_key: &str) -> bool {
        mirror_target_allowed(
            backend_key,
            &self.allowed_target_namespaces,
            &self.allowed_target_services,
        )
    }

    /// Merges non-weakenable platform constraints onto an optional route-level `MirrorGuard`.
    pub fn apply_to_guard(&self, guard: Option<MirrorGuard>) -> anyhow::Result<MirrorGuard> {
        let had_guard = guard.is_some();
        let mut g = guard.unwrap_or_default();
        if self.require_replacement_identity && g.replace_headers.is_empty() {
            anyhow::bail!(
                "PolicyLocked: platform mirror policy requires replaceHeaderFromSecret shadow identity"
            );
        }
        if self.require_header_allowlist && g.allow_headers.is_empty() {
            anyhow::ensure!(
                !self.default_allow_headers.is_empty(),
                "PolicyLocked: platform mirror policy requires mirrorGuard.allowHeaders"
            );
            g.allow_headers = self
                .default_allow_headers
                .iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
        }
        let mut mandatory: Vec<String> = self
            .mandatory_strip_headers
            .iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        if mandatory.is_empty()
            && (self.require_header_allowlist || self.data_classification.is_some())
        {
            mandatory = [
                "authorization",
                "cookie",
                "proxy-authorization",
                "x-api-key",
                "x-auth-token",
            ]
            .into_iter()
            .map(String::from)
            .collect();
        }
        for h in mandatory {
            if !g.mandatory_strip_headers.contains(&h) {
                g.mandatory_strip_headers.push(h);
            }
        }
        for k in &self.redact_query_keys {
            let low = k.to_ascii_lowercase();
            if !g.redact_query_keys.contains(&low) {
                g.redact_query_keys.push(low);
            }
        }
        for ptr in &self.redact_json_pointers {
            if !g.redact_json_pointers.contains(ptr) {
                g.redact_json_pointers.push(ptr.clone());
            }
        }
        g.omit_body |= self.omit_body;
        if let Some(max_b) = self.max_body_bytes {
            g.max_body_bytes = g.max_body_bytes.min(max_b);
        }
        if let Some(max_t) = self.max_timeout_ms {
            g.timeout_ms = g.timeout_ms.min(max_t);
        }
        if self.data_classification.is_some() {
            g.data_classification = self.data_classification.clone();
        }
        if !self.allowed_target_namespaces.is_empty() {
            if g.allowed_target_namespaces.is_empty() {
                g.allowed_target_namespaces = self.allowed_target_namespaces.clone();
            } else {
                g.allowed_target_namespaces
                    .retain(|ns| self.allowed_target_namespaces.contains(ns));
                anyhow::ensure!(
                    !g.allowed_target_namespaces.is_empty(),
                    "PolicyLocked: conflicting platform mirror allowedTargetNamespaces leaves no permitted namespaces"
                );
            }
        }
        if !self.allowed_target_services.is_empty() {
            if g.allowed_target_services.is_empty() {
                g.allowed_target_services = self.allowed_target_services.clone();
            } else {
                let mut narrowed = Vec::new();
                for cand in self
                    .allowed_target_services
                    .iter()
                    .chain(&g.allowed_target_services)
                {
                    let (cns, csvc) = extract_mirror_target_ns_svc(cand);
                    let in_self = self
                        .allowed_target_services
                        .iter()
                        .any(|p| match_service_pattern(p, cns, csvc));
                    let in_g = g
                        .allowed_target_services
                        .iter()
                        .any(|p| match_service_pattern(p, cns, csvc));
                    if in_self && in_g && !narrowed.contains(cand) {
                        narrowed.push(cand.clone());
                    }
                }
                anyhow::ensure!(
                    !narrowed.is_empty(),
                    "PolicyLocked: conflicting platform mirror allowedTargetServices leaves no permitted targets"
                );
                g.allowed_target_services = narrowed;
            }
        }
        if !self.enforce_on_gateway_api_mirrors && !had_guard {
            g.enforce_on_gateway_api_mirrors = false;
        }
        Ok(g)
    }
}

/// Redacts sensitive query parameter keys in a mirrored request path+query string.
pub fn redact_mirror_uri(path_and_query: &str, keys: &[String]) -> String {
    if keys.is_empty() {
        return path_and_query.to_owned();
    }
    let Some((path, query)) = path_and_query.split_once('?') else {
        return path_and_query.to_owned();
    };
    let mut out = String::with_capacity(path_and_query.len());
    out.push_str(path);
    out.push('?');
    for (idx, part) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        let (k, has_eq) = match part.split_once('=') {
            Some((k, _)) => (k, true),
            None => (part, false),
        };
        let decoded_key = percent_encoding::percent_decode_str(k)
            .decode_utf8_lossy()
            .to_ascii_lowercase();
        let decoded_twice = percent_encoding::percent_decode_str(&decoded_key)
            .decode_utf8_lossy()
            .to_ascii_lowercase();
        if keys.iter().any(|rk| {
            rk.eq_ignore_ascii_case(&decoded_key) || rk.eq_ignore_ascii_case(&decoded_twice)
        }) {
            out.push_str(k);
            if has_eq {
                out.push_str("=%5BREDACTED%5D");
            }
        } else {
            out.push_str(part);
        }
    }
    out
}

/// Redacts RFC 6901 JSON pointers in a mirrored JSON request body.
/// Returns `None` if `pointers` is non-empty and the body is non-empty invalid JSON (fail-closed).
pub fn redact_mirror_json_body(body: &[u8], pointers: &[String]) -> Option<Vec<u8>> {
    if pointers.is_empty() || body.is_empty() {
        return Some(body.to_vec());
    }
    let mut val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let mut changed = false;
    for ptr in pointers {
        if let Some(slot) = val.pointer_mut(ptr) {
            *slot = serde_json::Value::String("[REDACTED]".into());
            changed = true;
        }
    }
    if changed {
        serde_json::to_vec(&val).ok()
    } else {
        Some(body.to_vec())
    }
}

pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

/// Returns true if a raw URI path contains unnormalized dot-segments or percent-encoded
/// traversal characters (`%2e`, `%2f`, `%5c`, `%00`) that could bypass prefix locks upstream.
pub fn has_suspicious_path_encoding(raw_path: &str) -> bool {
    if raw_path.split('/').any(|seg| seg == "." || seg == "..") || raw_path.contains('\\') {
        return true;
    }
    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = bytes[i + 1].to_ascii_lowercase();
            let h2 = bytes[i + 2].to_ascii_lowercase();
            if matches!(
                (h1, h2),
                (b'2', b'e') | (b'2', b'f') | (b'5', b'c') | (b'0', b'0')
            ) {
                return true;
            }
        }
        i += 1;
    }
    false
}

impl MirrorGuard {
    /// Platform-enforced HTTP method and path-prefix lock for mirroring.
    /// Checks both normalized inbound path and actual outbound URI path (rejecting
    /// rewrite bypasses and encoded path traversal).
    pub fn allows_request(&self, method: &str, inbound_path: &str, outbound_path: &str) -> bool {
        if !self.allowed_methods.is_empty()
            && !self
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        if !self.allowed_path_prefixes.is_empty() {
            if has_suspicious_path_encoding(outbound_path)
                || has_suspicious_path_encoding(inbound_path)
            {
                return false;
            }
            let inbound_ok = self
                .allowed_path_prefixes
                .iter()
                .any(|p| path_matches_prefix(inbound_path, p));
            let outbound_ok = self
                .allowed_path_prefixes
                .iter()
                .any(|p| path_matches_prefix(outbound_path, p));
            if !inbound_ok || !outbound_ok {
                return false;
            }
        }
        true
    }

    /// Divides cluster-scoped QPS and concurrency budgets across ready Gateway replicas.
    pub fn scale_for_replicas(&mut self, ready_replicas: usize) {
        if self.budget_scope != MirrorBudgetScope::Cluster || ready_replicas <= 1 {
            return;
        }
        if let Some(qps) = self.max_qps {
            self.max_qps = Some(qps.div_ceil(ready_replicas as u32).max(1));
        }
        if let Some(conc) = self.max_concurrency {
            self.max_concurrency = Some(conc.div_ceil(ready_replicas).max(1));
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamplingMode {
    #[default]
    Request,
    Cohort,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeMatch {
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json_eq: BTreeMap<String, String>,
}

fn default_bps_10000() -> u32 {
    10_000
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclarativeRule {
    #[serde(default)]
    pub name: String,
    #[serde(default, rename = "match")]
    pub matcher: DeclarativeMatch,
    #[serde(default)]
    pub sampling: SamplingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_header: Option<String>,
    #[serde(default)]
    pub salt: String,
    #[serde(default = "default_bps_10000")]
    pub mirror_bps: u32,
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default = "default_true")]
    pub require_healthy: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeclarativeExperiment {
    pub rules: Vec<DeclarativeRule>,
    pub needs_body: bool,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExperimentValidationError {
    InvalidTimestamp(String),
    TtlExceeded(String),
    CapabilityForbidden(String),
    UnknownBackend(String),
}

impl std::fmt::Display for ExperimentValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTimestamp(m)
            | Self::TtlExceeded(m)
            | Self::CapabilityForbidden(m)
            | Self::UnknownBackend(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ExperimentValidationError {}

impl DeclarativeExperiment {
    pub fn from_params_value(value: &serde_json::Value) -> anyhow::Result<Option<Self>> {
        let Some(raw_rules) = value.get("rules").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let mut rules: Vec<DeclarativeRule> = serde_json::from_value(raw_rules.clone())
            .map_err(|e| anyhow::anyhow!("invalid declarative params.json rules: {e}"))?;
        anyhow::ensure!(
            rules.len() <= 32,
            "declarative params.json allows at most 32 rules"
        );
        let mut needs_body = false;
        for rule in &mut rules {
            anyhow::ensure!(
                rule.name.len() <= 128 && !rule.name.chars().any(char::is_control),
                "invalid declarative rule name {:?}",
                rule.name
            );
            anyhow::ensure!(
                rule.salt.len() <= 128 && !rule.salt.chars().any(char::is_control),
                "invalid declarative rule salt"
            );
            if let Some(reason) = &rule.reason {
                anyhow::ensure!(
                    reason.len() <= 128 && !reason.chars().any(char::is_control),
                    "invalid declarative rule reason {:?}",
                    reason
                );
            }
            anyhow::ensure!(
                rule.mirror_bps <= 10_000,
                "declarative rule {:?} mirror_bps ({}) must be <= 10000",
                rule.name,
                rule.mirror_bps
            );
            anyhow::ensure!(
                rule.mirrors.len() <= 4,
                "declarative rule {:?} allows at most 4 mirrors",
                rule.name
            );
            let mut seen_mirrors = std::collections::BTreeSet::new();
            for m in &rule.mirrors {
                anyhow::ensure!(
                    !m.is_empty() && m.len() <= 256 && !m.chars().any(char::is_control),
                    "invalid mirror target {m:?} in declarative rule"
                );
                anyhow::ensure!(
                    seen_mirrors.insert(m.as_str()),
                    "duplicate mirror target {m:?} in declarative rule {:?}",
                    rule.name
                );
            }
            anyhow::ensure!(
                rule.matcher.methods.len() <= 16,
                "declarative rule {:?} allows at most 16 methods",
                rule.name
            );
            for m in &mut rule.matcher.methods {
                anyhow::ensure!(
                    !m.is_empty() && m.len() <= 16 && m.bytes().all(|b| b.is_ascii_alphabetic()),
                    "invalid HTTP method {m:?} in declarative rule"
                );
                *m = m.to_ascii_uppercase();
            }
            if let Some(prefix) = &rule.matcher.path_prefix {
                anyhow::ensure!(
                    prefix.starts_with('/')
                        && prefix.len() <= 1024
                        && !prefix.chars().any(char::is_control),
                    "invalid path_prefix {prefix:?} in declarative rule"
                );
            }
            anyhow::ensure!(
                rule.matcher.headers.len() <= 16,
                "declarative rule allows at most 16 header matchers"
            );
            let mut normalized_headers = BTreeMap::new();
            for (k, v) in &rule.matcher.headers {
                http::header::HeaderName::from_bytes(k.as_bytes())
                    .map_err(|e| anyhow::anyhow!("invalid match header {k:?}: {e}"))?;
                anyhow::ensure!(
                    v.len() <= 1024 && !v.chars().any(char::is_control),
                    "invalid match header value for {k:?} in declarative rule"
                );
                normalized_headers.insert(k.to_ascii_lowercase(), v.clone());
            }
            rule.matcher.headers = normalized_headers;
            anyhow::ensure!(
                rule.matcher.json_eq.len() <= 16,
                "declarative rule allows at most 16 json_eq matchers"
            );
            for (ptr, val) in &rule.matcher.json_eq {
                anyhow::ensure!(
                    ptr.starts_with('/') && ptr.len() <= 256 && !ptr.chars().any(char::is_control),
                    "invalid JSON pointer {ptr:?} in declarative rule"
                );
                anyhow::ensure!(
                    val.len() <= 1024 && !val.chars().any(char::is_control),
                    "invalid json_eq value for {ptr:?} in declarative rule"
                );
                needs_body = true;
            }
            if let Some(ch) = &mut rule.cohort_header {
                http::header::HeaderName::from_bytes(ch.as_bytes())
                    .map_err(|e| anyhow::anyhow!("invalid cohort_header {ch:?}: {e}"))?;
                *ch = ch.to_ascii_lowercase();
            }
            if rule.sampling == SamplingMode::Cohort {
                anyhow::ensure!(
                    rule.cohort_header.as_deref().is_some_and(|h| !h.is_empty()),
                    "declarative rule with sampling=cohort requires cohort_header"
                );
            }
        }
        use sha2::{Digest, Sha256};
        let canonical = serde_json::to_vec(value)?;
        let digest = format!("{:x}", Sha256::digest(&canonical));
        Ok(Some(Self {
            rules,
            needs_body,
            digest,
        }))
    }

    pub fn validate_against(
        &self,
        caps: &ScriptCapabilities,
        backend_allowed: impl Fn(&str) -> bool,
    ) -> anyhow::Result<()> {
        let cap = caps.max_mirrors_per_request.min(4);
        for rule in &self.rules {
            if !caps.allow_mirror && !rule.mirrors.is_empty() {
                return Err(ExperimentValidationError::CapabilityForbidden(
                    "capability: declarative rule mirrors forbidden by RoutePolicy".into(),
                )
                .into());
            }
            if rule.mirrors.len() > cap {
                return Err(ExperimentValidationError::CapabilityForbidden(format!(
                    "capability: declarative rule {:?} requests {} mirrors, exceeding maxMirrorsPerRequest ({cap})",
                    rule.name,
                    rule.mirrors.len()
                ))
                .into());
            }
            if !caps.allow_proxy && rule.proxy.is_some() {
                return Err(ExperimentValidationError::CapabilityForbidden(format!(
                    "capability: declarative rule {:?} proxy forbidden by RoutePolicy allowProxy=false",
                    rule.name
                ))
                .into());
            }
            if let Some(target) = &rule.proxy
                && !backend_allowed(target)
            {
                return Err(ExperimentValidationError::UnknownBackend(format!(
                    "bad_backend: declarative rule selected undeclared backend {target}"
                ))
                .into());
            }
            for m in &rule.mirrors {
                if !backend_allowed(m) {
                    return Err(ExperimentValidationError::UnknownBackend(format!(
                        "bad_backend: declarative rule selected undeclared mirror backend {m}"
                    ))
                    .into());
                }
            }
        }
        Ok(())
    }

    /// Zero-Wasm native evaluation of declarative experiment rules.
    pub fn evaluate(
        &self,
        req: &crate::script::RequestData,
        is_healthy: impl Fn(&str) -> bool,
        mut sample_roll: impl FnMut() -> u32,
    ) -> crate::script::RequestOutcome {
        let mut outcome = crate::script::RequestOutcome {
            decision: crate::script::Decision::Pass,
            edits: crate::script::Edits::default(),
            logs: Vec::new(),
            dropped_logs: 0,
            trace_attrs: Vec::new(),
            metrics: Vec::new(),
            phase_ctx: None,
            mirrors: Vec::new(),
            fuel_used: 0,
        };
        for rule in &self.rules {
            if !rule.matcher.methods.is_empty()
                && !rule
                    .matcher
                    .methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&req.method))
            {
                continue;
            }
            if let Some(prefix) = &rule.matcher.path_prefix
                && !path_matches_prefix(&req.path, prefix)
            {
                continue;
            }
            if !rule
                .matcher
                .headers
                .iter()
                .all(|(k, v)| req.headers.get(k).is_some_and(|actual| actual == v))
            {
                continue;
            }
            if !rule.matcher.json_eq.is_empty() {
                let Some(body) = req.body.as_ref().filter(|b| b.complete) else {
                    continue;
                };
                let json_ok = rule.matcher.json_eq.iter().all(|(ptr, expected)| {
                    crate::script::json_string_at(&body.bytes, ptr)
                        .is_some_and(|actual| actual == *expected)
                });
                if !json_ok {
                    continue;
                }
            }
            if rule.mirror_bps == 0 {
                continue;
            }
            let hit = if rule.mirror_bps >= 10_000 {
                true
            } else {
                let bucket = match rule.sampling {
                    SamplingMode::Request => sample_roll() % 10_000,
                    SamplingMode::Cohort => {
                        let key = rule
                            .cohort_header
                            .as_deref()
                            .and_then(|h| req.headers.get(h))
                            .unwrap_or("anon");
                        crate::script::cohort_bucket_u32(key, &rule.salt, 10_000)
                    }
                };
                bucket < rule.mirror_bps
            };
            if !hit {
                continue;
            }
            for m in &rule.mirrors {
                if (!rule.require_healthy || is_healthy(m)) && !outcome.mirrors.contains(m) {
                    outcome.mirrors.push(m.clone());
                }
            }
            if let Some(target) = &rule.proxy
                && (!rule.require_healthy || is_healthy(target))
            {
                outcome.decision = crate::script::Decision::Proxy(target.clone());
            }
            let reason = rule
                .reason
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!rule.name.is_empty()).then_some(rule.name.as_str()));
            if let Some(reason) = reason {
                outcome
                    .trace_attrs
                    .push(("rgnix.plugin.reason".to_owned(), reason.to_owned()));
            }
            break;
        }
        outcome
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExperimentPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experiment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_task_id: Option<String>,
    #[serde(default)]
    pub force_trace_sample: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_experiment_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warmup_until_unix: Option<i64>,
    #[serde(default)]
    pub experiments_disabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror_guard: Option<MirrorGuard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declarative: Option<Arc<DeclarativeExperiment>>,
}

impl ExperimentPolicy {
    pub fn is_expired_now(&self) -> bool {
        self.expires_at_unix.is_some_and(|exp| unix_now() >= exp)
    }

    pub fn is_warming_up_now(&self) -> bool {
        self.warmup_until_unix
            .is_some_and(|warmup| unix_now() < warmup)
    }

    pub fn validate_expires_at(exp_str: &str, max_ttl_secs: Option<u64>) -> anyhow::Result<i64> {
        let exp_unix = parse_rfc3339_unix(exp_str)
            .map_err(|e| ExperimentValidationError::InvalidTimestamp(e.to_string()))?;
        if let Some(max_ttl) = max_ttl_secs
            && exp_unix > unix_now().saturating_add(max_ttl as i64).saturating_add(60)
        {
            return Err(ExperimentValidationError::TtlExceeded(format!(
                "expires_at ({exp_str}) exceeds RoutePolicy maxExperimentTtl ({max_ttl}s)"
            ))
            .into());
        }
        Ok(exp_unix)
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn parse_rfc3339_unix(value: &str) -> anyhow::Result<i64> {
    let dt = chrono::DateTime::parse_from_rfc3339(value)
        .map_err(|e| anyhow::anyhow!("invalid RFC3339 timestamp {value:?}: {e}"))?;
    Ok(dt.timestamp())
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AddedHeader {
    pub name: String,
    pub value: String,
    pub always: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Settings {
    pub gateway: Option<crate::gateway::Policy>,
    pub root: PathBuf,
    pub index: Vec<String>,
    pub mime: BTreeMap<String, String>,
    pub default_type: String,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<AddedHeader>,
    pub max_body: u64,
    pub body_policy: crate::body::BodyPolicy,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub client_header_timeout: Duration,
    pub client_body_timeout: Duration,
    #[serde(skip_serializing_if = "Duration::is_zero")]
    pub client_body_total_timeout: Duration,
    pub send_timeout: Duration,
    pub connect_tunnel: bool,
    pub http3: bool,
    pub keepalive: Duration,
    pub access_log: Option<PathBuf>,
    pub log_policy: crate::logging::access::Policy,
    pub identity: crate::identity::IdentityPolicy,
    pub traffic: crate::traffic::Policy,
    pub upstream: crate::upstream::Transport,
    pub proxy_request: crate::upstream::RequestPolicy,
    pub compression: crate::compression::Compression,
    pub proxy: crate::cache::Policy,
    pub alias: Option<PathBuf>,
    pub try_files: Vec<String>,
    pub security: crate::security::Security,
    pub https_redirect_port: Option<u16>,
    pub rewrites: Vec<RewriteRule>,
    pub script_policy: ScriptPolicy,
    pub experiment: ExperimentPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<crate::cors::CorsPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_compiled_defense"
    )]
    pub defense: Option<Arc<crate::defense::CompiledDefense>>,
}

fn serialize_compiled_defense<S: serde::Serializer>(
    defense: &Option<Arc<crate::defense::CompiledDefense>>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::Serialize;
    match defense {
        Some(d) => {
            (&d.digest, &d.honeypot_backend_key, &d.forensic_mirror_key).serialize(serializer)
        }
        None => serializer.serialize_none(),
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            gateway: None,
            root: PathBuf::from("html"),
            index: vec!["index.html".into()],
            mime: BTreeMap::from([
                ("html".into(), "text/html".into()),
                ("css".into(), "text/css".into()),
                ("js".into(), "application/javascript".into()),
            ]),
            default_type: "application/octet-stream".into(),
            request_headers: vec![],
            response_headers: vec![],
            max_body: 1024 * 1024,
            body_policy: crate::body::BodyPolicy::default(),
            connect_timeout: Duration::from_secs(60),
            read_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            client_header_timeout: Duration::from_secs(60),
            client_body_timeout: Duration::from_secs(60),
            client_body_total_timeout: Duration::ZERO,
            send_timeout: Duration::from_secs(60),
            connect_tunnel: false,
            http3: false,
            keepalive: Duration::from_secs(75),
            access_log: Some(PathBuf::from("/dev/stdout")),
            log_policy: Default::default(),
            identity: Default::default(),
            traffic: Default::default(),
            upstream: Default::default(),
            // Resource-generated routes retain streaming until upload/retry
            // policies are exposed there. NGINX file loading sets its own defaults.
            proxy_request: crate::upstream::RequestPolicy {
                buffering: false,
                next: Default::default(),
                ..Default::default()
            },
            compression: Default::default(),
            proxy: Default::default(),
            alias: None,
            try_files: vec![],
            security: Default::default(),
            https_redirect_port: None,
            rewrites: vec![],
            script_policy: Default::default(),
            experiment: Default::default(),
            cors: None,
            defense: None,
        }
    }
}

#[derive(Clone)]
pub struct Route {
    pub id: String,
    pub(crate) metrics: std::sync::OnceLock<crate::telemetry::RouteMetrics>,
    /// Kubernetes namespace owning this route (set even when `--tenant-policy-file` is off).
    pub namespace: Option<String>,
    pub tenant: Option<Arc<crate::tenancy::Tenant>>,
    pub rollout: Option<Arc<crate::rollout::State>>,
    pub matcher: PathMatch,
    pub action: Action,
    pub settings: Settings,
    pub script: Option<Arc<CompiledScript>>,
    pub plugin_config: Option<Arc<crate::script::PluginConfig>>,
    pub allowed_backends: BTreeMap<String, String>,
}

impl Route {
    pub(crate) fn experiment_id(&self) -> Option<&str> {
        self.plugin_config
            .as_ref()
            .and_then(|c| c.lookup("experiment_id"))
            .or(self.settings.experiment.experiment_id.as_deref())
            .or_else(|| self.rollout.as_ref()?.policy.experiment_id.as_deref())
    }

    pub(crate) fn is_canary_backend(&self, selected: &str) -> bool {
        self.rollout
            .as_ref()
            .and_then(|r| r.fallback_backend())
            .or_else(|| {
                self.settings
                    .gateway
                    .as_ref()?
                    .backends
                    .iter()
                    .filter_map(|(b, w)| b.as_deref().map(|k| (k, *w)))
                    .max_by_key(|(_, w)| *w)
                    .map(|(k, _)| k)
            })
            .is_some_and(|b| !b.is_empty() && b != selected)
    }

    pub(crate) fn experiment_bypassed(&self) -> bool {
        if self.settings.experiment.experiments_disabled
            || self.settings.experiment.is_expired_now()
            || self
                .rollout
                .as_ref()
                .is_some_and(|r| r.is_expired() || r.rolled_back())
        {
            return true;
        }
        self.plugin_config.as_ref().is_some_and(|c| {
            c.lookup("enabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("false"))
        })
    }
}

#[cfg(test)]
impl Route {
    pub(crate) fn for_test(id: &str, matcher: PathMatch) -> Self {
        Self {
            metrics: Default::default(),
            id: id.into(),
            namespace: None,
            tenant: None,
            rollout: None,
            matcher,
            action: Action::Unavailable,
            settings: Settings::default(),
            script: None,
            plugin_config: None,
            allowed_backends: BTreeMap::new(),
        }
    }
}

#[derive(Clone)]
pub struct VirtualHost {
    pub listener: SocketAddr,
    pub names: Vec<String>,
    pub default: bool,
    pub ingress: bool,
    pub routes: Vec<Arc<Route>>,
    pub rewrites: Vec<RewriteRule>,
}

pub struct Certificate {
    pub leaf: openssl::x509::X509,
    pub chain: Vec<openssl::x509::X509>,
    pub key: openssl::pkey::PKey<openssl::pkey::Private>,
    pub(crate) not_before_unix: Option<i64>,
    pub(crate) not_after_unix: Option<i64>,
}

#[derive(Clone)]
pub struct TlsHost {
    pub listener: SocketAddr,
    pub name: String,
    pub ingress: bool,
    pub default: bool,
    // An unavailable certificate retains the SNI claim and prevents wildcard/default fallback.
    pub certificate: Option<Arc<Certificate>>,
    pub client_auth: crate::security::mtls::Policy,
}

#[derive(Clone)]
pub struct RuntimeSnapshot {
    pub(crate) hyper: Option<Arc<crate::proxy::hyper::Prepared>>,
    pub gateway: Option<crate::gateway::Routing>,
    pub version: u64,
    pub source_bundle: Option<Arc<crate::config::bundle::Bundle>>,
    pub ready: bool,
    pub content_hash: String,
    routing: crate::routing::Index,
    tls_index: crate::certificates::TlsIndex,
    pub listeners: Vec<Listener>,
    /// Optional explicit `(tls, external_port) -> bind_address` mapping for multi-port
    /// Gateway deployments (`--gateway-extra-ports`). Empty when using default 2-port mode.
    pub gateway_ports: BTreeMap<(bool, u16), SocketAddr>,
    /// Explicit `(L4Mode, external_port) -> bind_address` mapping for `TLSRoute`/`TCPRoute`
    /// listeners (`--gateway-extra-ports tls:... / tcp:...`).
    pub l4_ports: BTreeMap<(crate::proxy::l4::L4Mode, u16), SocketAddr>,
    /// Compiled L4 routing tables (`TLSRoute` SNI passthrough and `TCPRoute`).
    pub l4: crate::proxy::l4::L4Routing,
    pub hosts: Vec<VirtualHost>,
    pub backends: BTreeMap<String, Arc<Backend>>,
    pub certificates: Vec<TlsHost>,
    pub error_log: Option<Arc<crate::logging::ErrorOutput>>,
    pub log_rotation: crate::logging::Rotation,
    pub default_access_log: Option<PathBuf>,
    pub watched_defense_files: std::collections::BTreeSet<PathBuf>,
    pub(crate) defense_watch_baseline: BTreeMap<PathBuf, [u8; 32]>,
    pub acme: Option<crate::acme::AcmeConfig>,
    pub(crate) acme_state: Option<Arc<crate::acme::AcmeState>>,
}

impl RuntimeSnapshot {
    pub(crate) fn defense_file_digests(&self) -> BTreeMap<PathBuf, [u8; 32]> {
        self.watched_defense_files
            .iter()
            .filter_map(|path| {
                let bytes = crate::defense::cli::read_policy_bytes(path).ok()?;
                Some((path.clone(), Sha256::digest(bytes).into()))
            })
            .collect()
    }

    pub(crate) fn header_timeout(&self, listener: SocketAddr) -> Duration {
        self.hosts
            .iter()
            .find(|h| h.listener == listener && h.default)
            .or_else(|| self.hosts.iter().find(|h| h.listener == listener))
            .and_then(|h| h.routes.first())
            .map_or(Duration::from_secs(60), |r| {
                r.settings.client_header_timeout
            })
    }
    pub fn empty(listeners: Vec<Listener>) -> Self {
        Self {
            hyper: None,
            gateway: None,
            version: 0,
            source_bundle: None,
            ready: true,
            content_hash: String::new(),
            routing: crate::routing::Index::default(),
            tls_index: crate::certificates::TlsIndex::default(),
            listeners,
            gateway_ports: BTreeMap::new(),
            l4_ports: BTreeMap::new(),
            l4: crate::proxy::l4::L4Routing::default(),
            hosts: vec![],
            backends: BTreeMap::new(),
            certificates: vec![],
            error_log: None,
            log_rotation: crate::logging::Rotation::default(),
            default_access_log: Some("/dev/stdout".into()),
            watched_defense_files: std::collections::BTreeSet::new(),
            defense_watch_baseline: BTreeMap::new(),
            acme: None,
            acme_state: None,
        }
    }
    pub fn fingerprint(&self) -> Result<String> {
        sha256_json_stream(|out| {
            if let Some(bundle) = &self.source_bundle {
                serde_json::to_writer(&mut *out, bundle)?;
                return Ok(());
            }
            // Stream canonical fields directly into Sha256 without materializing a DOM tree.
            // Memoize the previous route's serialized Settings JSON when all serialized fields
            // match, preserving bit-for-bit identical SHA-256 across multi-route configs.
            use std::io::Write;
            serde_json::to_writer(&mut *out, &self.gateway)?;
            serde_json::to_writer(&mut *out, &self.listeners)?;
            let mut last_settings: Option<&Settings> = None;
            let mut last_settings_json: Vec<u8> = Vec::new();
            for h in &self.hosts {
                serde_json::to_writer(
                    &mut *out,
                    &(h.listener, &h.names, h.default, h.ingress, &h.rewrites),
                )?;
                for r in &h.routes {
                    let reuse = last_settings
                        .is_some_and(|prev| same_settings_fingerprint(prev, &r.settings));
                    if !reuse {
                        last_settings_json.clear();
                        serde_json::to_writer(&mut last_settings_json, &r.settings)?;
                        last_settings = Some(&r.settings);
                    }
                    out.write_all(b"[")?;
                    serde_json::to_writer(&mut *out, &r.id)?;
                    out.write_all(b",")?;
                    serde_json::to_writer(&mut *out, &r.matcher)?;
                    out.write_all(b",")?;
                    serde_json::to_writer(&mut *out, &r.action)?;
                    out.write_all(b",")?;
                    out.write_all(&last_settings_json)?;
                    out.write_all(b",")?;
                    serde_json::to_writer(&mut *out, &r.script.as_ref().map(|s| &s.digest))?;
                    out.write_all(b",")?;
                    serde_json::to_writer(&mut *out, &r.plugin_config.as_ref().map(|c| &c.digest))?;
                    out.write_all(b",")?;
                    serde_json::to_writer(&mut *out, &r.allowed_backends)?;
                    out.write_all(b",")?;
                    serde_json::to_writer(
                        &mut *out,
                        &r.rollout.as_ref().map(|rollout| &rollout.policy),
                    )?;
                    out.write_all(b",")?;
                    serde_json::to_writer(
                        &mut *out,
                        &r.tenant.as_ref().map(|tenant| tenant.quota.load_full()),
                    )?;
                    out.write_all(b"]")?;
                }
            }
            for (name, b) in &self.backends {
                serde_json::to_writer(
                    &mut *out,
                    &(
                        name,
                        &b.endpoints,
                        b.tls,
                        &b.hostname,
                        &b.host_header,
                        &b.options,
                        &b.origins,
                        &b.ca_pem,
                        &b.profile,
                    ),
                )?;
            }
            for c in &self.certificates {
                let digest = if let Some(cert) = &c.certificate {
                    let mut certificate = Sha256::new();
                    certificate.update(cert.leaf.to_der()?);
                    for intermediate in &cert.chain {
                        certificate.update(intermediate.to_der()?);
                    }
                    Some(format!("{:x}", certificate.finalize()))
                } else {
                    None
                };
                serde_json::to_writer(
                    &mut *out,
                    &(
                        c.listener,
                        &c.name,
                        c.ingress,
                        c.default,
                        digest,
                        &c.client_auth,
                    ),
                )?;
            }
            serde_json::to_writer(&mut *out, &(&self.log_rotation, &self.default_access_log))?;
            if !self.l4.listeners.is_empty() {
                serde_json::to_writer(&mut *out, &self.l4)?;
            }
            Ok(())
        })
    }
    pub fn reindex(&mut self) {
        self.routing = crate::routing::Index::build(&self.hosts);
        self.tls_index = crate::certificates::TlsIndex::build(&self.certificates);
        if let Some(gateway) = &mut self.gateway {
            gateway.reindex();
        }
        if !self.l4.listeners.is_empty() {
            self.l4.reindex();
        }
    }
    pub fn route(&self, listener: SocketAddr, host: &str, path: &str) -> Option<Arc<Route>> {
        if let Some(gateway) = &self.gateway {
            return gateway.route(
                listener,
                &crate::script::RequestData {
                    host: host.into(),
                    path: path.into(),
                    method: "GET".into(),
                    ..Default::default()
                },
            );
        }
        self.route_position(listener, host, path)
            .map(|(h, r)| self.hosts[h].routes[r].clone())
    }
    pub(crate) fn route_position(
        &self,
        listener: SocketAddr,
        host: &str,
        path: &str,
    ) -> Option<(usize, usize)> {
        self.routing.route(&self.hosts, listener, host, path)
    }
    pub(crate) fn host_index(&self, listener: SocketAddr, host: &str) -> Option<usize> {
        self.routing.host_index(&self.hosts, listener, host)
    }
    pub fn route_request(
        &self,
        listener: SocketAddr,
        request: &crate::script::RequestData,
    ) -> Option<Arc<Route>> {
        if let Some(gateway) = &self.gateway {
            gateway.route(listener, request)
        } else {
            self.route(listener, &request.host, &request.path)
        }
    }
    pub fn resolve_with_rewrites(
        &self,
        listener: SocketAddr,
        request: &mut crate::script::RequestData,
        edits: &mut crate::script::Edits,
    ) -> Result<ResolvedRoute> {
        if let Some(gateway) = &self.gateway {
            return Ok(match gateway.route(listener, request) {
                Some(route) => ResolvedRoute::Matched(route),
                None => ResolvedRoute::NotFound,
            });
        }
        let Some(host_idx) = self.host_index(listener, &request.host) else {
            return Ok(ResolvedRoute::NotFound);
        };
        if !self.hosts[host_idx].rewrites.is_empty() {
            match apply_rewrites(
                &self.hosts[host_idx].rewrites,
                &request.path,
                &request.query,
            )? {
                RewriteOutcome::None => {}
                RewriteOutcome::Redirect { status, location } => {
                    return Ok(ResolvedRoute::Redirect {
                        status,
                        location,
                        route: self.hosts[host_idx].routes.first().cloned(),
                    });
                }
                RewriteOutcome::Continue { path, query, .. } => {
                    request.path = path.clone();
                    edits.path = Some(path);
                    if let Some(q) = query {
                        request.query = q.clone();
                        edits.query = Some(q);
                    }
                }
            }
        }
        for hop in 0..=4 {
            let Some((h, r)) =
                self.routing
                    .route_for_host(&self.hosts, listener, host_idx, &request.path)
            else {
                return Ok(ResolvedRoute::NotFound);
            };
            let route = self.hosts[h].routes[r].clone();
            if route.settings.rewrites.is_empty() {
                return Ok(ResolvedRoute::Matched(route));
            }
            match apply_rewrites(&route.settings.rewrites, &request.path, &request.query)? {
                RewriteOutcome::None => return Ok(ResolvedRoute::Matched(route)),
                RewriteOutcome::Redirect { status, location } => {
                    return Ok(ResolvedRoute::Redirect {
                        status,
                        location,
                        route: Some(route),
                    });
                }
                RewriteOutcome::Continue { path, query, last } => {
                    request.path = path.clone();
                    edits.path = Some(path);
                    if let Some(q) = query {
                        request.query = q.clone();
                        edits.query = Some(q);
                    }
                    if !last {
                        return Ok(ResolvedRoute::Matched(route));
                    }
                    anyhow::ensure!(hop < 4, "rewrite loop exceeded 4 internal hops");
                }
            }
        }
        anyhow::bail!("rewrite loop exceeded 4 internal hops")
    }
    pub fn hostless_server_name(&self, listener: SocketAddr) -> Option<&str> {
        self.routing.hostless_server_name(&self.hosts, listener)
    }
    pub fn certificate(&self, listener: SocketAddr, host: &str) -> Option<Arc<Certificate>> {
        self.tls_host(listener, host)
            .and_then(|c| c.certificate.clone())
    }
    pub(crate) fn tls_names(
        &self,
        listener: SocketAddr,
    ) -> Option<&Arc<crate::certificates::TlsHosts>> {
        self.tls_index.listener(listener)
    }
    pub(crate) fn indexed_tls_host(&self, listener: SocketAddr, host: &str) -> Option<&TlsHost> {
        self.tls_names(listener)?.select(host).map(|(_, host)| host)
    }
    pub fn tls_host(&self, listener: SocketAddr, host: &str) -> Option<&TlsHost> {
        if self.tls_index.matches_len(self.certificates.len()) {
            return self.indexed_tls_host(listener, host);
        }
        self.linear_tls_host(listener, host)
    }

    fn linear_tls_host(&self, listener: SocketAddr, host: &str) -> Option<&TlsHost> {
        let host = crate::certificates::normalize_sni(host);
        self.certificates
            .iter()
            .rev()
            .filter(|c| c.listener == listener)
            .filter_map(|c| {
                crate::certificates::tls_rank(&c.name, &host, c.ingress)
                    .or(if c.default { Some(0) } else { None })
                    .map(|rank| (rank, c))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, c)| c)
    }
}

#[derive(Debug)]
pub(crate) struct HashWriter(pub Sha256);

impl std::io::Write for HashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Sound sufficient condition guaranteeing identical `serde_json` output for `Settings`.
/// Uses exhaustive destructuring so adding any field to `Settings` requires updating this check.
fn same_settings_fingerprint(a: &Settings, b: &Settings) -> bool {
    let Settings {
        gateway,
        root,
        index,
        mime,
        default_type,
        request_headers,
        response_headers,
        max_body,
        body_policy,
        connect_timeout,
        read_timeout,
        write_timeout,
        client_header_timeout,
        client_body_timeout,
        client_body_total_timeout,
        send_timeout,
        connect_tunnel,
        http3,
        keepalive,
        access_log,
        log_policy,
        identity,
        traffic,
        upstream,
        proxy_request,
        compression,
        proxy,
        alias,
        try_files,
        security,
        https_redirect_port,
        rewrites,
        script_policy,
        experiment,
        cors,
        defense,
    } = a;
    gateway.is_none()
        && b.gateway.is_none()
        && *cors == b.cors
        && *max_body == b.max_body
        && *connect_timeout == b.connect_timeout
        && *read_timeout == b.read_timeout
        && *write_timeout == b.write_timeout
        && *client_header_timeout == b.client_header_timeout
        && *client_body_timeout == b.client_body_timeout
        && *client_body_total_timeout == b.client_body_total_timeout
        && *send_timeout == b.send_timeout
        && *connect_tunnel == b.connect_tunnel
        && *http3 == b.http3
        && *keepalive == b.keepalive
        && *https_redirect_port == b.https_redirect_port
        && *body_policy == b.body_policy
        && *root == b.root
        && *index == b.index
        && *mime == b.mime
        && *default_type == b.default_type
        && *request_headers == b.request_headers
        && *response_headers == b.response_headers
        && *access_log == b.access_log
        && *alias == b.alias
        && *try_files == b.try_files
        && *rewrites == b.rewrites
        && *script_policy == b.script_policy
        && *experiment == b.experiment
        && *identity == b.identity
        && *traffic == b.traffic
        && *compression == b.compression
        && log_policy.json == b.log_policy.json
        && log_policy.query == b.log_policy.query
        && log_policy.client == b.log_policy.client
        && log_policy.referer == b.log_policy.referer
        && log_policy.redact == b.log_policy.redact
        && log_policy.fields == b.log_policy.fields
        && upstream.protocol == b.upstream.protocol
        && upstream.server_name == b.upstream.server_name
        && upstream.ca_pem == b.upstream.ca_pem
        && upstream.identity_digest == b.upstream.identity_digest
        && upstream.tls_policy == b.upstream.tls_policy
        && upstream.subject_alt_names == b.upstream.subject_alt_names
        && proxy_request.configured == b.proxy_request.configured
        && proxy_request.buffering == b.proxy_request.buffering
        && proxy_request.buffer_size == b.proxy_request.buffer_size
        && proxy_request.temp_path == b.proxy_request.temp_path
        && proxy_request.next == b.proxy_request.next
        && proxy_request.tries == b.proxy_request.tries
        && proxy_request.timeout == b.proxy_request.timeout
        && proxy_request.backoff == b.proxy_request.backoff
        && proxy.configured == b.proxy.configured
        && proxy.buffering == b.proxy.buffering
        && proxy.buffers == b.proxy.buffers
        && proxy.buffer_size == b.proxy.buffer_size
        && proxy.max_temp_file_size == b.proxy.max_temp_file_size
        && proxy.temp_path == b.proxy.temp_path
        && proxy.cache == b.proxy.cache
        && proxy.zone.is_none()
        && b.proxy.zone.is_none()
        && proxy.key == b.proxy.key
        && proxy.valid == b.proxy.valid
        && proxy.bypass == b.proxy.bypass
        && proxy.no_cache == b.proxy.no_cache
        && proxy.lock == b.proxy.lock
        && proxy.lock_timeout == b.proxy.lock_timeout
        && proxy.stale == b.proxy.stale
        && match (&security.jwt, &b.security.jwt) {
            (None, None) => true,
            (Some(x), Some(y)) => Arc::ptr_eq(x, y),
            _ => false,
        }
        && security.external.is_none()
        && b.security.external.is_none()
        && security.mtls.mode == b.security.mtls.mode
        && security.mtls.ca_pem == b.security.mtls.ca_pem
        && match (defense, &b.defense) {
            (None, None) => true,
            (Some(x), Some(y)) => Arc::ptr_eq(x, y),
            _ => false,
        }
}

pub(crate) fn sha256_json_stream(
    f: impl FnOnce(&mut std::io::BufWriter<HashWriter>) -> Result<()>,
) -> Result<String> {
    use std::io::Write;
    let mut out = std::io::BufWriter::with_capacity(32 * 1024, HashWriter(Sha256::new()));
    f(&mut out)?;
    out.flush()?;
    Ok(format!("{:x}", out.into_inner()?.0.finalize()))
}

pub(crate) fn host_rank(pattern: &str, host: &str, ingress: bool) -> Option<usize> {
    if pattern == host {
        return Some(usize::MAX);
    }
    if pattern.is_empty() && ingress {
        return Some(0);
    }
    let suffix = pattern.strip_prefix("*.")?;
    let prefix = host.strip_suffix(suffix)?.strip_suffix('.')?;
    if prefix.is_empty() || (ingress && prefix.contains('.')) {
        return None;
    }
    Some(suffix.len() + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prefix_and_wildcard_boundaries_are_source_specific() {
        assert!(PathMatch::NginxPrefix("/api".into()).matches("/apix"));
        assert!(!PathMatch::IngressPrefix("/api".into()).matches("/apix"));
        assert!(PathMatch::IngressPrefix("/api/".into()).matches("/api/v1"));
        assert!(host_rank("*.example.org", "a.b.example.org", false).is_some());
        assert!(host_rank("*.example.org", "a.b.example.org", true).is_none());
    }

    #[test]
    fn external_redirect_preserves_query_on_empty_capture_and_encodes_synthetic_schemes() {
        let keep_rule = RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile("^/go/(.*)$", false).unwrap(),
            replacement: "https://example.com/?$1".into(),
            flag: RewriteFlag::Redirect,
        };
        assert_eq!(
            apply_rewrites(std::slice::from_ref(&keep_rule), "/go/", "keep=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 302,
                location: "https://example.com/?keep=1".into(),
            }
        );
        assert_eq!(
            apply_rewrites(std::slice::from_ref(&keep_rule), "/go/", "").unwrap(),
            RewriteOutcome::Redirect {
                status: 302,
                location: "https://example.com/".into(),
            }
        );
        assert_eq!(
            apply_rewrites(std::slice::from_ref(&keep_rule), "/go/foo", "keep=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 302,
                location: "https://example.com/?foo&keep=1".into(),
            }
        );

        let drop_rule = RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile("^/go/(.*)$", false).unwrap(),
            replacement: "https://example.com/?$1?".into(),
            flag: RewriteFlag::Permanent,
        };
        assert_eq!(
            apply_rewrites(std::slice::from_ref(&drop_rule), "/go/", "keep=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 301,
                location: "https://example.com/".into(),
            }
        );
        assert_eq!(
            apply_rewrites(std::slice::from_ref(&drop_rule), "/go/foo", "keep=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 301,
                location: "https://example.com/?foo".into(),
            }
        );

        // Synthetic non-scheme rule matching a decoded `https://` capture must percent-encode
        // `?`/`#` rather than leaking raw characters or dropping original query via trailing `?`.
        let synthetic_rule = RewriteRule {
            regex: crate::regex_util::BoundedRegex::compile("^/(.*)$", false).unwrap(),
            replacement: "$1".into(),
            flag: RewriteFlag::Redirect,
        };
        assert_eq!(
            apply_rewrites(&[synthetic_rule], "/https://example.com/a?x=1#f?", "keep=1").unwrap(),
            RewriteOutcome::Redirect {
                status: 302,
                location: "https://example.com/a%3Fx=1%23f%3F?keep=1".into(),
            }
        );
    }
    #[test]
    fn indexed_tls_selection_preserves_listener_and_claim_precedence() {
        let main = "127.0.0.1:443".parse().unwrap();
        let other = "127.0.0.1:8443".parse().unwrap();
        let mut snapshot = RuntimeSnapshot::empty(vec![]);
        let claims = [
            (other, "exact.example.org", false, true),
            (main, "*.example.org", true, false),
            (main, "*.example.org", false, false),
            (main, "*.nested.example.org", false, false),
            (main, "exact.example.org", false, false),
            (main, "exact.example.org", false, true),
            (main, "fallback.example.net", false, true),
            (main, "", true, false),
            (main, "upper.EXAMPLE.ORG", false, false),
        ];
        for (position, (listener, name, ingress, default)) in claims.into_iter().enumerate() {
            snapshot.certificates.push(TlsHost {
                listener,
                name: name.into(),
                ingress,
                default,
                certificate: None,
                client_auth: crate::security::mtls::Policy {
                    ca_pem: Some(position.to_string()),
                    ..Default::default()
                },
            });
        }
        snapshot.reindex();
        for address in [main, other, "127.0.0.1:9443".parse().unwrap()] {
            for name in [
                "",
                "EXACT.example.org",
                "a.example.org",
                "b.a.example.org",
                "a.nested.example.org",
                "b.a.nested.example.org",
                "unconfigured.example.net",
                "upper.EXAMPLE.ORG",
                "*.example.org",
                "exact.example.org.",
                ".example.org",
                "..example.org",
            ] {
                let expected = snapshot.linear_tls_host(address, name);
                let indexed = snapshot.indexed_tls_host(address, name);
                assert_eq!(
                    indexed.map(|host| &host.client_auth.ca_pem),
                    expected.map(|host| &host.client_auth.ca_pem),
                    "{address} {name}"
                );
            }
        }
    }

    #[test]
    fn fingerprint_memoization_matches_uncached_tuple_serialization() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut snap = RuntimeSnapshot::empty(vec![Listener::for_test("127.0.0.1:8080", false)]);
        let r0 = Route::for_test("r0", PathMatch::NginxPrefix("/a".into()));
        let r1 = Route::for_test("r1", PathMatch::NginxPrefix("/b".into()));
        let mut r2 = Route::for_test("r2", PathMatch::Exact("/c".into()));
        r2.settings.max_body = 42;
        let mut r3 = Route::for_test("r3", PathMatch::Exact("/d".into()));
        r3.settings.max_body = 42;
        snap.hosts.push(VirtualHost {
            listener: addr,
            names: vec!["bench.test".into()],
            default: true,
            ingress: false,
            routes: vec![Arc::new(r0), Arc::new(r1), Arc::new(r2), Arc::new(r3)],
            rewrites: vec![],
        });
        let got = snap.fingerprint().unwrap();
        let want = sha256_json_stream(|out| {
            serde_json::to_writer(&mut *out, &snap.gateway)?;
            serde_json::to_writer(&mut *out, &snap.listeners)?;
            for h in &snap.hosts {
                serde_json::to_writer(
                    &mut *out,
                    &(h.listener, &h.names, h.default, h.ingress, &h.rewrites),
                )?;
                for r in &h.routes {
                    serde_json::to_writer(
                        &mut *out,
                        &(
                            &r.id,
                            &r.matcher,
                            &r.action,
                            &r.settings,
                            r.script.as_ref().map(|s| &s.digest),
                            r.plugin_config.as_ref().map(|c| &c.digest),
                            &r.allowed_backends,
                            r.rollout.as_ref().map(|rollout| &rollout.policy),
                            r.tenant.as_ref().map(|tenant| tenant.quota.load_full()),
                        ),
                    )?;
                }
            }
            serde_json::to_writer(&mut *out, &(&snap.log_rotation, &snap.default_access_log))?;
            Ok(())
        })
        .unwrap();
        assert_eq!(
            got, want,
            "memoized Settings fingerprint must be bit-for-bit identical to uncached tuple JSON"
        );
    }

    #[test]
    fn extract_mirror_target_handles_ingress_three_segment_and_named_ports() {
        let allowed_ns = vec!["app".to_owned()];
        let allowed_svcs = vec!["app/shadow-*".to_owned()];
        for key in [
            "app/my-ingress/shadow-api:http",
            "app/my-ingress/shadow-api:8080",
            "gateway:uid-1:app/shadow-api:8080",
            "gateway:l4:uid-1:app/shadow-api:8443",
            "app/shadow-api:grpc-web",
        ] {
            assert!(
                mirror_target_allowed(key, &allowed_ns, &allowed_svcs),
                "expected {key:?} to match allowed namespace & service pattern"
            );
        }
        for denied in [
            "app/my-ingress/prod-api:http",
            "other/my-ingress/shadow-api:http",
            "gateway:uid-1:other/shadow-api:8080",
        ] {
            assert!(
                !mirror_target_allowed(denied, &allowed_ns, &allowed_svcs),
                "expected {denied:?} to be denied"
            );
        }
    }
}
