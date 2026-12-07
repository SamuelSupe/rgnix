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
    GatewayRegex(crate::regex_util::BoundedRegex),
    IngressDefault,
}

impl PathMatch {
    pub fn path(&self) -> &str {
        match self {
            Self::Exact(p)
            | Self::NginxPrefixPriority(p)
            | Self::NginxPrefix(p)
            | Self::IngressPrefix(p) => p,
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
            Self::IngressDefault => true,
        }
    }
    pub fn rank(&self) -> (usize, bool) {
        match self {
            Self::IngressDefault => (0, false),
            Self::NginxRegex(re) | Self::GatewayRegex(re) => (re.pattern().len(), false),
            _ => (self.path().len(), matches!(self, Self::Exact(_))),
        }
    }
    /// Gateway API v1.6.1 match precedence tier: Exact (3) > PathPrefix (2) > RegularExpression (1) > Default (0).
    pub fn gateway_tier(&self) -> u8 {
        match self {
            Self::Exact(_) => 3,
            Self::IngressPrefix(_) | Self::NginxPrefix(_) | Self::NginxPrefixPriority(_) => 2,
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

fn external_redirect(mut target: String, query: &str, flag: RewriteFlag) -> Result<RewriteOutcome> {
    anyhow::ensure!(
        !target.contains(['\r', '\n', '\0']),
        "rewrite redirect contains invalid control characters"
    );
    let status = match flag {
        RewriteFlag::Permanent => 301,
        _ => 302,
    };
    if target.ends_with('?') {
        target.pop();
    } else if !query.is_empty() {
        anyhow::ensure!(
            !query.contains(['\r', '\n', '\0']),
            "rewrite query contains invalid control characters"
        );
        target.push(if target.contains('?') { '&' } else { '?' });
        target.push_str(query);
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
            let Some(target) = rule.regex.replace_first(path, &rule.replacement)? else {
                continue;
            };
            return external_redirect(target, query, rule.flag);
        }

        // Split rule replacement on literal `?` *before* capture substitution so a percent-decoded
        // `%3F` captured in `$1` stays path data and cannot inject or wipe query parameters (CE-14).
        let (raw_path, new_query) =
            if let Some((rep_path, rep_query)) = rule.replacement.split_once('?') {
                let drop_original_query = rule.replacement.ends_with('?');
                let q_tmpl = rep_query.strip_suffix('?').unwrap_or(rep_query);
                let Some((p, q)) = rule.regex.replace_first_split(path, rep_path, q_tmpl)? else {
                    continue;
                };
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
                // Guard against dynamically matched scheme captures becoming external redirects.
                if p.starts_with("http://") || p.starts_with("https://") {
                    return external_redirect(p, query, rule.flag);
                }
                (p, None)
            };
        let normalized = crate::proxy::normalized_path(&raw_path)?;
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

#[derive(Clone, Debug, serde::Serialize)]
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
        }
    }
}

#[derive(Clone)]
pub struct Route {
    pub id: String,
    pub(crate) metrics: std::sync::OnceLock<crate::telemetry::RouteMetrics>,
    pub tenant: Option<Arc<crate::tenancy::Tenant>>,
    pub rollout: Option<Arc<crate::rollout::State>>,
    pub matcher: PathMatch,
    pub action: Action,
    pub settings: Settings,
    pub script: Option<Arc<CompiledScript>>,
    pub plugin_config: Option<Arc<crate::script::PluginConfig>>,
    pub allowed_backends: BTreeMap<String, String>,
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

#[derive(Clone, Default)]
struct TlsListenerIndex {
    exact: std::collections::HashMap<String, usize>,
    // suffix -> (first_any_cert_idx, first_non_ingress_cert_idx)
    wildcard: std::collections::HashMap<String, (Option<usize>, Option<usize>)>,
    default: Option<usize>,
}

#[derive(Clone, Default)]
struct TlsIndex {
    listeners: std::collections::HashMap<SocketAddr, TlsListenerIndex>,
    indexed_len: usize,
}

impl TlsIndex {
    fn build(certificates: &[TlsHost]) -> Self {
        let mut listeners: std::collections::HashMap<SocketAddr, TlsListenerIndex> =
            std::collections::HashMap::new();
        for (idx, cert) in certificates.iter().enumerate() {
            let entry = listeners.entry(cert.listener).or_default();
            if cert.default || (cert.name.is_empty() && cert.ingress) {
                entry.default.get_or_insert(idx);
            }
            if let Some(suffix) = cert.name.strip_prefix("*.") {
                let slot = entry
                    .wildcard
                    .entry(suffix.to_ascii_lowercase())
                    .or_default();
                slot.0.get_or_insert(idx);
                if !cert.ingress {
                    slot.1.get_or_insert(idx);
                }
            } else if !cert.name.is_empty() {
                entry
                    .exact
                    .entry(cert.name.to_ascii_lowercase())
                    .or_insert(idx);
            }
        }
        Self {
            listeners,
            indexed_len: certificates.len(),
        }
    }

    fn lookup(&self, listener: SocketAddr, host: &str) -> Option<usize> {
        let entry = self.listeners.get(&listener)?;
        let literal_wildcard = host.starts_with("*.");
        if !literal_wildcard && let Some(&idx) = entry.exact.get(host) {
            return Some(idx);
        }
        if !literal_wildcard {
            for (dot, _) in host.match_indices('.') {
                if dot == 0 {
                    continue;
                }
                if let Some(&(any_idx, non_ingress_idx)) = entry.wildcard.get(&host[dot + 1..]) {
                    let chosen = if host[..dot].contains('.') {
                        non_ingress_idx
                    } else {
                        any_idx
                    };
                    if let Some(idx) = chosen {
                        return Some(idx);
                    }
                }
            }
        }
        entry.default
    }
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
    tls_index: TlsIndex,
    pub listeners: Vec<Listener>,
    pub hosts: Vec<VirtualHost>,
    pub backends: BTreeMap<String, Arc<Backend>>,
    pub certificates: Vec<TlsHost>,
    pub error_log: Option<Arc<crate::logging::ErrorOutput>>,
    pub log_rotation: crate::logging::Rotation,
    pub default_access_log: Option<PathBuf>,
}

impl RuntimeSnapshot {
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
            tls_index: TlsIndex::default(),
            listeners,
            hosts: vec![],
            backends: BTreeMap::new(),
            certificates: vec![],
            error_log: None,
            log_rotation: crate::logging::Rotation::default(),
            default_access_log: Some("/dev/stdout".into()),
        }
    }
    pub fn fingerprint(&self) -> Result<String> {
        struct HashWriter(Sha256);
        impl std::io::Write for HashWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut out = HashWriter(Sha256::new());
        if let Some(bundle) = &self.source_bundle {
            serde_json::to_writer(&mut out, bundle)?;
            return Ok(format!("{:x}", out.0.finalize()));
        }
        // Stream canonical fields directly into Sha256 without materializing a DOM tree.
        serde_json::to_writer(&mut out, &self.gateway)?;
        serde_json::to_writer(&mut out, &self.listeners)?;
        for h in &self.hosts {
            serde_json::to_writer(
                &mut out,
                &(h.listener, &h.names, h.default, h.ingress, &h.rewrites),
            )?;
            for r in &h.routes {
                serde_json::to_writer(
                    &mut out,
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
        for (name, b) in &self.backends {
            serde_json::to_writer(
                &mut out,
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
                &mut out,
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
        serde_json::to_writer(&mut out, &(&self.log_rotation, &self.default_access_log))?;
        Ok(format!("{:x}", out.0.finalize()))
    }
    pub fn reindex(&mut self) {
        self.routing = crate::routing::Index::build(&self.hosts);
        self.tls_index = TlsIndex::build(&self.certificates);
        if let Some(gateway) = &mut self.gateway {
            gateway.reindex();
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
    pub fn tls_host(&self, listener: SocketAddr, host: &str) -> Option<&TlsHost> {
        let trimmed = host.trim_end_matches('.');
        let normalized = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        if self.tls_index.indexed_len == self.certificates.len() {
            return self
                .tls_index
                .lookup(listener, &normalized)
                .map(|idx| &self.certificates[idx]);
        }
        let literal_wildcard = normalized.starts_with("*.");
        self.certificates
            .iter()
            .rev()
            .filter(|c| c.listener == listener)
            .filter_map(|c| {
                let rank = if literal_wildcard && c.name.starts_with("*.") {
                    None
                } else {
                    host_rank(&c.name, &normalized, c.ingress)
                };
                rank.or(if c.default { Some(0) } else { None })
                    .map(|rank| (rank, c))
            })
            .max_by_key(|(rank, _)| *rank)
            .map(|(_, c)| c)
    }
}

fn host_rank(pattern: &str, host: &str, ingress: bool) -> Option<usize> {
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
}
