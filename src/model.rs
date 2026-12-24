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
            let target = if let Some((rep_prefix, rep_query)) = rule.replacement.split_once('?') {
                let drop_original_query = rule.replacement.ends_with('?');
                let q_tmpl = rep_query.strip_suffix('?').unwrap_or(rep_query);
                let Some((prefix, q)) = rule
                    .regex
                    .replace_first_external_split(path, rep_prefix, q_tmpl)?
                else {
                    continue;
                };
                if drop_original_query {
                    if q.is_empty() {
                        format!("{prefix}?")
                    } else {
                        format!("{prefix}?{q}?")
                    }
                } else {
                    format!("{prefix}?{q}")
                }
            } else {
                let Some(target) = rule.regex.replace_first_external(path, &rule.replacement)?
                else {
                    continue;
                };
                target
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
            tls_index: crate::certificates::TlsIndex::default(),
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
        self.tls_index = crate::certificates::TlsIndex::build(&self.certificates);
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
}
