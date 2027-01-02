pub mod bundle;
mod cache;
#[cfg(feature = "kubernetes")]
pub(crate) use cache::{
    validate_condition as validate_cache_condition, validate_key as validate_cache_key,
    validate_lock_timeout as validate_cache_lock_timeout, validate_stale as validate_cache_stale,
};
mod policy;
mod request;
#[cfg(feature = "kubernetes")]
pub(crate) use request::{validate_buffer_size, validate_next_upstream, validate_retry_tries};
mod security;
pub(crate) mod syntax;
mod upstream;
use crate::{model::*, script::Compiler};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use syntax::Directive;

#[derive(Clone)]
enum ScriptConfigInput {
    Inline(String),
    File(PathBuf),
}

#[derive(Clone, Default)]
struct Scope {
    settings: Settings,
    cache_zones: BTreeMap<String, crate::cache::ZoneConfig>,
    action: Option<Action>,
    script: Option<PathBuf>,
    script_config: Option<ScriptConfigInput>,
    script_metrics: Vec<String>,
    script_fuel: Option<u64>,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    upstream_cert: Option<PathBuf>,
    upstream_key: Option<PathBuf>,
    http2: bool,
    tls_policy: crate::tls_policy::TlsPolicy,
    error_log: Option<Arc<crate::logging::ErrorOutput>>,
    log_rotation: crate::logging::Rotation,
    gzip_level: Option<u32>,
    brotli_level: Option<u32>,
    defense_policy: Option<Arc<crate::defense::DefensePolicy>>,
    defense_policy_paths: Vec<PathBuf>,
    acme_enabled: bool,
    acme: Option<crate::acme::AcmeConfig>,
}

pub fn load(path: &Path, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
    load_direct(path, compiler, version)
}
fn load_direct(path: &Path, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
    let absolute = path.canonicalize()?;
    let base = absolute.parent().unwrap();
    let nodes = syntax::load(&absolute)?;
    let mut snapshot = load_nodes(&nodes, base, compiler, version)?;
    snapshot.content_hash = snapshot.fingerprint()?;
    Ok(snapshot)
}
/// Authoritative list of NGINX/rgnix directives implemented by `src/config`.
/// Shared with `src/migration/nginx.rs` so migration compatibility checks never drift.
pub(crate) const SUPPORTED_DIRECTIVES: &[&str] = &[
    // Structural / block directives
    "http",
    "events",
    "server",
    "upstream",
    "location",
    "types",
    // Listener / host directives
    "listen",
    "server_name",
    // Content / routing directives
    "root",
    "rewrite",
    "alias",
    "try_files",
    "index",
    "default_type",
    "proxy_pass",
    "return",
    "proxy_set_header",
    "add_header",
    "client_max_body_size",
    "rgnix_request_body",
    "rgnix_request_body_timeout",
    "rgnix_connect",
    // Timeouts
    "proxy_connect_timeout",
    "proxy_read_timeout",
    "proxy_send_timeout",
    "keepalive_timeout",
    "client_header_timeout",
    "rgnix_client_body_total_timeout",
    "client_body_timeout",
    "send_timeout",
    // Request buffering / retry (`request.rs`)
    "proxy_request_buffering",
    "client_body_buffer_size",
    "client_body_temp_path",
    "proxy_next_upstream",
    "proxy_next_upstream_tries",
    "proxy_next_upstream_timeout",
    // Proxy cache & response buffering (`cache.rs`)
    "proxy_cache_path",
    "proxy_buffering",
    "proxy_buffers",
    "proxy_max_temp_file_size",
    "proxy_temp_path",
    "proxy_cache",
    "proxy_cache_key",
    "proxy_cache_valid",
    "proxy_cache_bypass",
    "proxy_no_cache",
    "proxy_cache_lock",
    "proxy_cache_lock_timeout",
    "proxy_cache_use_stale",
    // Frontend & upstream TLS / HTTP versions
    "ssl_certificate",
    "ssl_certificate_key",
    "ssl_protocols",
    "ssl_ciphers",
    "ssl_pqc",
    "ssl_ecdh_curve",
    "http2",
    "http3",
    "proxy_http_version",
    "proxy_ssl_certificate",
    "proxy_ssl_certificate_key",
    "proxy_ssl_name",
    "proxy_ssl_trusted_certificate",
    "proxy_ssl_verify",
    "proxy_ssl_server_name",
    "proxy_ssl_pqc",
    "proxy_ssl_groups",
    // Scripting / Wasm plugins
    "rgnix_script",
    "rgnix_script_config",
    "rgnix_script_metrics",
    "rgnix_script_fuel",
    // Logging (`mod.rs` & `policy.rs`)
    "access_log",
    "rgnix_log_rotation",
    "error_log",
    "rgnix_log_query",
    "rgnix_log_client",
    "rgnix_log_referer",
    "rgnix_log_redact",
    "rgnix_log_fields",
    // Compression, identity & rate limiting (`policy.rs`)
    "gzip",
    "gzip_types",
    "gzip_min_length",
    "gzip_comp_level",
    "brotli",
    "brotli_comp_level",
    "set_real_ip_from",
    "real_ip_header",
    "real_ip_recursive",
    "allow",
    "deny",
    "rgnix_limit_rate",
    "rgnix_limit_conn",
    "rgnix_external_rate_limit",
    // Security & Defense (`security.rs`)
    "ssl_client_certificate",
    "ssl_verify_client",
    "rgnix_jwt",
    "rgnix_auth_request",
    "rgnix_defense_policy",
    "rgnix_defense_mode",
    // Upstream block directives (`upstream.rs`)
    "least_conn",
    "ip_hash",
    "rgnix_balance",
    "rgnix_max_inflight",
    "rgnix_health_check",
    "rgnix_cors",
    "rgnix_acme",
    "rgnix_acme_directory",
    "rgnix_acme_email",
    "rgnix_acme_storage",
    "rgnix_acme_challenge",
    "rgnix_acme_key_type",
    "rgnix_acme_dns_command",
    "rgnix_acme_dns_webhook",
    "rgnix_acme_dns_webhook_header",
    "rgnix_acme_dns_webhook_token_file",
    "rgnix_acme_eab_kid",
    "rgnix_acme_eab_hmac_key",
    "rgnix_acme_eab_hmac_key_file",
    "rgnix_acme_domains",
    "rgnix_acme_ca_certificate",
    "rgnix_acme_check_interval",
    "rgnix_acme_renew_before",
    "rgnix_acme_poll_timeout",
    "rgnix_acme_dns_propagation_delay",
    "rgnix_acme_dns_command_timeout",
];

pub(super) fn read_asset_bytes(
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    path: &Path,
) -> Result<Vec<u8>> {
    if let Some(map) = assets {
        if path.is_absolute() {
            return crate::controls::read_bounded(path, bundle::max_bundle_bytes());
        }
        let key = path
            .to_str()
            .with_context(|| format!("invalid UTF-8 asset name {}", path.display()))?;
        return map
            .get(key)
            .cloned()
            .with_context(|| format!("missing bundle asset {key}"));
    }
    std::fs::read(path).with_context(|| path.display().to_string())
}

pub(super) fn read_asset_string(
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    path: &Path,
) -> Result<String> {
    String::from_utf8(read_asset_bytes(assets, path)?)
        .with_context(|| format!("asset {} must be valid UTF-8", path.display()))
}

pub(super) fn resolve_asset_path(
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    base: &Path,
    raw: &str,
) -> PathBuf {
    if assets.is_some() {
        PathBuf::from(raw)
    } else {
        base.join(raw)
    }
}

pub(crate) fn load_nodes(
    nodes: &[Directive],
    base: &Path,
    compiler: &Compiler,
    version: u64,
) -> Result<RuntimeSnapshot> {
    load_nodes_with_assets(nodes, base, None, compiler, version)
}

pub(crate) fn load_nodes_with_assets(
    nodes: &[Directive],
    base: &Path,
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    compiler: &Compiler,
    version: u64,
) -> Result<RuntimeSnapshot> {
    let mut http = None;
    for node in nodes {
        match node.name.as_str() {
            "http" => {
                ensure!(http.is_none(), "{}: duplicate http", node.source);
                ensure!(
                    node.args.is_empty(),
                    "{}: http takes no arguments",
                    node.source
                );
                http = Some(block(node)?);
            }
            "events" => ensure!(
                node.args.is_empty() && block(node)?.is_empty(),
                "{}: only empty events is supported",
                node.source
            ),
            _ => bail!(
                "{}: unsupported top-level directive {}",
                node.source,
                node.name
            ),
        }
    }
    let http = http.context("configuration requires an http block")?;
    let mut result = RuntimeSnapshot::empty(vec![]);
    let mut defense_templates = crate::defense::DefenseTemplates::default();
    result.version = version;
    let mut scope = Scope::default();
    scope.settings.proxy_request = Default::default();
    scope.settings.root = base.join("html");
    for n in http {
        if n.name != "server" && n.name != "upstream" {
            apply(&mut scope, n, base, assets, "http")?;
        }
    }
    result.error_log = scope.error_log.clone();
    result.log_rotation = scope.log_rotation.clone();
    result.default_access_log = scope.settings.access_log.clone();
    for n in http.iter().filter(|n| n.name == "upstream") {
        let backend = upstream::load(n).with_context(|| n.source.clone())?;
        ensure!(
            !result.backends.contains_key(&n.args[0]),
            "{}: duplicate upstream",
            n.source
        );
        result.backends.insert(n.args[0].clone(), Arc::new(backend));
    }
    let mut listener_map: BTreeMap<SocketAddr, Listener> = BTreeMap::new();
    let mut defaults = BTreeSet::new();
    for (server_index, server) in http.iter().filter(|n| n.name == "server").enumerate() {
        ensure!(
            server.args.is_empty(),
            "{}: server block takes no arguments",
            server.source
        );
        let children = block(server)?;
        let mut local = scope.clone();
        reset_header_inheritance(&mut local, children);
        let mut names = vec![];
        let mut listens = vec![];
        for n in children {
            match n.name.as_str() {
                "server_name" => {
                    leaf(n)?;
                    ensure!(!n.args.is_empty(), "{}: expected server names", n.source);
                    for name in &n.args {
                        validate_host(name).with_context(|| n.source.clone())?;
                        names.push(name.to_ascii_lowercase());
                    }
                }
                "listen" => listens.push(parse_listen(n)?),
                "location" => {}
                _ => apply(&mut local, n, base, assets, "server")?,
            }
        }
        if names.is_empty() {
            names.push(String::new());
        }
        if listens.is_empty() {
            listens.push(("0.0.0.0:80".parse()?, false, false, false));
        }
        let mut routes = vec![];
        let mut seen_matchers = std::collections::HashSet::new();
        let server_rewrites = std::mem::take(&mut local.settings.rewrites);
        for n in children.iter().filter(|n| n.name == "location") {
            let matcher = match n.args.as_slice() {
                [p] if p.starts_with('/') => PathMatch::NginxPrefix(p.clone()),
                [eq, p] if eq == "=" && p.starts_with('/') => PathMatch::Exact(p.clone()),
                [prio, p] if prio == "^~" && p.starts_with('/') => {
                    PathMatch::NginxPrefixPriority(p.clone())
                }
                [op, pat] if op == "~" => PathMatch::NginxRegex(
                    crate::regex_util::BoundedRegex::compile(pat, false)
                        .with_context(|| n.source.clone())?,
                ),
                [op, pat] if op == "~*" => PathMatch::NginxRegex(
                    crate::regex_util::BoundedRegex::compile(pat, true)
                        .with_context(|| n.source.clone())?,
                ),
                _ => bail!(
                    "{}: location expects /prefix, = /path, ^~ /prefix, ~ pattern or ~* pattern",
                    n.source
                ),
            };
            ensure!(
                seen_matchers.insert(matcher.identity_key()),
                "{}: duplicate location",
                n.source
            );
            let mut location = local.clone();
            reset_header_inheritance(&mut location, block(n)?);
            for d in block(n)? {
                apply(&mut location, d, base, assets, "location")?;
            }
            if matcher.is_regex() {
                ensure!(
                    location.settings.alias.is_none(),
                    "{}: alias is unsupported in regular expression locations",
                    n.source
                );
                if let Some(Action::Proxy { backend, .. }) = &location.action {
                    let parsed = proxy_url(backend).with_context(|| n.source.clone())?;
                    let authority = &backend[backend.find("://").unwrap() + 3..];
                    ensure!(
                        authority.find('/').is_none() && parsed.query().is_none(),
                        "{}: proxy_pass inside a regex location cannot include a URI path; use rewrite ... break",
                        n.source
                    );
                }
            }
            routes.push(
                build_route(
                    format!("server-{server_index}:{}", matcher.path()),
                    matcher,
                    location,
                    assets,
                    compiler,
                    &mut result,
                    &mut defense_templates,
                )
                .with_context(|| n.source.clone())?,
            );
        }
        if !routes
            .iter()
            .any(|r| r.matcher == PathMatch::NginxPrefix("/".into()))
        {
            routes.push(
                build_route(
                    format!("server-{server_index}:/"),
                    PathMatch::NginxPrefix("/".into()),
                    local.clone(),
                    assets,
                    compiler,
                    &mut result,
                    &mut defense_templates,
                )
                .with_context(|| server.source.clone())?,
            );
        }
        if matches!(local.action, Some(Action::Return { .. })) {
            // NGINX executes server-level return before selecting a location.
            let mut early = local.clone();
            early.script = None;
            early.settings.max_body = 0;
            routes = vec![build_route(
                format!("server-{server_index}:return"),
                PathMatch::NginxPrefix("/".into()),
                early,
                assets,
                compiler,
                &mut result,
                &mut defense_templates,
            )?];
        }
        let certificate = match (&local.cert, &local.key) {
            (Some(cert), Some(key)) => Some(Arc::new(Certificate::parse(
                &read_asset_bytes(assets, cert)?,
                &read_asset_bytes(assets, key)?,
            )?)),
            (None, None) => None,
            _ => bail!(
                "{}: both ssl_certificate and ssl_certificate_key are required",
                server.source
            ),
        };
        let server_uses_http3 = local.settings.http3 || routes.iter().any(|r| r.settings.http3);
        for (address, tls, explicit_default, proxy_protocol) in listens {
            if tls {
                local
                    .tls_policy
                    .validate(server_uses_http3)
                    .with_context(|| server.source.clone())?;
            } else {
                local
                    .tls_policy
                    .validate(false)
                    .with_context(|| server.source.clone())?;
            }
            if explicit_default {
                ensure!(
                    defaults.insert(address),
                    "{}: duplicate default_server",
                    server.source
                );
            }
            let listener = Listener {
                address,
                tls,
                http2: local.http2,
                proxy_protocol,
                proxy_trusted: if proxy_protocol {
                    local.settings.identity.trusted.clone()
                } else {
                    vec![]
                },
                tls_policy: local.tls_policy.clone(),
            };
            ensure!(
                !proxy_protocol || !listener.proxy_trusted.is_empty(),
                "{}: PROXY protocol requires set_real_ip_from",
                server.source
            );
            if let Some(existing) = listener_map.get(&address) {
                ensure!(
                    existing == &listener,
                    "{}: conflicting TLS/http2 options on listener",
                    server.source
                );
            }
            let first = !listener_map.contains_key(&address);
            listener_map.insert(address, listener);
            if explicit_default {
                for host in &mut result.hosts {
                    if host.listener == address {
                        host.default = false;
                    }
                }
                for cert in &mut result.certificates {
                    if cert.listener == address {
                        cert.default = false;
                    }
                }
            }
            let default = explicit_default || first;
            if tls {
                if let Some(certificate) = certificate.as_ref() {
                    for name in &names {
                        certificate.validate_name(name)?;
                        result.certificates.push(TlsHost {
                            listener: address,
                            name: name.clone(),
                            ingress: false,
                            default,
                            certificate: Some(certificate.clone()),
                            client_auth: local.settings.security.mtls.clone(),
                        });
                    }
                } else if local.acme_enabled {
                    let acme = scope
                        .acme
                        .get_or_insert_with(crate::acme::AcmeConfig::default);
                    for name in &names {
                        if name == "_" {
                            continue;
                        }
                        acme.domains.insert(name.clone());
                        let cert = crate::acme::load_cached_certificate(&acme.storage_dir, name)
                            .filter(|c| c.valid_time().is_ok())
                            .map_or_else(
                                || {
                                    crate::acme::build_bootstrap_certificate_with_key_type(
                                        name,
                                        acme.key_type,
                                    )
                                },
                                Ok,
                            )?;
                        result.certificates.push(TlsHost {
                            listener: address,
                            name: name.clone(),
                            ingress: false,
                            default,
                            certificate: Some(cert),
                            client_auth: local.settings.security.mtls.clone(),
                        });
                    }
                } else {
                    bail!("TLS listener requires a certificate or rgnix_acme on");
                }
            }
            result.hosts.push(VirtualHost {
                listener: address,
                names: names.clone(),
                default,
                ingress: false,
                routes: routes.clone(),
                rewrites: server_rewrites.clone(),
            });
        }
    }
    ensure!(
        !result.hosts.is_empty(),
        "http requires at least one server"
    );
    if let Some(acme) = scope.acme {
        acme.validate()?;
        result.acme = Some(acme);
    }
    let has_scripts = result
        .hosts
        .iter()
        .flat_map(|host| &host.routes)
        .any(|route| route.script.is_some());
    // Bind aliases after every location is loaded, including HTTPS uses declared later.
    let mut by_hostname: std::collections::HashMap<String, BTreeMap<bool, Arc<Backend>>> =
        std::collections::HashMap::new();
    for (key, backend) in &result.backends {
        if key.contains("://") {
            by_hostname
                .entry(backend.hostname.clone())
                .or_default()
                .insert(backend.tls, backend.clone());
        }
    }
    for upstream in http.iter().filter(|n| n.name == "upstream") {
        let name = &upstream.args[0];
        if let Some(transports) = by_hostname.remove(name) {
            ensure!(
                !has_scripts || transports.len() <= 1,
                "{}: upstream {name} uses both HTTP and HTTPS; its script backend alias is ambiguous",
                upstream.source
            );
            if transports.len() == 1 {
                result
                    .backends
                    .insert(name.clone(), transports.into_values().next().unwrap());
            }
        }
    }
    // Health and data connections must use the same identity. A named group can
    // be used with different CA/SNI/client certificates in different locations.
    let health_backends: std::collections::HashMap<String, Arc<Backend>> = result
        .backends
        .iter()
        .filter(|(_, b)| b.options.health.is_some())
        .map(|(k, b)| (k.clone(), b.clone()))
        .collect();
    if !health_backends.is_empty() {
        let mut canonical_keys: std::collections::HashMap<usize, String> =
            std::collections::HashMap::new();
        for (k, b) in &result.backends {
            if b.options.health.is_none() {
                continue;
            }
            let ptr = Arc::as_ptr(b) as usize;
            match canonical_keys.get(&ptr) {
                None => {
                    canonical_keys.insert(ptr, k.clone());
                }
                Some(existing) if !existing.contains("://") && k.contains("://") => {
                    canonical_keys.insert(ptr, k.clone());
                }
                Some(_) => {}
            }
        }
        for host in &mut result.hosts {
            for route in &mut host.routes {
                let needs_action = matches!(&route.action, Action::Proxy { backend, .. } if health_backends.contains_key(backend));
                let needs_allowed = route
                    .allowed_backends
                    .values()
                    .any(|k| health_backends.contains_key(k));
                if !needs_action && !needs_allowed {
                    continue;
                }
                let route = Arc::make_mut(route);
                let profile = route.settings.upstream.clone();
                let pool_key = profile.pool_key();
                let mut ensure_configured = |key: &str| -> Option<String> {
                    let backend = health_backends.get(key)?;
                    let canonical = canonical_keys
                        .get(&(Arc::as_ptr(backend) as usize))
                        .map(String::as_str)
                        .unwrap_or(key);
                    let configured_key = format!("{canonical}#tls-{pool_key:016x}");
                    result
                        .backends
                        .entry(configured_key.clone())
                        .or_insert_with(|| {
                            let mut configured = backend.transport_shared_limits(
                                backend.tls,
                                backend.hostname.clone(),
                                backend.host_header.clone(),
                            );
                            configured.profile = profile.clone();
                            Arc::new(configured)
                        });
                    Some(configured_key)
                };
                if let Action::Proxy { backend, .. } = &mut route.action
                    && let Some(configured_key) = ensure_configured(backend)
                {
                    *backend = configured_key;
                }
                for key in route.allowed_backends.values_mut() {
                    if let Some(configured_key) = ensure_configured(key) {
                        *key = configured_key;
                    }
                }
            }
        }
    }
    result.listeners = listener_map.into_values().collect();
    result.reindex();
    Ok(result)
}

fn build_route(
    id: String,
    matcher: PathMatch,
    mut scope: Scope,
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    compiler: &Compiler,
    snapshot: &mut RuntimeSnapshot,
    defense_templates: &mut crate::defense::DefenseTemplates,
) -> Result<Arc<Route>> {
    cache::resolve(&mut scope)?;
    ensure!(
        scope.settings.security.mtls.mode == crate::security::mtls::Mode::Off
            || scope.settings.security.mtls.store.is_some(),
        "ssl_verify_client requires ssl_client_certificate"
    );
    match (&scope.upstream_cert, &scope.upstream_key) {
        (Some(cert), Some(key)) => scope.settings.upstream.set_identity(
            read_asset_string(assets, cert)?,
            read_asset_string(assets, key)?,
        )?,
        (None, None) => {}
        _ => {
            bail!("proxy_ssl_certificate and proxy_ssl_certificate_key must be configured together")
        }
    }
    if let Some(defense_policy) = &scope.defense_policy {
        let mut resolve_standalone =
            |target: Option<&str>, label: &str| -> Result<Option<String>> {
                let Some(name) = target else {
                    return Ok(None);
                };
                if snapshot.backends.contains_key(name) {
                    return Ok(Some(name.to_owned()));
                }
                if let Some((is_https, upstream_name)) = name
                    .strip_prefix("https://")
                    .map(|u| (true, u))
                    .or_else(|| name.strip_prefix("http://").map(|u| (false, u)))
                {
                    let upstream_name = upstream_name.trim_end_matches('/');
                    if let Some(group) = snapshot.backends.get(upstream_name).cloned() {
                        let key = format!(
                            "{}://{upstream_name}",
                            if is_https { "https" } else { "http" }
                        );
                        let host = upstream_name.to_owned();
                        snapshot.backends.entry(key.clone()).or_insert_with(|| {
                            Arc::new(group.transport_shared_limits(is_https, host.clone(), host))
                        });
                        return Ok(Some(key));
                    }
                }
                let http_key = format!("http://{name}");
                if snapshot.backends.contains_key(&http_key) {
                    return Ok(Some(http_key));
                }
                bail!("{label} {name:?} must reference a declared upstream block");
            };
        let hp = resolve_standalone(
            defense_policy.deception.honeypot_backend.as_deref(),
            "deception.honeypotBackend",
        )?;
        let fm = resolve_standalone(
            defense_policy.forensic.mirror_backend.as_deref(),
            "forensic.mirrorBackend",
        )?;
        scope.settings.defense = Some(defense_templates.compile(defense_policy, hp, fm)?);
    }
    for path in &scope.defense_policy_paths {
        snapshot.watched_defense_files.insert(path.clone());
    }
    let mut action = scope.action.unwrap_or(Action::Static);
    if let Action::Proxy { backend, uri } = &mut action {
        let scheme_end = backend
            .find("://")
            .context("proxy_pass requires an absolute http/https URL")?
            + 3;
        let is_https = backend.starts_with("https://");
        let authority = &backend[scheme_end..];
        let slash = authority.find('/');
        // Fast path for plain named upstreams (`http://up_0`) already validated by `apply("proxy_pass")`,
        // avoiding a redundant `url::Url::parse` and `Vec` allocation per location.
        if slash.is_none()
            && !authority.contains([':', '@', '?', '#'])
            && let Some(group) = snapshot.backends.get(authority).cloned()
        {
            *uri = None;
            let key = backend.clone();
            let host = authority.to_owned();
            snapshot.backends.entry(key.clone()).or_insert_with(|| {
                Arc::new(group.transport_shared_limits(is_https, host.clone(), host))
            });
            *backend = key;
        } else {
            let parsed = proxy_url(backend)?;
            let host = match parsed.host().context("proxy_pass missing host")? {
                url::Host::Domain(name) => name.to_owned(),
                url::Host::Ipv4(address) => address.to_string(),
                url::Host::Ipv6(address) => address.to_string(),
            };
            *uri = slash.map(|i| authority[i..].to_string());
            if let Some(query) = authority.find('?') {
                ensure!(
                    slash.is_some_and(|s| s < query),
                    "proxy_pass query requires a URI path"
                );
            }
            let key = match slash {
                Some(i) => backend[..scheme_end + i].to_owned(),
                None => backend.clone(),
            };
            if let Some(group) = snapshot.backends.get(&host).cloned() {
                ensure!(
                    parsed.port().is_none(),
                    "named upstream cannot have an explicit port"
                );
                snapshot.backends.entry(key.clone()).or_insert_with(|| {
                    Arc::new(group.transport_shared_limits(is_https, host.clone(), host.clone()))
                });
            } else if !snapshot.backends.contains_key(&key) {
                let port = parsed
                    .port_or_known_default()
                    .context("missing upstream port")?;
                let host_header =
                    parsed[url::Position::BeforeHost..url::Position::AfterPort].to_string();
                let resolved = Backend::resolve_origins(
                    vec![crate::backend::Origin {
                        host: host.clone(),
                        port,
                        weight: 1,
                    }],
                    is_https,
                    host,
                    host_header,
                )?;
                snapshot.backends.insert(key.clone(), Arc::new(resolved));
            }
            *backend = key;
        }
    }
    let script = scope
        .script
        .as_ref()
        .map(|p| {
            if assets.is_some() {
                let bytes = read_asset_bytes(assets, p)?;
                let wasm = p.extension().is_some_and(|s| s == "wasm");
                compiler
                    .from_bytes(&bytes, wasm)
                    .with_context(|| p.display().to_string())
            } else {
                compiler.load(p)
            }
        })
        .transpose()?;
    let allowed_backends = if script.is_some() {
        snapshot
            .backends
            .keys()
            .map(|key| (key.clone(), key.clone()))
            .collect()
    } else {
        BTreeMap::new()
    };
    let mut plugin_config = match &scope.script_config {
        Some(ScriptConfigInput::Inline(raw)) => Some(crate::script::PluginConfig::from_json_bytes(
            raw.as_bytes(),
        )?),
        Some(ScriptConfigInput::File(path)) => {
            let bytes = if assets.is_some() {
                let raw = read_asset_bytes(assets, path)?;
                ensure!(
                    raw.len() <= crate::script::config::MAX_PLUGIN_CONFIG_BYTES,
                    "script config asset {} exceeds limit",
                    path.display()
                );
                raw
            } else {
                crate::controls::read_bounded(path, crate::script::config::MAX_PLUGIN_CONFIG_BYTES)?
            };
            Some(crate::script::PluginConfig::from_json_bytes(&bytes)?)
        }
        None => None,
    };
    if !scope.script_metrics.is_empty() || scope.script_fuel.is_some() {
        let cfg = plugin_config.take().unwrap_or_default();
        plugin_config = Some(cfg.with_policy(&scope.script_metrics, scope.script_fuel)?);
    }
    let plugin_config = plugin_config.map(Arc::new);
    Ok(Arc::new(Route {
        metrics: Default::default(),
        id,
        namespace: None,
        tenant: None,
        rollout: None,
        matcher,
        action,
        settings: scope.settings,
        script,
        plugin_config,
        allowed_backends,
    }))
}

fn proxy_url(value: &str) -> Result<url::Url> {
    ensure!(
        value.starts_with("http://") || value.starts_with("https://"),
        "proxy_pass requires an absolute http/https URL"
    );
    let parsed = url::Url::parse(value)?;
    ensure!(
        parsed.query().is_none(),
        "proxy_pass URLs with query strings are unsupported; use req.set_query instead"
    );
    ensure!(
        parsed.host().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.fragment().is_none(),
        "proxy_pass requires a host without credentials or fragment"
    );
    Ok(parsed)
}

fn reset_header_inheritance(scope: &mut Scope, nodes: &[Directive]) {
    // Single pass over directives instead of 7 separate scans per server/location block.
    for n in nodes {
        match n.name.as_str() {
            "proxy_cache_valid" => scope.settings.proxy.valid.clear(),
            "proxy_cache_bypass" => scope.settings.proxy.bypass.clear(),
            "proxy_no_cache" => scope.settings.proxy.no_cache.clear(),
            "set_real_ip_from" => scope.settings.identity.trusted.clear(),
            "allow" | "deny" => scope.settings.identity.access.clear(),
            "proxy_set_header" => scope.settings.request_headers.clear(),
            "add_header" => scope.settings.response_headers.clear(),
            _ => {}
        }
    }
}

fn apply(
    s: &mut Scope,
    n: &Directive,
    base: &Path,
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    context: &str,
) -> Result<()> {
    let result = (|| -> Result<()> {
        if n.name == "types" {
            ensure!(n.args.is_empty(), "types takes no arguments");
            s.settings.mime.clear();
            for mapping in block(n)? {
                leaf(mapping)?;
                ensure!(!mapping.args.is_empty(), "MIME type requires extensions");
                for ext in &mapping.args {
                    s.settings
                        .mime
                        .insert(ext.to_ascii_lowercase(), mapping.name.clone());
                }
            }
            return Ok(());
        }
        leaf(n)?;
        if cache::apply(s, n, base, context)?
            || request::apply(s, n, base)?
            || policy::apply(s, n, base, assets)?
            || security::apply(s, n, base, assets, context)?
        {
            return Ok(());
        }
        match n.name.as_str() {
            "root" => {
                one(n)?;
                ensure!(!n.args[0].contains('$'), "root variables are unsupported");
                s.settings.root = base.join(&n.args[0]);
                s.settings.alias = None;
            }
            "rewrite" => {
                ensure!(
                    matches!(context, "server" | "location"),
                    "rewrite is only supported in server or location"
                );
                ensure!(
                    matches!(n.args.len(), 2 | 3),
                    "rewrite expects PATTERN REPLACEMENT [last|break|redirect|permanent]"
                );
                let max_rewrites = crate::runtime::env_parse_clamped(
                    "RGNIX_CONFIG_MAX_REWRITES",
                    16usize,
                    1,
                    1024,
                );
                ensure!(
                    s.settings.rewrites.len() < max_rewrites,
                    "at most {max_rewrites} rewrite rules are allowed per block"
                );
                let regex = crate::regex_util::BoundedRegex::compile(&n.args[0], false)?;
                let replacement = n.args[1].clone();
                ensure!(
                    !replacement.is_empty()
                        && replacement.len() <= 1024
                        && !replacement.contains(['\0', '\r', '\n'])
                        && (replacement.starts_with('/')
                            || replacement.starts_with("http://")
                            || replacement.starts_with("https://")),
                    "rewrite replacement must start with /, http:// or https:// and be at most 1024 bytes"
                );
                let flag = match n.args.get(2).map(String::as_str) {
                    Some("last") => RewriteFlag::Last,
                    Some("break") => RewriteFlag::Break,
                    Some("redirect") => RewriteFlag::Redirect,
                    Some("permanent") => RewriteFlag::Permanent,
                    None if context == "server" => RewriteFlag::Last,
                    None => RewriteFlag::Break,
                    Some(other) => bail!("unsupported rewrite flag {other}"),
                };
                s.settings.rewrites.push(RewriteRule {
                    regex,
                    replacement,
                    flag,
                });
            }
            "alias" => {
                one(n)?;
                ensure!(
                    context == "location" && !n.args[0].contains('$'),
                    "alias requires a literal directory in location"
                );
                s.settings.alias = Some(base.join(&n.args[0]));
            }
            "try_files" => {
                ensure!(
                    (2..=8).contains(&n.args.len()),
                    "try_files expects 2..8 candidates with an absolute fallback URI or =status"
                );
                for (i, v) in n.args.iter().enumerate() {
                    if i + 1 == n.args.len() && v.starts_with('=') {
                        let code: u16 = v[1..].parse()?;
                        ensure!(
                            (400..=599).contains(&code),
                            "try_files fallback status must be 400..599"
                        );
                    } else {
                        ensure!(
                            !v.is_empty()
                                && !v.contains(['?', '#'])
                                && (v.starts_with('/') || v.starts_with("$uri"))
                                && !v.replace("$uri", "").contains('$'),
                            "try_files supports literal absolute paths and $uri templates (e.g. $uri, $uri.html, /cached$uri)"
                        );
                    }
                }
                let last = n.args.last().unwrap();
                ensure!(
                    last.starts_with('/') || last.starts_with('='),
                    "final try_files candidate must be a literal path or =status"
                );
                s.settings.try_files = n.args.clone();
            }
            "index" => {
                ensure!(
                    !n.args.is_empty() && n.args.iter().all(|x| !x.contains('/') && x != ".."),
                    "index requires file names"
                );
                s.settings.index = n.args.clone();
            }
            "default_type" => {
                one(n)?;
                http::HeaderValue::from_str(&n.args[0])?;
                s.settings.default_type = n.args[0].clone();
            }
            "proxy_http_version" => {
                one(n)?;
                s.settings.upstream.protocol = crate::upstream::Protocol::parse(&n.args[0])?;
            }
            "proxy_ssl_certificate" | "proxy_ssl_certificate_key" => {
                one(n)?;
                let target = resolve_asset_path(assets, base, &n.args[0]);
                if n.name == "proxy_ssl_certificate" {
                    s.upstream_cert = Some(target);
                } else {
                    s.upstream_key = Some(target);
                }
            }
            "proxy_ssl_name" => {
                one(n)?;
                crate::upstream::validate_server_name(&n.args[0])?;
                s.settings.upstream.server_name = Some(n.args[0].clone());
            }
            "proxy_ssl_trusted_certificate" => {
                one(n)?;
                let path = resolve_asset_path(assets, base, &n.args[0]);
                s.settings
                    .upstream
                    .set_ca(read_asset_string(assets, &path)?)?;
            }
            "proxy_ssl_verify" | "proxy_ssl_server_name" => {
                one(n)?;
                ensure!(
                    n.args[0] == "on",
                    "upstream TLS always verifies certificates and hostnames"
                );
            }
            "proxy_ssl_pqc" => {
                one(n)?;
                s.settings.upstream.tls_policy.pqc = crate::tls_policy::PqcMode::parse(&n.args[0])?;
                s.settings.upstream.tls_policy.validate(false)?;
            }
            "proxy_ssl_groups" => {
                one(n)?;
                s.settings.upstream.tls_policy.groups =
                    crate::tls_policy::TlsPolicy::parse_groups_list(&n.args[0])?;
                s.settings.upstream.tls_policy.validate(false)?;
            }
            "proxy_pass" => {
                one(n)?;
                ensure!(
                    context == "location",
                    "proxy_pass is only valid in location"
                );
                ensure!(
                    !n.args[0].contains('$'),
                    "proxy_pass variables are unsupported"
                );
                proxy_url(&n.args[0])?;
                if !matches!(s.action, Some(Action::Return { .. })) {
                    s.action = Some(Action::Proxy {
                        backend: n.args[0].clone(),
                        uri: None,
                    });
                }
            }
            "return" => {
                ensure!(
                    context != "http" && (1..=2).contains(&n.args.len()),
                    "return expects status [text] in server or location"
                );
                let status = n.args[0].parse()?;
                ensure!(
                    (200..=599).contains(&status),
                    "return supports status 200..599"
                );
                let text = n.args.get(1).cloned().unwrap_or_default();
                validate_variables(&text)?;
                if !matches!(s.action, Some(Action::Return { .. })) {
                    s.action = Some(Action::Return { status, text });
                }
            }
            "proxy_set_header" => {
                ensure!(n.args.len() == 2, "proxy_set_header expects name value");
                http::header::HeaderName::from_bytes(n.args[0].as_bytes())?;
                validate_variables(&n.args[1])?;
                s.settings
                    .request_headers
                    .push((n.args[0].clone(), n.args[1].clone()));
            }
            "add_header" => {
                ensure!(
                    (2..=3).contains(&n.args.len()) && n.args.get(2).is_none_or(|x| x == "always"),
                    "add_header expects name value [always]"
                );
                http::header::HeaderName::from_bytes(n.args[0].as_bytes())?;
                validate_variables(&n.args[1])?;
                s.settings.response_headers.push(AddedHeader {
                    name: n.args[0].clone(),
                    value: n.args[1].clone(),
                    always: n.args.len() == 3,
                });
            }
            "client_max_body_size" => {
                one(n)?;
                s.settings.max_body = size(&n.args[0])?;
            }
            "rgnix_request_body" => {
                s.settings.body_policy.inspection =
                    crate::body::Inspection::parse(&n.args.join(" "))?;
            }
            "rgnix_request_body_timeout" => {
                one(n)?;
                s.settings.body_policy.timeout =
                    crate::body::BodyPolicy::parse_timeout(&n.args[0])?;
            }
            "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "keepalive_timeout"
            | "client_header_timeout"
            | "client_body_timeout"
            | "send_timeout" => {
                one(n)?;
                ensure!(
                    n.name != "client_header_timeout" || context != "location",
                    "client_header_timeout belongs in http or server"
                );
                let d = duration(&n.args[0])?;
                match n.name.as_str() {
                    "proxy_connect_timeout" => s.settings.connect_timeout = d,
                    "proxy_read_timeout" => s.settings.read_timeout = d,
                    "proxy_send_timeout" => s.settings.write_timeout = d,
                    "keepalive_timeout" => s.settings.keepalive = d,
                    "client_header_timeout" => s.settings.client_header_timeout = d,
                    "client_body_timeout" => s.settings.client_body_timeout = d,
                    _ => s.settings.send_timeout = d,
                }
            }
            "rgnix_client_body_total_timeout" => {
                one(n)?;
                s.settings.client_body_total_timeout = upload_timeout(&n.args[0])?;
            }
            "rgnix_connect" => {
                one(n)?;
                s.settings.connect_tunnel = policy::switch(&n.args[0])?;
            }
            "ssl_certificate" => {
                one(n)?;
                ensure!(context != "location", "TLS is not valid in location");
                s.cert = Some(resolve_asset_path(assets, base, &n.args[0]));
            }
            "ssl_certificate_key" => {
                one(n)?;
                ensure!(context != "location", "TLS is not valid in location");
                s.key = Some(resolve_asset_path(assets, base, &n.args[0]));
            }
            "ssl_protocols" => {
                ensure!(
                    context != "location" && !n.args.is_empty(),
                    "ssl_protocols is not valid in location and requires TLSv1.2 and/or TLSv1.3"
                );
                s.tls_policy.min_version =
                    Some(crate::tls_policy::TlsMinVersion::parse_protocols(&n.args)?);
                s.tls_policy.validate(false)?;
            }
            "ssl_ciphers" => {
                one(n)?;
                ensure!(
                    context != "location",
                    "ssl_ciphers is not valid in location"
                );
                let raw = n.args[0].trim();
                ensure!(
                    !raw.is_empty() && raw.len() <= 1024 && !raw.chars().any(char::is_control),
                    "invalid ssl_ciphers"
                );
                s.tls_policy.ciphers = Some(raw.to_owned());
                s.tls_policy.validate(false)?;
            }
            "ssl_pqc" => {
                one(n)?;
                ensure!(context != "location", "ssl_pqc is not valid in location");
                s.tls_policy.pqc = crate::tls_policy::PqcMode::parse(&n.args[0])?;
                s.tls_policy.validate(false)?;
            }
            "ssl_ecdh_curve" => {
                one(n)?;
                ensure!(
                    context != "location",
                    "ssl_ecdh_curve is not valid in location"
                );
                s.tls_policy.groups = crate::tls_policy::TlsPolicy::parse_groups_list(&n.args[0])?;
                s.tls_policy.validate(false)?;
            }
            "rgnix_acme" => {
                one(n)?;
                ensure!(
                    context != "location",
                    "rgnix_acme belongs in http or server"
                );
                s.acme_enabled = policy::switch(&n.args[0])?;
                if s.acme_enabled && s.acme.is_none() {
                    s.acme = Some(crate::acme::AcmeConfig::default());
                }
            }
            "rgnix_acme_directory"
            | "rgnix_acme_email"
            | "rgnix_acme_storage"
            | "rgnix_acme_challenge"
            | "rgnix_acme_key_type"
            | "rgnix_acme_dns_command"
            | "rgnix_acme_dns_webhook"
            | "rgnix_acme_dns_webhook_header"
            | "rgnix_acme_dns_webhook_token_file"
            | "rgnix_acme_eab_kid"
            | "rgnix_acme_eab_hmac_key"
            | "rgnix_acme_eab_hmac_key_file"
            | "rgnix_acme_domains"
            | "rgnix_acme_ca_certificate"
            | "rgnix_acme_check_interval"
            | "rgnix_acme_renew_before"
            | "rgnix_acme_poll_timeout"
            | "rgnix_acme_dns_propagation_delay"
            | "rgnix_acme_dns_command_timeout" => {
                ensure!(context == "http", "{} belongs in http", n.name);
                let acme = s.acme.get_or_insert_with(crate::acme::AcmeConfig::default);
                if n.name == "rgnix_acme_domains" {
                    ensure!(
                        !n.args.is_empty(),
                        "rgnix_acme_domains expects domain names"
                    );
                    acme.domains
                        .extend(n.args.iter().map(|d| d.to_ascii_lowercase()));
                } else {
                    one(n)?;
                    match n.name.as_str() {
                        "rgnix_acme_directory" => acme.directory = n.args[0].clone(),
                        "rgnix_acme_email" => acme.email = Some(n.args[0].clone()),
                        "rgnix_acme_storage" => {
                            acme.storage_dir = resolve_asset_path(assets, base, &n.args[0])
                        }
                        "rgnix_acme_challenge" => {
                            acme.challenge = crate::acme::ChallengeType::parse(&n.args[0])?
                        }
                        "rgnix_acme_key_type" => {
                            acme.key_type = crate::acme::CertKeyType::parse(&n.args[0])?
                        }
                        "rgnix_acme_dns_command" => {
                            acme.dns_command = Some(resolve_asset_path(assets, base, &n.args[0]))
                        }
                        "rgnix_acme_dns_webhook_header" => {
                            acme.dns_webhook_header = Some(n.args[0].clone())
                        }
                        "rgnix_acme_dns_webhook_token_file" => {
                            let path = resolve_asset_path(assets, base, &n.args[0]);
                            acme.dns_webhook_token =
                                Some(read_asset_string(assets, &path)?.trim().to_owned());
                        }
                        "rgnix_acme_eab_kid" => acme.eab_kid = Some(n.args[0].clone()),
                        "rgnix_acme_eab_hmac_key" => acme.eab_hmac_key = Some(n.args[0].clone()),
                        "rgnix_acme_eab_hmac_key_file" => {
                            let path = resolve_asset_path(assets, base, &n.args[0]);
                            acme.eab_hmac_key =
                                Some(read_asset_string(assets, &path)?.trim().to_owned());
                        }
                        "rgnix_acme_ca_certificate" => {
                            let path = resolve_asset_path(assets, base, &n.args[0]);
                            acme.ca_pem = Some(read_asset_string(assets, &path)?);
                        }
                        "rgnix_acme_check_interval" => {
                            let secs = duration(&n.args[0])?.as_secs();
                            ensure!(
                                (30..=7 * 86_400).contains(&secs),
                                "rgnix_acme_check_interval must be 30s..7d"
                            );
                            acme.check_interval_secs = secs;
                        }
                        "rgnix_acme_renew_before" => {
                            let secs = duration(&n.args[0])?.as_secs();
                            ensure!(
                                (60..=180 * 86_400).contains(&secs),
                                "rgnix_acme_renew_before must be 1m..180d"
                            );
                            acme.renew_before_secs = Some(secs);
                        }
                        "rgnix_acme_poll_timeout" => {
                            let secs = duration(&n.args[0])?.as_secs();
                            ensure!(
                                (5..=1800).contains(&secs),
                                "rgnix_acme_poll_timeout must be 5s..30m"
                            );
                            acme.poll_timeout_secs = Some(secs);
                        }
                        "rgnix_acme_dns_propagation_delay" => {
                            let secs = duration(&n.args[0])?.as_secs();
                            ensure!(
                                secs <= 600,
                                "rgnix_acme_dns_propagation_delay must be <= 10m"
                            );
                            acme.dns_propagation_delay_secs = Some(secs);
                        }
                        "rgnix_acme_dns_command_timeout" => {
                            let secs = duration(&n.args[0])?.as_secs();
                            ensure!(
                                (5..=600).contains(&secs),
                                "rgnix_acme_dns_command_timeout must be 5s..10m"
                            );
                            acme.dns_command_timeout_secs = Some(secs);
                        }
                        _ => acme.dns_webhook = Some(n.args[0].clone()),
                    }
                }
            }
            "http2" => {
                one(n)?;
                ensure!(context != "location", "http2 is not valid in location");
                s.http2 = policy::switch(&n.args[0])?;
            }
            "http3" => {
                one(n)?;
                ensure!(
                    n.args[0] != "on" || cfg!(feature = "http3"),
                    "HTTP/3 requires the http3 build feature"
                );
                ensure!(context != "location", "http3 belongs in http or server");
                s.settings.http3 = policy::switch(&n.args[0])?;
            }
            "rgnix_script" => {
                one(n)?;
                ensure!(
                    context != "http",
                    "rgnix_script belongs to server or location"
                );
                s.script =
                    (n.args[0] != "off").then(|| resolve_asset_path(assets, base, &n.args[0]));
            }
            "rgnix_script_config" => {
                one(n)?;
                ensure!(
                    context != "http",
                    "rgnix_script_config belongs to server or location"
                );
                let arg = &n.args[0];
                s.script_config = if arg == "off" {
                    None
                } else if arg.starts_with('{') || arg.starts_with('[') {
                    Some(ScriptConfigInput::Inline(arg.clone()))
                } else {
                    Some(ScriptConfigInput::File(resolve_asset_path(
                        assets, base, arg,
                    )))
                };
            }
            "rgnix_script_metrics" => {
                ensure!(
                    context != "http" && !n.args.is_empty(),
                    "rgnix_script_metrics expects metric names in server or location"
                );
                s.script_metrics = n.args.clone();
            }
            "rgnix_script_fuel" => {
                one(n)?;
                ensure!(
                    context != "http",
                    "rgnix_script_fuel belongs to server or location"
                );
                let fuel: u64 = n.args[0].parse().context("invalid rgnix_script_fuel")?;
                ensure!(
                    (10_000..=crate::script::config::MAX_V2_FUEL).contains(&fuel),
                    "rgnix_script_fuel must be 10000..={}",
                    crate::script::config::MAX_V2_FUEL
                );
                s.script_fuel = Some(fuel);
            }
            "access_log" => {
                ensure!(
                    (1..=2).contains(&n.args.len())
                        && n.args.get(1).is_none_or(|v| v == "combined" || v == "json"),
                    "access_log expects path [combined|json] or off"
                );
                s.settings.log_policy.json = n.args.get(1).is_some_and(|v| v == "json");
                s.settings.access_log = if n.args[0] == "off" {
                    None
                } else {
                    Some(base.join(&n.args[0]))
                };
            }
            "rgnix_log_rotation" => {
                ensure!(context == "http", "rgnix_log_rotation belongs in http");
                s.log_rotation = crate::logging::Rotation::parse(&n.args)?;
            }
            "error_log" => {
                ensure!(
                    context == "http" && (1..=2).contains(&n.args.len()),
                    "error_log expects path [level] in http"
                );
                let level = n.args.get(1).map(String::as_str).unwrap_or("error");
                ensure!(
                    ["error", "warn", "info", "debug"].contains(&level),
                    "error_log level must be error/warn/info/debug"
                );
                let path = if n.args[0] == "stderr" {
                    PathBuf::from("stderr")
                } else {
                    base.join(&n.args[0])
                };
                s.error_log = Some(crate::logging::ErrorOutput::open(&path, level)?);
            }
            _ => bail!("unsupported directive {} in {context}", n.name),
        }
        Ok(())
    })();
    result.with_context(|| n.source.clone())
}

pub fn validate_variables(value: &str) -> Result<()> {
    let mut rest = value;
    while let Some(i) = rest.find('$') {
        rest = &rest[i + 1..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let variable = &rest[..end];
        ensure!(
            matches!(
                variable,
                "host"
                    | "http_host"
                    | "scheme"
                    | "request_uri"
                    | "uri"
                    | "args"
                    | "request_method"
                    | "remote_addr"
                    | "realip_remote_addr"
                    | "proxy_host"
                    | "upstream_cache_status"
                    | "proxy_add_x_forwarded_for"
                    | "ssl_protocol"
                    | "ssl_cipher"
                    | "ssl_curve"
            ) || variable.starts_with("http_") && variable.len() > 5,
            "unsupported variable ${variable}"
        );
        rest = &rest[end..];
    }
    Ok(())
}

pub fn validate_host(host: &str) -> Result<()> {
    let plain = host.strip_prefix("*.").unwrap_or(host);
    ensure!(
        !plain.is_empty()
            && plain
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-._".contains(&c)),
        "unsupported server_name {host}"
    );
    Ok(())
}
fn block(n: &Directive) -> Result<&[Directive]> {
    n.children
        .as_deref()
        .with_context(|| format!("{}: {} requires a block", n.source, n.name))
}
fn leaf(n: &Directive) -> Result<()> {
    ensure!(
        n.children.is_none(),
        "{}: {} does not take a block",
        n.source,
        n.name
    );
    Ok(())
}
fn one(n: &Directive) -> Result<()> {
    ensure!(
        n.args.len() == 1,
        "{}: {} expects one argument",
        n.source,
        n.name
    );
    Ok(())
}
fn parse_listen(n: &Directive) -> Result<(SocketAddr, bool, bool, bool)> {
    leaf(n)?;
    ensure!(!n.args.is_empty(), "{}: missing listen address", n.source);
    let address = if let Ok(port) = n.args[0].parse::<u16>() {
        SocketAddr::from(([0, 0, 0, 0], port))
    } else {
        n.args[0].parse().with_context(|| n.source.clone())?
    };
    for option in &n.args[1..] {
        ensure!(
            matches!(option.as_str(), "ssl" | "default_server" | "proxy_protocol"),
            "{}: unsupported listen option {option}",
            n.source
        );
    }
    Ok((
        address,
        n.args.iter().any(|s| s == "ssl"),
        n.args.iter().any(|s| s == "default_server"),
        n.args.iter().any(|s| s == "proxy_protocol"),
    ))
}
pub(crate) fn size(s: &str) -> Result<u64> {
    let (n, multiplier) = match s.as_bytes().last() {
        Some(b'k' | b'K') => (&s[..s.len() - 1], 1024),
        Some(b'm' | b'M') => (&s[..s.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    n.parse::<u64>()?
        .checked_mul(multiplier)
        .context("size overflow")
}
pub(crate) fn upload_timeout(s: &str) -> Result<Duration> {
    let timeout = duration(s)?;
    ensure!(
        timeout <= Duration::from_secs(86400),
        "upload timeout must be 0..=24h"
    );
    Ok(timeout)
}
pub(crate) fn duration(s: &str) -> Result<Duration> {
    let (n, multiplier) = if let Some(n) = s.strip_suffix("ms") {
        (n, 1)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1000)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_000)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3_600_000)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400_000)
    } else {
        (s, 1000)
    };
    Ok(Duration::from_millis(
        n.parse::<u64>()?
            .checked_mul(multiplier)
            .context("duration overflow")?,
    ))
}

#[cfg(test)]
mod pqc_tests {
    use super::*;
    use crate::tls_policy::{KxGroup, PqcMode};

    fn self_signed_files(dir: &Path) -> (PathBuf, PathBuf) {
        let (cert, key, _) =
            crate::certificates::test_self_signed("localhost", &["localhost"], &[], 1);
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.to_pem().unwrap()).unwrap();
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (cert_path, key_path)
    }

    #[test]
    fn parses_pqc_directives_and_enforces_cross_engine_and_port_consistency() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = self_signed_files(dir.path());
        let tls = format!(
            "ssl_certificate {}; ssl_certificate_key {};",
            cert.display(),
            key.display()
        );
        let write_conf = |name: &str, http_body: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("events {{}}\nhttp {{\n{http_body}\n}}\n")).unwrap();
            path
        };
        let conf = write_conf(
            "nginx.conf",
            &format!(
                "ssl_pqc required; ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;\n\
                 upstream up {{ server 127.0.0.1:8443; }}\n\
                 server {{ listen 127.0.0.1:8443 ssl; {tls} add_header X-Curve $ssl_curve;\n\
                   location / {{ proxy_pass https://up; proxy_ssl_pqc off; proxy_ssl_groups X25519:P-256; }} }}"
            ),
        );
        let compiler = Compiler::new().unwrap();
        let snap = load(&conf, &compiler, 1).unwrap();
        assert_eq!(snap.listeners[0].tls_policy.pqc, PqcMode::Required);
        assert_eq!(
            snap.listeners[0].tls_policy.groups,
            Some(vec![KxGroup::X25519MLKEM768, KxGroup::SecP256r1MLKEM768])
        );
        let route = &snap.hosts[0].routes[0];
        assert_eq!(route.settings.upstream.tls_policy.pqc, PqcMode::Disabled);
        assert_eq!(
            route.settings.upstream.tls_policy.groups,
            Some(vec![KxGroup::X25519, KxGroup::SecP256r1])
        );
        let diag = crate::diagnostics::describe(&snap);
        assert!(diag["tls"]["rustls_pqc_capable"].as_bool().unwrap());

        // Mismatched ssl_pqc across shared-port server blocks must fail.
        let conflict_conf = write_conf(
            "conflict.conf",
            &format!(
                "server {{ listen 127.0.0.1:8443 ssl; ssl_pqc required; {tls} return 200 a; }}\n\
                 server {{ listen 127.0.0.1:8443 ssl; server_name alt.test; ssl_pqc off; {tls} return 200 b; }}"
            ),
        );
        assert!(load(&conflict_conf, &compiler, 1).is_err());

        // Unified rustls + aws-lc-rs supports SecP384r1MLKEM1024 natively on HTTP/3 as well,
        // while inconsistent PQC-required + classical-only curves are still rejected cleanly.
        #[cfg(feature = "http3")]
        {
            let h3_p384 = write_conf(
                "h3_p384.conf",
                &format!(
                    "server {{ listen 127.0.0.1:8443 ssl; http3 on; ssl_ecdh_curve SecP384r1MLKEM1024:X25519; {tls} return 200 ok; }}"
                ),
            );
            assert!(load(&h3_p384, &compiler, 1).is_ok());

            let h3_invalid_pqc = write_conf(
                "h3_invalid_pqc.conf",
                &format!(
                    "server {{ listen 127.0.0.1:8443 ssl; http3 on; ssl_pqc required; ssl_ecdh_curve X25519; {tls} return 200 ok; }}"
                ),
            );
            assert!(load(&h3_invalid_pqc, &compiler, 1).is_err());
        }
    }
}
