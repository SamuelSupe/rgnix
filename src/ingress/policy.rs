use super::Resources;
use crate::{backend, model::Settings};
use anyhow::{Context, Result, bail, ensure};
use kube::ResourceExt;
use std::{collections::BTreeMap, time::Duration};

pub(crate) const PASS: &str = "function on_request() return route.pass() end";

pub(crate) fn annotations(values: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    values
        .iter()
        .filter(|(k, _)| {
            k.starts_with("rgnix.io/")
                && k.as_str() != "rgnix.io/script"
                && k.as_str() != "rgnix.io/rolled-back-revision"
                && k.as_str() != super::release::PROGRESS
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
pub(crate) fn parse_listener_tls_policy(
    values: &BTreeMap<String, String>,
) -> Result<Option<crate::tls_policy::TlsPolicy>> {
    let pqc = values.get("rgnix.io/ssl-pqc");
    let groups = values.get("rgnix.io/ssl-groups");
    if pqc.is_none() && groups.is_none() {
        return Ok(None);
    }
    let mut policy = crate::tls_policy::TlsPolicy::default();
    if let Some(raw) = pqc {
        policy.pqc = crate::tls_policy::PqcMode::parse(raw)?;
    }
    if let Some(raw) = groups {
        policy.groups = crate::tls_policy::TlsPolicy::parse_groups_list(raw)?;
    }
    policy.validate(false)?;
    Ok(Some(policy))
}

pub(crate) fn parse(
    values: &BTreeMap<String, String>,
) -> Result<(Settings, backend::Options, bool)> {
    let mut settings = Settings {
        body_policy: crate::body::BodyPolicy::from_annotations(values)?,
        ..Settings::default()
    };
    let mut upstream = backend::Options::default();
    let mut tls = false;
    let mut health_interval: Option<Duration> = None;
    let mut health_timeout: Option<Duration> = None;
    let mut health_status: Option<u16> = None;
    let mut gzip_level: Option<u32> = None;
    let mut brotli_level: Option<u32> = None;
    for (key, value) in values {
        ensure!(value.len() <= 8192, "annotation {key} exceeds 8 KiB");
        let Some(key) = key.strip_prefix("rgnix.io/") else {
            continue;
        };
        match key {
            "script" | "request-body" | "request-body-timeout" | "rolled-back-revision" => {}
            "traffic-policy" => {
                let traffic = crate::rollout::Policy::parse(value)?;
                for service in traffic.services() {
                    auth_service(&format!("{service}/"))?;
                }
            }
            "client-body-total-timeout" => {
                settings.client_body_total_timeout = crate::config::upload_timeout(value)?;
            }
            "client-max-body-size" => {
                settings.max_body = crate::config::size(value)?;
                ensure!(
                    settings.max_body <= 1024 * 1024 * 1024 * 1024,
                    "body limit exceeds 1 TiB"
                );
            }
            "proxy-connect-timeout"
            | "proxy-read-timeout"
            | "proxy-send-timeout"
            | "keepalive-timeout" => {
                let time = crate::config::duration(value)?;
                ensure!(
                    time <= Duration::from_secs(86400)
                        && (key == "keepalive-timeout" || !time.is_zero()),
                    "timeout must be positive and at most 24h"
                );
                match key {
                    "proxy-connect-timeout" => settings.connect_timeout = time,
                    "proxy-read-timeout" => settings.read_timeout = time,
                    "proxy-send-timeout" => settings.write_timeout = time,
                    _ => settings.keepalive = time,
                }
            }
            "log-format" => {
                ensure!(
                    matches!(value.as_str(), "combined" | "json"),
                    "log-format expects combined/json"
                );
                settings.log_policy.json = value == "json";
            }
            "log-query" | "log-client" | "log-referer" => {
                ensure!(
                    matches!(value.as_str(), "on" | "off"),
                    "log policy expects on/off"
                );
                match key {
                    "log-query" => settings.log_policy.query = value == "on",
                    "log-client" => settings.log_policy.client = value == "on",
                    _ => settings.log_policy.referer = value == "on",
                }
            }
            "log-redact" | "log-fields" => {
                let names = value.split(',').map(|s| s.trim().to_owned()).collect();
                if key == "log-redact" {
                    settings.log_policy.redact = names;
                } else {
                    settings.log_policy.fields = names;
                }
                settings.log_policy.validate_fields()?;
            }
            "ssl-redirect" => {
                settings.https_redirect_port = match value.as_str() {
                    "true" | "on" => Some(443),
                    "false" | "off" => None,
                    _ => bail!("ssl-redirect expects true/false"),
                };
            }
            "https-port" => {}
            "access-log" => {
                settings.access_log = match value.as_str() {
                    "on" => Some("/dev/stdout".into()),
                    "off" => None,
                    _ => bail!("access-log expects on/off"),
                }
            }
            "backend-protocol" => {
                tls = match value.as_str() {
                    "HTTP" | "GRPC" => false,
                    "HTTPS" | "GRPCS" => true,
                    _ => bail!("backend-protocol expects HTTP, HTTPS, GRPC or GRPCS"),
                };
                if value.starts_with("GRPC") {
                    settings.upstream.protocol = crate::upstream::Protocol::Http2;
                }
            }
            "upstream-http-version" => {
                settings.upstream.protocol = crate::upstream::Protocol::parse(value)?
            }
            "upstream-server-name" => {
                crate::upstream::validate_server_name(value)?;
                settings.upstream.server_name = Some(value.clone());
            }
            "proxy-ssl-pqc" => {
                settings.upstream.tls_policy.pqc = crate::tls_policy::PqcMode::parse(value)?;
            }
            "proxy-ssl-groups" => {
                settings.upstream.tls_policy.groups =
                    crate::tls_policy::TlsPolicy::parse_groups_list(value)?;
            }
            "ssl-pqc" => {
                let _ = crate::tls_policy::PqcMode::parse(value)?;
            }
            "ssl-groups" => {
                let _ = crate::tls_policy::TlsPolicy::parse_groups_list(value)?;
            }
            "upstream-ca-secret" => {
                ensure!(valid_name(value), "CA Secret must be a same-namespace name");
            }
            "jwt-secret" | "client-ca-secret" | "upstream-client-secret" => {
                ensure!(valid_name(value), "Secret must be a same-namespace name");
            }
            "jwt-issuer" | "jwt-audience" => {
                ensure!(
                    !value.is_empty() && value.len() <= 1024,
                    "JWT issuer/audience required and at most 1024 bytes"
                );
            }
            "jwt-algorithm" => {
                ensure!(
                    crate::security::jwt::is_supported_algorithm(value),
                    "unsupported JWT algorithm {value} (expected RS256/RS384/RS512/PS256/PS384/PS512/ES256/ES384/EdDSA)"
                );
            }
            "verify-client" => {
                settings.security.mtls.mode = match value.as_str() {
                    "on" => crate::security::mtls::Mode::Required,
                    "optional" => crate::security::mtls::Mode::Optional,
                    _ => bail!("verify-client expects on or optional"),
                };
            }
            "auth-service" => {
                auth_service_with_scheme(value)?;
            }
            "auth-timeout" => {
                let timeout = crate::config::duration(value)?;
                ensure!(
                    !timeout.is_zero() && timeout <= Duration::from_secs(30),
                    "auth timeout must be 1ms..30s"
                );
            }
            "auth-response-headers" => {
                let auth = crate::security::External {
                    url: "http://auth/".into(),
                    timeout: Duration::from_secs(3),
                    response_headers: value
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    ..Default::default()
                };
                auth.validate()?;
            }
            "auth-method" => {
                ensure!(
                    matches!(
                        value.trim().to_ascii_uppercase().as_str(),
                        "GET" | "POST" | "HEAD"
                    ),
                    "auth-method expects GET, POST, or HEAD"
                );
            }
            "auth-forward-headers" => {
                let auth = crate::security::External {
                    url: "http://auth/".into(),
                    timeout: Duration::from_secs(3),
                    forward_headers: value
                        .split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    ..Default::default()
                };
                auth.validate()?;
            }
            "auth-ca-secret" => {
                ensure!(
                    crate::tenancy::dns_subdomain_name(value.trim()),
                    "invalid auth-ca-secret name"
                );
            }
            "auth-server-name" => {
                crate::upstream::validate_server_name(value.trim())?;
            }
            "balance" => {
                upstream.balance = backend::Balance::parse(value)?;
            }
            "backend-max-inflight" => upstream.max_inflight = value.parse()?,
            "health-path" => {
                upstream.health = Some(backend::HealthCheck {
                    path: value.clone(),
                    interval: Duration::from_secs(10),
                    timeout: Duration::from_secs(1),
                    status: 200,
                    ..Default::default()
                })
            }
            "health-interval" => {
                health_interval = Some(crate::config::duration(value)?);
            }
            "health-timeout" => {
                health_timeout = Some(crate::config::duration(value)?);
            }
            "health-status" => {
                let code: u16 = value.parse().context("invalid health-status")?;
                ensure!(
                    (100..=599).contains(&code),
                    "health-status must be 100..=599"
                );
                health_status = Some(code);
            }
            "limit-rate" | "limit-conn" => {
                let args: Vec<_> = value.split_whitespace().collect();
                ensure!(!args.is_empty(), "empty traffic policy");
                if value == "off" {
                    continue;
                }
                let limit = args[0].parse()?;
                let mut selector = crate::traffic::Key::Ip;
                let mut burst = limit;
                let mut scope = crate::traffic::RateScope::Local;
                for arg in &args[1..] {
                    if let Some(v) = arg.strip_prefix("key=") {
                        selector = crate::traffic::Key::parse(v)?;
                    } else if let Some(v) = arg.strip_prefix("burst=") {
                        ensure!(key == "limit-rate", "burst is only valid for rate limits");
                        burst = v.parse()?;
                    } else if let Some(v) = arg.strip_prefix("scope=") {
                        ensure!(key == "limit-rate", "scope is only valid for rate limits");
                        scope = crate::traffic::RateScope::parse(v)?;
                    } else {
                        bail!("unknown traffic option {arg}");
                    }
                }
                if key == "limit-rate" {
                    settings.traffic.rate = Some(crate::traffic::Rate {
                        per_second: limit,
                        burst,
                        key: selector,
                        scope,
                    });
                } else {
                    settings.traffic.concurrency = Some(crate::traffic::Concurrency {
                        limit,
                        key: selector,
                    });
                }
            }
            "allow-cidrs" => {
                for network in value.split(',') {
                    settings.identity.access.push(crate::identity::AccessRule {
                        network: Some(crate::identity::network(network.trim())?),
                        allow: true,
                    });
                }
                settings.identity.access.push(crate::identity::AccessRule {
                    network: None,
                    allow: false,
                });
            }
            "compression" => {
                match value.as_str() {
                    "off" => {}
                    "gzip" => settings.compression.gzip = 1,
                    "br" => settings.compression.brotli = 4,
                    "gzip br" | "br gzip" => {
                        settings.compression.gzip = 1;
                        settings.compression.brotli = 4;
                    }
                    _ => bail!("compression expects off, gzip, br or gzip br"),
                };
            }
            "gzip-level" => {
                let level: u32 = value.parse().context("invalid gzip-level")?;
                ensure!((1..=9).contains(&level), "gzip-level must be 1..=9");
                gzip_level = Some(level);
            }
            "brotli-level" => {
                let level: u32 = value.parse().context("invalid brotli-level")?;
                ensure!((1..=11).contains(&level), "brotli-level must be 1..=11");
                brotli_level = Some(level);
            }
            "external-rate-limit" => {
                if value == "off" {
                    settings.traffic.external_rate = None;
                } else {
                    let args: Vec<&str> = value.split_whitespace().collect();
                    let parsed = crate::traffic::ExternalRateLimit::parse_args(&args)?;
                    parsed.validate_kubernetes()?;
                    settings.traffic.external_rate = Some(parsed);
                }
            }
            "proxy-request-buffering" => {
                settings.proxy_request.configured = true;
                settings.proxy_request.buffering = parse_bool_switch(key, value)?;
            }
            "client-body-buffer-size" => {
                settings.proxy_request.buffer_size = crate::config::validate_buffer_size(value)?;
                settings.proxy_request.configured = true;
            }
            "proxy-next-upstream" => {
                let parts: Vec<&str> = value
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .collect();
                ensure!(!parts.is_empty(), "proxy-next-upstream requires conditions");
                ensure!(
                    !parts.contains(&"off") || parts.len() == 1,
                    "off cannot be combined with retry conditions"
                );
                settings.proxy_request.configured = true;
                settings.proxy_request.next.clear();
                for cond in parts {
                    if cond != "off" {
                        crate::config::validate_next_upstream(cond)?;
                        settings.proxy_request.next.insert(cond.to_owned());
                    }
                }
            }
            "proxy-next-upstream-tries" => {
                settings.proxy_request.tries = crate::config::validate_retry_tries(value.parse()?)?;
                settings.proxy_request.configured = true;
            }
            "proxy-next-upstream-timeout" => {
                settings.proxy_request.configured = true;
                settings.proxy_request.timeout = crate::config::duration(value)?;
            }
            "proxy-buffering" => {
                settings.proxy.configured = true;
                settings.proxy.buffering = parse_bool_switch(key, value)?;
            }
            "proxy-cache-valid" => {
                settings.proxy.configured = true;
                settings.proxy.cache = Some("controller".into());
                settings.proxy.valid.clear();
                for entry in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if let Some((code_str, dur_str)) = entry.split_once('=') {
                        insert_cache_valid(
                            &mut settings.proxy.valid,
                            code_str.trim(),
                            dur_str.trim(),
                        )?;
                    } else {
                        let dur = crate::config::duration(entry)?;
                        for code in [200u16, 301, 302] {
                            settings.proxy.valid.insert(code, dur);
                        }
                    }
                }
            }
            "proxy-cache-key" => {
                crate::config::validate_cache_key(value, 2048)?;
                settings.proxy.configured = true;
                settings.proxy.key = value.clone();
            }
            "proxy-cache-lock" => {
                settings.proxy.configured = true;
                settings.proxy.lock = parse_bool_switch(key, value)?;
            }
            "proxy-cache-lock-timeout" => {
                settings.proxy.lock_timeout = crate::config::validate_cache_lock_timeout(value)?;
                settings.proxy.configured = true;
            }
            "proxy-cache-use-stale" => {
                let parts: Vec<&str> = value
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .collect();
                settings.proxy.configured = true;
                settings.proxy.stale.clear();
                for cond in parts {
                    if cond != "off" {
                        crate::config::validate_cache_stale(cond)?;
                        settings.proxy.stale.push(cond.to_owned());
                    }
                }
            }
            _ => bail!("unsupported rgnix annotation {key}"),
        }
    }
    if let Some(health) = upstream.health.as_mut() {
        if let Some(interval) = health_interval {
            health.interval = interval;
        }
        if let Some(timeout) = health_timeout {
            health.timeout = timeout;
        }
        if let Some(status) = health_status {
            health.status = status;
        }
    } else if health_interval.is_some() || health_timeout.is_some() || health_status.is_some() {
        bail!("health-interval/health-timeout/health-status require rgnix.io/health-path");
    }
    if let Some(level) = gzip_level
        && settings.compression.gzip > 0
    {
        settings.compression.gzip = level;
    }
    if let Some(level) = brotli_level
        && settings.compression.brotli > 0
    {
        settings.compression.brotli = level;
    }
    if let Some(port) = values.get("rgnix.io/https-port") {
        let port: u16 = port.parse()?;
        ensure!(
            port > 0 && settings.https_redirect_port.is_some(),
            "https-port requires ssl-redirect and a nonzero port"
        );
        settings.https_redirect_port = Some(port);
    }
    settings.upstream.tls_policy.validate(false)?;
    let _ = parse_listener_tls_policy(values)?;
    settings.traffic.validate()?;
    settings.identity.validate()?;
    upstream.validate()?;
    if values.contains_key("rgnix.io/jwt-secret") {
        ensure!(
            values.contains_key("rgnix.io/jwt-issuer")
                && values.contains_key("rgnix.io/jwt-audience"),
            "JWT requires jwt-issuer and jwt-audience"
        );
    }
    if values.contains_key("rgnix.io/client-ca-secret")
        && !values.contains_key("rgnix.io/verify-client")
    {
        settings.security.mtls.mode = crate::security::mtls::Mode::Required;
    }
    ensure!(
        settings.security.mtls.mode == crate::security::mtls::Mode::Off
            || values.contains_key("rgnix.io/client-ca-secret"),
        "client verification requires client-ca-secret"
    );
    if values
        .get("rgnix.io/backend-protocol")
        .is_some_and(|v| v.starts_with("GRPC"))
    {
        ensure!(
            settings.upstream.protocol == crate::upstream::Protocol::Http2,
            "gRPC requires upstream HTTP/2"
        );
    }
    Ok((settings, upstream, tls))
}

pub(crate) fn bind_controller_storage(
    settings: &mut Settings,
    cache_zone: Option<&crate::cache::ZoneConfig>,
    upload_temp_dir: Option<&std::path::Path>,
) -> Result<()> {
    if let Some(dir) = upload_temp_dir {
        settings.proxy_request.temp_path = dir.to_path_buf();
    }
    if settings.proxy.cache.is_some() && settings.proxy.zone.is_none() {
        let zone = cache_zone
            .context("route enables proxy caching, but controller has no --cache-dir configured")?;
        settings.proxy.cache = Some(zone.name.clone());
        settings.proxy.zone = Some(zone.clone());
    }
    // Controller pods may have a read-only rootfs. Only an explicit policy
    // backed by a mounted cache directory can spill response buffers to disk.
    if let Some(zone) = cache_zone.filter(|_| settings.proxy.configured) {
        settings.proxy.temp_path = zone.path.join(".response-spool");
    } else {
        settings.proxy.buffering &= settings.proxy.configured;
        settings.proxy.max_temp_file_size = 0;
    }
    Ok(())
}

pub(crate) fn apply_resources(
    settings: &mut Settings,
    values: &BTreeMap<String, String>,
    resources: &Resources,
    backends: &super::BackendResources<'_>,
    namespace: &str,
) -> Result<()> {
    if let Some(name) = values.get("rgnix.io/upstream-ca-secret") {
        let pem = secret_indexed(resources, backends, namespace, name, "ca.crt")?;
        settings.upstream.set_ca(String::from_utf8(pem.to_vec())?)?;
    }
    if let Some(name) = values.get("rgnix.io/upstream-client-secret") {
        settings.upstream.set_identity(
            String::from_utf8(
                secret_indexed(resources, backends, namespace, name, "tls.crt")?.to_vec(),
            )?,
            String::from_utf8(
                secret_indexed(resources, backends, namespace, name, "tls.key")?.to_vec(),
            )?,
        )?;
    }
    if let Some(name) = values.get("rgnix.io/client-ca-secret") {
        settings.security.mtls.set_ca(String::from_utf8(
            secret_indexed(resources, backends, namespace, name, "ca.crt")?.to_vec(),
        )?)?;
    }
    if let Some(name) = values.get("rgnix.io/jwt-secret") {
        let bytes = secret_indexed(resources, backends, namespace, name, "jwks.json")?;
        let spec = crate::security::jwt::Spec {
            source: format!("secret:{namespace}/{name}"),
            issuer: values
                .get("rgnix.io/jwt-issuer")
                .cloned()
                .context("JWT issuer missing")?,
            audience: values
                .get("rgnix.io/jwt-audience")
                .cloned()
                .context("JWT audience missing")?,
            algorithm: values
                .get("rgnix.io/jwt-algorithm")
                .cloned()
                .unwrap_or("RS256".into()),
        };
        settings.security.jwt = Some(crate::security::jwt::Jwt::from_bytes(spec, bytes)?);
    }
    if let Some(value) = values.get("rgnix.io/auth-service") {
        let (service, path, use_tls) = auth_service_with_scheme(value)?;
        let (backend, warning) = backends.resolve(namespace, &service);
        ensure!(warning.is_none(), "auth Service unavailable");
        ensure!(
            !backend.endpoints.is_empty(),
            "auth Service has no ready endpoints"
        );
        let endpoints = backend.endpoints.iter().map(|e| e.address).collect();
        let address = backend.endpoints[0].address;
        let server_name = if use_tls {
            let name = values
                .get("rgnix.io/auth-server-name")
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|| backend.hostname.clone());
            Some(name)
        } else {
            None
        };
        let ca_pem = if let Some(secret_name) = values.get("rgnix.io/auth-ca-secret") {
            let bytes =
                secret_indexed(resources, backends, namespace, secret_name.trim(), "ca.crt")
                    .with_context(|| format!("auth-ca-secret {secret_name} missing ca.crt"))?;
            Some(String::from_utf8(bytes.to_vec()).context("auth-ca-secret ca.crt must be UTF-8")?)
        } else {
            None
        };
        let url = if let Some(sn) = &server_name {
            format!("https://{sn}:{}{path}", address.port())
        } else {
            format!("http://{address}{path}")
        };
        let auth = crate::security::External {
            url,
            endpoints,
            pool: Some(std::sync::Arc::new(backend)),
            timeout: values
                .get("rgnix.io/auth-timeout")
                .map(|v| crate::config::duration(v))
                .transpose()?
                .unwrap_or(Duration::from_secs(3)),
            response_headers: values
                .get("rgnix.io/auth-response-headers")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            method: values
                .get("rgnix.io/auth-method")
                .map(|v| v.trim().to_ascii_uppercase()),
            forward_headers: values
                .get("rgnix.io/auth-forward-headers")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            server_name,
            ca_pem,
        };
        auth.validate()?;
        settings.security.external = Some(auth);
    }
    Ok(())
}
pub(crate) fn auth_service_with_scheme(
    value: &str,
) -> Result<(
    k8s_openapi::api::networking::v1::IngressServiceBackend,
    String,
    bool,
)> {
    let (use_tls, rest) = if let Some(r) = value.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = value.strip_prefix("http://") {
        (false, r)
    } else {
        (false, value)
    };
    let (svc, path) = auth_service(rest)?;
    Ok((svc, path, use_tls))
}
pub(crate) fn auth_service(
    value: &str,
) -> Result<(
    k8s_openapi::api::networking::v1::IngressServiceBackend,
    String,
)> {
    let (authority, path) = value
        .split_once('/')
        .context("auth-service expects name:port/path")?;
    let (name, port) = authority
        .split_once(':')
        .context("auth-service expects name:port/path")?;
    ensure!(
        valid_name(name)
            && !port.is_empty()
            && !path.contains(['?', '#', '\r', '\n'])
            && path.len() <= 1024,
        "invalid auth Service reference"
    );
    let port = if port.bytes().all(|b| b.is_ascii_digit()) {
        ensure!(
            !port.starts_with('0'),
            "numeric auth port must be canonical without leading zeros"
        );
        let number = port.parse::<u16>().context("invalid numeric auth port")?;
        ensure!(number > 0, "auth port cannot be zero");
        k8s_openapi::api::networking::v1::ServiceBackendPort {
            name: None,
            number: Some(i32::from(number)),
        }
    } else {
        ensure!(valid_name(port), "invalid named auth port");
        k8s_openapi::api::networking::v1::ServiceBackendPort {
            name: Some(port.into()),
            number: None,
        }
    };
    Ok((
        k8s_openapi::api::networking::v1::IngressServiceBackend {
            name: name.into(),
            port: Some(port),
        },
        format!("/{path}"),
    ))
}
pub(crate) fn dependencies(
    values: &BTreeMap<String, String>,
    namespace: &str,
    services: &mut std::collections::BTreeSet<(String, String)>,
    secrets: &mut std::collections::BTreeSet<(String, String)>,
) {
    if let Some(value) = values.get("rgnix.io/traffic-policy")
        && let Ok(policy) = crate::rollout::Policy::parse(value)
    {
        for reference in policy.services() {
            if let Ok((backend, _)) = auth_service(&format!("{reference}/")) {
                services.insert((namespace.into(), backend.name));
            }
        }
    }
    for key in [
        "upstream-ca-secret",
        "upstream-client-secret",
        "client-ca-secret",
        "jwt-secret",
        "auth-ca-secret",
    ] {
        if let Some(name) = values.get(&format!("rgnix.io/{key}")) {
            secrets.insert((namespace.into(), name.clone()));
        }
    }
    if let Some(value) = values.get("rgnix.io/auth-service")
        && let Ok((backend, _, _)) = auth_service_with_scheme(value)
    {
        services.insert((namespace.into(), backend.name));
    }
    if let Some(value) = values.get("rgnix.io/external-rate-limit")
        && value != "off"
    {
        let args: Vec<&str> = value.split_whitespace().collect();
        if let Ok(parsed) = crate::traffic::ExternalRateLimit::parse_args(&args)
            && let Ok(targets) = parsed.k8s_service_targets()
        {
            for (target_ns, svc) in targets {
                services.insert((target_ns, svc));
            }
        }
    }
}
fn parse_bool_switch(name: &str, value: &str) -> Result<bool> {
    match value {
        "on" | "true" => Ok(true),
        "off" | "false" => Ok(false),
        _ => bail!("{name} expects on or off"),
    }
}

pub(crate) fn insert_cache_valid(
    valid: &mut BTreeMap<u16, Duration>,
    code_str: &str,
    dur_str: &str,
) -> Result<()> {
    let dur = crate::config::duration(dur_str)?;
    if code_str == "any" {
        for code in [200u16, 301, 302, 307, 308, 404] {
            valid.insert(code, dur);
        }
    } else {
        let code: u16 = code_str.parse().context("invalid cache status code")?;
        ensure!(
            (200..=599).contains(&code),
            "cache status code must be 200..=599"
        );
        valid.insert(code, dur);
    }
    Ok(())
}

pub(crate) fn secret_indexed<'a>(
    resources: &'a Resources,
    backends: &super::BackendResources<'a>,
    namespace: &str,
    name: &str,
    key: &str,
) -> Result<&'a [u8]> {
    if let Some(found) = backends.secret(namespace, name) {
        return found
            .data
            .as_ref()
            .and_then(|d| d.get(key))
            .map(|v| v.0.as_slice())
            .with_context(|| format!("Secret {namespace}/{name} key {key} unavailable"));
    }
    secret(resources, namespace, name, key)
}

pub(crate) fn secret<'a>(
    resources: &'a Resources,
    namespace: &str,
    name: &str,
    key: &str,
) -> Result<&'a [u8]> {
    resources
        .secrets
        .iter()
        .find(|s| s.namespace().as_deref() == Some(namespace) && s.name_any() == name)
        .and_then(|s| s.data.as_ref()?.get(key))
        .map(|v| v.0.as_slice())
        .with_context(|| format!("Secret {namespace}/{name} key {key} unavailable"))
}
pub(crate) fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
}
