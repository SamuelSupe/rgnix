use super::spec::Spec;
use crate::{backend, model::Settings, traffic};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, time::Duration};

pub(super) fn apply_spec_fields(
    spec: &Spec,
    settings: &mut Settings,
    upstream: &mut backend::Options,
    cache_zone: Option<&crate::cache::ZoneConfig>,
    upload_temp_dir: Option<&std::path::Path>,
) -> Result<()> {
    if let Some(rl) = &spec.rate_limit {
        if let Some(local) = &rl.local {
            settings.traffic.rate = Some(traffic::Rate {
                per_second: local.requests_per_second,
                burst: local.burst.unwrap_or(local.requests_per_second),
                key: traffic::Key::parse(&local.key)?,
                scope: local.scope,
            });
        }
        if let Some(ext) = &rl.external {
            let key = traffic::Key::parse(&ext.key)?;
            let descriptor_key = ext
                .descriptor_key
                .clone()
                .unwrap_or_else(|| key.default_descriptor_key());
            let timeout = crate::config::duration(&ext.timeout)?;
            if let Some(ca) = &ext.ca_secret {
                ensure!(
                    crate::tenancy::dns_subdomain_name(ca),
                    "invalid external rateLimit caSecret name"
                );
            }
            let parsed = traffic::ExternalRateLimit {
                endpoint: ext.endpoint.clone(),
                domain: ext.domain.clone(),
                timeout,
                failure: ext.failure_mode,
                key,
                descriptor_key,
                headers_passthrough: ext.headers_passthrough,
                ca_pem: None,
            };
            parsed.validate()?;
            parsed.validate_kubernetes()?;
            if ext.ca_secret.is_some() {
                ensure!(
                    parsed
                        .endpoints()?
                        .first()
                        .is_some_and(|u| u.scheme_str() == Some("https")),
                    "external rateLimit caSecret requires an https:// endpoint"
                );
            }
            settings.traffic.external_rate = Some(parsed);
        }
    }
    if let Some(conc) = &spec.concurrency {
        settings.traffic.concurrency = Some(traffic::Concurrency {
            limit: conc.limit,
            key: traffic::Key::parse(&conc.key)?,
        });
    }
    settings.traffic.validate()?;

    if let Some(sec) = &spec.security {
        if !sec.allow_cidrs.is_empty() {
            settings.identity.access.clear();
            for cidr in &sec.allow_cidrs {
                settings.identity.access.push(crate::identity::AccessRule {
                    network: Some(crate::identity::network(cidr.trim())?),
                    allow: true,
                });
            }
            settings.identity.access.push(crate::identity::AccessRule {
                network: None,
                allow: false,
            });
            settings.identity.validate()?;
        }
        if let Some(jwt) = &sec.jwt {
            ensure!(
                !jwt.secret_name.is_empty() && crate::tenancy::dns_subdomain_name(&jwt.secret_name),
                "invalid JWT secretName"
            );
            ensure!(
                !jwt.issuer.is_empty()
                    && jwt.issuer.len() <= 1024
                    && !jwt.audience.is_empty()
                    && jwt.audience.len() <= 1024,
                "JWT issuer and audience must be 1..=1024 bytes"
            );
            ensure!(
                crate::security::jwt::is_supported_algorithm(&jwt.algorithm),
                "unsupported JWT algorithm {} (expected RS256/RS384/RS512/PS256/PS384/PS512/ES256/ES384/EdDSA)",
                jwt.algorithm
            );
        }
        if let Some(auth) = &sec.external_auth {
            crate::ingress::policy::auth_service_with_scheme(&auth.service)?;
            let timeout = crate::config::duration(&auth.timeout)?;
            ensure!(
                !timeout.is_zero() && timeout <= Duration::from_secs(30),
                "externalAuth timeout must be 1ms..=30s"
            );
            if let Some(ca_ref) = &auth.ca_secret_ref {
                ensure!(
                    crate::tenancy::dns_subdomain_name(ca_ref.trim()),
                    "invalid externalAuth.caSecretRef"
                );
            }
            let check = crate::security::External {
                url: "http://auth/".into(),
                timeout,
                response_headers: auth
                    .response_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                method: auth.method.as_ref().map(|m| m.trim().to_ascii_uppercase()),
                forward_headers: auth
                    .forward_headers
                    .iter()
                    .map(|h| h.trim().to_ascii_lowercase())
                    .filter(|h| !h.is_empty())
                    .collect(),
                server_name: auth.server_name.as_ref().map(|s| s.trim().to_owned()),
                ..Default::default()
            };
            check.validate()?;
        }
    }

    if let Some(req) = &spec.request {
        settings.proxy_request.configured = true;
        settings.proxy_request.buffering = req.buffering;
        if let Some(size) = &req.buffer_size {
            settings.proxy_request.buffer_size = crate::config::validate_buffer_size(size)?;
        }
        if let Some(dir) = upload_temp_dir {
            settings.proxy_request.temp_path = dir.to_path_buf();
        }
        if !req.next_upstream.is_empty() {
            settings.proxy_request.next.clear();
            for cond in &req.next_upstream {
                crate::config::validate_next_upstream(cond)?;
                settings.proxy_request.next.insert(cond.clone());
            }
        }
        if let Some(tries) = req.tries {
            settings.proxy_request.tries = crate::config::validate_retry_tries(tries)?;
        }
        if let Some(timeout) = &req.timeout {
            settings.proxy_request.timeout = crate::config::duration(timeout)?;
        }
        if let Some(backoff) = &req.backoff {
            let b = crate::config::duration(backoff)?;
            ensure!(b <= Duration::from_secs(30), "retry backoff must be <= 30s");
            settings.proxy_request.backoff = b;
        }
    }

    if let Some(cache) = &spec.cache {
        settings.proxy.configured = true;
        if let Some(buffering) = cache.buffering {
            settings.proxy.buffering = buffering;
        }
        if let Some(key) = &cache.key {
            crate::config::validate_cache_key(key, 2048)?;
            settings.proxy.key = key.clone();
        }
        if !cache.valid.is_empty() {
            settings.proxy.valid.clear();
            for (code_str, dur_str) in &cache.valid {
                crate::ingress::policy::insert_cache_valid(
                    &mut settings.proxy.valid,
                    code_str,
                    dur_str,
                )?;
            }
        }
        ensure!(
            cache.bypass.len() <= 16 && cache.no_cache.len() <= 16,
            "cache bypass and noCache support at most 16 entries each"
        );
        for (list, upstream, label) in [
            (&cache.bypass, false, "bypass"),
            (&cache.no_cache, true, "noCache"),
        ] {
            for v in list {
                ensure!(
                    !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control),
                    "invalid cache {label} condition"
                );
                crate::config::validate_cache_condition(v, upstream)?;
            }
        }
        settings.proxy.bypass = cache.bypass.clone();
        settings.proxy.no_cache = cache.no_cache.clone();
        settings.proxy.lock = cache.lock;
        if let Some(lt) = &cache.lock_timeout {
            settings.proxy.lock_timeout = crate::config::validate_cache_lock_timeout(lt)?;
        }
        if !cache.use_stale.is_empty() {
            for cond in &cache.use_stale {
                crate::config::validate_cache_stale(cond)?;
            }
            settings.proxy.stale = cache.use_stale.clone();
        }
        if cache.enabled {
            if let Some(zone) = cache_zone {
                settings.proxy.cache = Some(zone.name.clone());
                settings.proxy.zone = Some(zone.clone());
            } else {
                settings.proxy.cache = Some("controller".into());
            }
        }
    }

    if let Some(up) = &spec.upstream {
        if let Some(bal) = &up.balance {
            upstream.balance = backend::Balance::parse(bal)?;
        }
        if let Some(mi) = up.max_inflight {
            upstream.max_inflight = mi;
        }
        if let Some(hp) = &up.health_path {
            let interval = up
                .health_interval
                .as_deref()
                .map(crate::config::duration)
                .transpose()?
                .unwrap_or(Duration::from_secs(10));
            let timeout = up
                .health_timeout
                .as_deref()
                .map(crate::config::duration)
                .transpose()?
                .unwrap_or(Duration::from_secs(1));
            let status = up.health_status.unwrap_or(200);
            ensure!(
                (100..=599).contains(&status),
                "upstream.healthStatus must be 100..=599"
            );
            upstream.health = Some(backend::HealthCheck {
                path: hp.clone(),
                interval,
                timeout,
                status,
                ..Default::default()
            });
        } else if up.health_interval.is_some()
            || up.health_timeout.is_some()
            || up.health_status.is_some()
        {
            bail!("upstream healthInterval/healthTimeout/healthStatus require healthPath");
        }
        if let Some(proto) = &up.protocol {
            settings.upstream.protocol = crate::upstream::Protocol::parse(proto)?;
        }
        if let Some(sni) = &up.server_name {
            crate::upstream::validate_server_name(sni)?;
            settings.upstream.server_name = Some(sni.clone());
        }
        if let Some(ca) = &up.ca_secret {
            ensure!(
                crate::tenancy::dns_subdomain_name(ca),
                "invalid caSecret name"
            );
        }
        if let Some(client) = &up.client_secret {
            ensure!(
                crate::tenancy::dns_subdomain_name(client),
                "invalid clientSecret name"
            );
        }
        if let Some(pqc) = &up.ssl_pqc {
            settings.upstream.tls_policy.pqc = crate::tls_policy::PqcMode::parse(pqc)?;
        }
        if let Some(groups) = &up.ssl_groups {
            settings.upstream.tls_policy.groups =
                crate::tls_policy::TlsPolicy::parse_groups_list(groups)?;
        }
        settings.upstream.tls_policy.validate(false)?;
        upstream.validate()?;
    }

    if let Some(body) = &spec.body {
        let mut ann = BTreeMap::new();
        let directive = match body.mode.as_str() {
            "off" => "off".to_owned(),
            "full" | "prefix" => format!(
                "{} {}",
                body.mode,
                body.max_size
                    .as_deref()
                    .context("body maxSize is required for full/prefix")?
            ),
            other => bail!("body mode expects off, full or prefix (got {other})"),
        };
        ann.insert("rgnix.io/request-body".into(), directive);
        if let Some(t) = &body.timeout {
            ann.insert("rgnix.io/request-body-timeout".into(), t.clone());
        }
        settings.body_policy = crate::body::BodyPolicy::from_annotations(&ann)?;
    }

    if let Some(script) = &spec.script {
        if let (Some(cm), Some(key)) = (&script.config_map_ref, &script.key) {
            ensure!(
                crate::tenancy::dns_subdomain_name(cm) && !key.is_empty() && !key.contains('/'),
                "invalid script configMapRef/key"
            );
        }
        settings.script_policy.strict_null_check = script.strict_null_check;
        settings.script_policy.on_error = match script.on_error.as_deref() {
            Some("failOpen") => crate::model::ScriptErrorMode::FailOpen,
            Some("fallback") => crate::model::ScriptErrorMode::Fallback,
            _ => crate::model::ScriptErrorMode::FailClosed,
        };
        settings.script_policy.fallback_backend = script.fallback_backend.clone();
        if let Some(caps) = &script.capabilities {
            let mut normalized = caps.clone();
            normalized.protected_headers = normalized
                .protected_headers
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            settings.script_policy.capabilities = normalized;
        }
    }

    if let Some(t) = &spec.traffic {
        settings.experiment.experiment_id =
            t.experiment_id.clone().or_else(|| Some(t.revision.clone()));
        settings.experiment.agent_task_id = t.agent_task_id.clone();
        settings.experiment.force_trace_sample = t.force_trace_sample;
        if t.experiments_disabled {
            settings.experiment.experiments_disabled = true;
        }
        if let Some(max_ttl) = &t.max_experiment_ttl {
            let d = crate::config::duration(max_ttl)?;
            ensure!(
                !d.is_zero() && d <= Duration::from_secs(7 * 86400),
                "maxExperimentTtl must be 1s..=7d"
            );
            settings.experiment.max_experiment_ttl_secs = Some(d.as_secs());
        }
        if let Some(exp) = &t.expires_at {
            settings.experiment.expires_at_unix =
                Some(crate::model::ExperimentPolicy::validate_expires_at(
                    exp,
                    settings.experiment.max_experiment_ttl_secs,
                )?);
        }
        if let Some(guard) = &t.mirror_guard {
            let timeout = crate::config::duration(&guard.timeout)?;
            let max_mirror_timeout =
                Duration::from_millis(crate::proxy::mirror::MAX_MIRROR_TIMEOUT_MS);
            ensure!(
                !timeout.is_zero() && timeout <= max_mirror_timeout,
                "mirrorGuard.timeout must be 1ms..={}ms",
                crate::proxy::mirror::MAX_MIRROR_TIMEOUT_MS
            );
            let max_mirror_body = crate::proxy::mirror::max_mirror_body_bytes();
            ensure!(
                guard.max_body_bytes <= max_mirror_body,
                "mirrorGuard.maxBodyBytes must be <= {max_mirror_body}"
            );
            ensure!(
                guard.max_qps.is_none_or(|q| (1..=1_000_000).contains(&q)),
                "mirrorGuard.maxQps must be 1..=1000000"
            );
            ensure!(
                guard
                    .max_concurrency
                    .is_none_or(|c| (1..=1024).contains(&c)),
                "mirrorGuard.maxConcurrency must be 1..=1024"
            );
            let validate_headers = |list: &[String], label: &str| -> Result<Vec<String>> {
                ensure!(
                    list.len() <= 32,
                    "mirrorGuard.{label} allows at most 32 entries"
                );
                list.iter()
                    .map(|h| {
                        http::header::HeaderName::from_bytes(h.as_bytes())
                            .with_context(|| format!("invalid mirrorGuard {label} {h:?}"))?;
                        Ok(h.to_ascii_lowercase())
                    })
                    .collect()
            };
            let strip = validate_headers(&guard.strip_headers, "stripHeaders")?;
            let allow_headers = validate_headers(&guard.allow_headers, "allowHeaders")?;
            ensure!(
                guard.allowed_methods.len() <= 16,
                "mirrorGuard.allowedMethods allows at most 16 entries"
            );
            let mut allowed_methods = Vec::with_capacity(guard.allowed_methods.len());
            for m in &guard.allowed_methods {
                ensure!(
                    !m.is_empty() && m.len() <= 16 && m.bytes().all(|b| b.is_ascii_alphabetic()),
                    "invalid mirrorGuard allowedMethod {m:?}"
                );
                allowed_methods.push(m.to_ascii_uppercase());
            }
            ensure!(
                guard.allowed_path_prefixes.len() <= 32,
                "mirrorGuard.allowedPathPrefixes allows at most 32 entries"
            );
            for p in &guard.allowed_path_prefixes {
                ensure!(
                    p.starts_with('/') && p.len() <= 1024 && !p.chars().any(char::is_control),
                    "invalid mirrorGuard allowedPathPrefix {p:?}"
                );
            }
            if let Some(rep) = &guard.replace_header_from_secret {
                let hn = http::header::HeaderName::from_bytes(rep.header.as_bytes()).with_context(
                    || format!("invalid replaceHeaderFromSecret header {:?}", rep.header),
                )?;
                let lower = hn.as_str();
                ensure!(
                    !matches!(
                        lower,
                        "host"
                            | "content-length"
                            | "transfer-encoding"
                            | "connection"
                            | "upgrade"
                            | "expect"
                            | "te"
                            | "trailer"
                            | "baggage"
                            | "traceparent"
                            | "tracestate"
                    ) && !lower.starts_with("x-rgnix-"),
                    "replaceHeaderFromSecret cannot override framing, trace, or x-rgnix-* header {lower:?}"
                );
                ensure!(
                    crate::tenancy::dns_subdomain_name(&rep.secret_ref) && !rep.key.is_empty(),
                    "replaceHeaderFromSecret requires valid secretRef and non-empty key"
                );
            }
            settings.experiment.mirror_guard = Some(crate::model::MirrorGuard {
                max_qps: guard.max_qps,
                max_concurrency: guard.max_concurrency,
                budget_scope: guard.budget_scope,
                max_body_bytes: guard.max_body_bytes,
                timeout_ms: timeout.as_millis().max(1) as u64,
                new_trace_id: guard.new_trace_id,
                allow_self_mirror: guard.allow_self_mirror,
                strip_headers: strip,
                allow_headers,
                allowed_methods,
                allowed_path_prefixes: guard.allowed_path_prefixes.clone(),
                replace_headers: Vec::new(),
                ..Default::default()
            });
        }
    }

    if !spec.compression.is_empty() {
        for algo in &spec.compression {
            match algo.as_str() {
                "gzip" => settings.compression.gzip = 1,
                "br" => settings.compression.brotli = 4,
                other => bail!("compression expects gzip or br (got {other})"),
            }
        }
    }
    if let Some(level) = spec.gzip_level {
        ensure!((1..=9).contains(&level), "gzipLevel must be 1..=9");
        if settings.compression.gzip > 0 {
            settings.compression.gzip = level;
        }
    }
    if let Some(level) = spec.brotli_level {
        ensure!((1..=11).contains(&level), "brotliLevel must be 1..=11");
        if settings.compression.brotli > 0 {
            settings.compression.brotli = level;
        }
    }

    if let Some(max_body) = &spec.max_body_size {
        let bytes = crate::config::size(max_body)?;
        ensure!(
            bytes <= 1024 * 1024 * 1024 * 1024,
            "maxBodySize exceeds 1 TiB"
        );
        settings.max_body = bytes;
    }

    if let Some(t) = &spec.timeouts {
        let check = |s: &str, zero_ok: bool| -> Result<Duration> {
            let d = crate::config::duration(s)?;
            ensure!(
                d <= Duration::from_secs(86400) && (zero_ok || !d.is_zero()),
                "timeout must be positive and at most 24h"
            );
            Ok(d)
        };
        if let Some(v) = &t.connect {
            settings.connect_timeout = check(v, false)?;
        }
        if let Some(v) = &t.read {
            settings.read_timeout = check(v, false)?;
        }
        if let Some(v) = &t.send {
            settings.write_timeout = check(v, false)?;
        }
        if let Some(v) = &t.client_body_total {
            settings.client_body_total_timeout = crate::config::upload_timeout(v)?;
        }
        if let Some(v) = &t.keepalive {
            settings.keepalive = check(v, true)?;
        }
    }

    if let Some(enabled) = spec.access_log {
        settings.access_log = enabled.then(|| "/dev/stdout".into());
    }
    if let Some(cors) = &spec.cors {
        cors.validate()?;
        settings.cors = Some(cors.clone());
    }
    Ok(())
}
