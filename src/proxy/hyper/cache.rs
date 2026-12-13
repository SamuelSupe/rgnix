use super::body::Payload;
use crate::{
    cache::{self, Hit, MemoryHit, Policy, Zone},
    proxy::{Context, expand},
};
use bytes::Bytes;
use http::{HeaderMap, header};
use hyper::Response;
use std::sync::Arc;

pub(super) struct Target<'a> {
    pub proxy_host: &'a str,
    pub request_authority: Option<&'a str>,
    pub rewritten_uri: Option<&'a str>,
    pub rewritten_host: Option<&'a str>,
    pub outbound_host: Option<&'a str>,
    pub rewrite_path: Option<&'a str>,
}

pub(super) struct Session {
    zone: Option<Arc<Zone>>,
    invalidate_zones: Vec<Arc<Zone>>,
    key: String,
    resource: String,
    client_resource: String,
    request_authority: String,
    outbound_uri: String,
    outbound_host: String,
    headers: HeaderMap,
    expired: bool,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    store: bool,
    invalidate: bool,
    fill: Option<cache::FillToken>,
}
pub(super) enum Decision {
    Hit(Hit),
    MemoryHit(MemoryHit),
    Forward(Option<Session>),
}

pub(super) fn has_bypass_request_headers(headers: &HeaderMap) -> bool {
    [
        header::AUTHORIZATION,
        header::COOKIE,
        header::RANGE,
        header::IF_RANGE,
        header::IF_NONE_MATCH,
        header::IF_MODIFIED_SINCE,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
    ]
    .iter()
    .any(|name| headers.contains_key(name))
        || headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| {
                let directive = v.split('=').next().unwrap_or("").trim();
                directive.eq_ignore_ascii_case("no-cache")
                    || directive.eq_ignore_ascii_case("no-store")
            })
        || headers
            .get_all(header::PRAGMA)
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"no-cache"))
}

fn expand_default_key(ctx: &Context, target: &Target<'_>) -> String {
    let scheme = if ctx.scheme.is_empty() {
        "http"
    } else {
        ctx.scheme.as_str()
    };
    let outbound_uri = target.rewritten_uri.unwrap_or(&ctx.original_uri);
    let effective_host = target.rewritten_host.or(target.outbound_host);
    if let Some(host) =
        effective_host.filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(target.proxy_host))
    {
        format!(
            "{scheme}{}\0{}{}",
            target.proxy_host,
            host.to_ascii_lowercase(),
            outbound_uri
        )
    } else {
        format!("{scheme}{}{}", target.proxy_host, outbound_uri)
    }
}

fn expand_cache_key(policy: &Policy, ctx: &mut Context, target: &Target<'_>) -> String {
    if policy.key == "$scheme$proxy_host$request_uri" {
        return expand_default_key(ctx, target);
    }
    let injected_path = if ctx.edits.path.is_none() {
        target.rewrite_path.map(|path| {
            ctx.edits.path = Some(path.to_owned());
        })
    } else {
        None
    };
    let key = expand(&policy.key, ctx, false, target.proxy_host);
    if injected_path.is_some() {
        ctx.edits.path = None;
    }
    key
}

fn expand_for_get(policy: &Policy, ctx: &mut Context, target: &Target<'_>) -> String {
    if policy.key.contains("$request_method") {
        let original = std::mem::replace(&mut ctx.request.method, "GET".into());
        let key = expand_cache_key(policy, ctx, target);
        ctx.request.method = original;
        key
    } else {
        expand_cache_key(policy, ctx, target)
    }
}

fn resource_key(scheme: &str, host: &str, proxy_host: &str, uri: &str) -> String {
    let scheme = if scheme.is_empty() { "http" } else { scheme };
    cache::digest(&format!(
        "{}\0{}\0{}\0{uri}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        proxy_host.to_ascii_lowercase()
    ))
}

fn client_resource_key(scheme: &str, host: &str, uri: &str) -> String {
    let scheme = if scheme.is_empty() { "http" } else { scheme };
    cache::digest(&format!(
        "client\0{}\0{}\0{uri}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    ))
}

fn forbids_stale(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| {
            let directive = v.trim().split('=').next().unwrap_or("").trim();
            directive.eq_ignore_ascii_case("must-revalidate")
                || directive.eq_ignore_ascii_case("proxy-revalidate")
                || directive.eq_ignore_ascii_case("s-maxage")
                || directive.eq_ignore_ascii_case("no-cache")
        })
}

fn resolve_same_origin_uri(
    value: &str,
    scheme: &str,
    authority: &str,
    base_uri: &str,
) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 || authority.is_empty() {
        return None;
    }
    let scheme = if scheme.is_empty() { "http" } else { scheme };
    let authority = if authority.contains(':')
        && !authority.starts_with('[')
        && authority.parse::<std::net::Ipv6Addr>().is_ok()
    {
        std::borrow::Cow::Owned(format!("[{authority}]"))
    } else {
        std::borrow::Cow::Borrowed(authority)
    };
    let base_path = if base_uri.starts_with('/') {
        base_uri
    } else {
        "/"
    };
    let base = url::Url::parse(&format!("{scheme}://{authority}{base_path}")).ok()?;
    let resolved = base.join(trimmed).ok()?;
    if !resolved.scheme().eq_ignore_ascii_case(base.scheme())
        || resolved.host_str() != base.host_str()
        || resolved.port_or_known_default() != base.port_or_known_default()
    {
        return None;
    }
    let mut out = resolved.path().to_owned();
    if let Some(query) = resolved.query() {
        out.push('?');
        out.push_str(query);
    }
    if out.len() > 8192 {
        return None;
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn begin(
    zone: Option<&Arc<Zone>>,
    all_zones: &[Arc<Zone>],
    policy: &Policy,
    ctx: &mut Context,
    target: &Target<'_>,
    headers: &HeaderMap,
    vary_headers: &HeaderMap,
    empty_body: bool,
    upgrade: bool,
) -> Decision {
    let unsafe_method = !matches!(
        ctx.request.method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    );
    let make_session_meta = |ctx: &Context| {
        let outbound_uri = target.rewritten_uri.unwrap_or(&ctx.original_uri);
        let outbound_host = target
            .rewritten_host
            .or(target.outbound_host)
            .unwrap_or(&ctx.request.host);
        (
            resource_key(&ctx.scheme, outbound_host, target.proxy_host, outbound_uri),
            client_resource_key(&ctx.scheme, &ctx.request.host, &ctx.original_uri),
            target
                .request_authority
                .filter(|a| !a.is_empty())
                .unwrap_or(&ctx.request.host)
                .to_owned(),
            outbound_uri.to_owned(),
            outbound_host.to_owned(),
        )
    };
    if !upgrade && unsafe_method {
        let mut invalidate_zones: Vec<Arc<Zone>> = all_zones.to_vec();
        if let Some(route_zone) = zone
            && !invalidate_zones.iter().any(|z| Arc::ptr_eq(z, route_zone))
        {
            invalidate_zones.push(route_zone.clone());
        }
        if invalidate_zones.is_empty() {
            return Decision::Forward(None);
        }
        if zone.is_some() {
            ctx.cache_status = Some("BYPASS");
        }
        let raw_key = if zone.is_some() {
            expand_for_get(policy, ctx, target)
        } else {
            expand_default_key(ctx, target)
        };
        let key = if !raw_key.is_empty() && raw_key.len() <= 8192 {
            cache::digest(&raw_key)
        } else {
            String::new()
        };
        let (resource, client_resource, request_authority, outbound_uri, outbound_host) =
            make_session_meta(ctx);
        return Decision::Forward(Some(Session {
            zone: zone.cloned(),
            invalidate_zones,
            key,
            resource,
            client_resource,
            request_authority,
            outbound_uri,
            outbound_host,
            headers: HeaderMap::new(),
            expired: false,
            lock: None,
            store: false,
            invalidate: true,
            fill: None,
        }));
    }
    let Some(zone) = zone else {
        return Decision::Forward(None);
    };
    let route = ctx.route.as_ref().unwrap();
    let private = route.settings.security.jwt.is_some()
        || route.settings.security.external.is_some()
        || route.settings.security.mtls.mode != crate::security::mtls::Mode::Off;
    let bypass = private
        || upgrade
        || !empty_body
        || !["GET", "HEAD"].contains(&ctx.request.method.as_str())
        || has_bypass_request_headers(headers)
        || (!std::ptr::eq(headers, vary_headers) && has_bypass_request_headers(vary_headers));
    if bypass {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(None);
    }
    let key = expand_cache_key(policy, ctx, target);
    if key.is_empty() || key.len() > 8192 {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(None);
    }
    let key = cache::digest(&key);
    if conditions(&policy.bypass, ctx, target.proxy_host, None) {
        ctx.cache_status = Some("BYPASS");
        let store = ctx.request.method == "GET";
        let (resource, client_resource, request_authority, outbound_uri, outbound_host) =
            make_session_meta(ctx);
        return Decision::Forward(Some(Session {
            zone: Some(zone.clone()),
            invalidate_zones: Vec::new(),
            key,
            resource,
            client_resource,
            request_authority,
            outbound_uri,
            outbound_host,
            headers: vary_headers.clone(),
            expired: false,
            lock: None,
            store,
            invalidate: false,
            fill: store.then(|| zone.begin_fill()),
        }));
    }
    if let Some((_, mem_hit)) = zone.lookup_in_memory(&key, vary_headers) {
        ctx.cache_status = Some("HIT");
        return Decision::MemoryHit(mem_hit);
    }
    let mut stale = zone.lookup(&key, vary_headers).await;
    if stale.as_ref().is_some_and(|hit| hit.fresh) {
        ctx.cache_status = Some("HIT");
        return Decision::Hit(stale.take().unwrap());
    }
    let mut expired = stale.is_some();
    // Waiters and origin requests must not pin the representation that the
    // refresh owner needs to replace. Reopen it only if stale delivery is needed.
    drop(stale);
    let mut store = ctx.request.method == "GET";
    let lock = if policy.lock && store {
        match zone.key_lock(&key) {
            Some(lock) => {
                match tokio::time::timeout(policy.lock_timeout, lock.lock_owned()).await {
                    Ok(lock) => {
                        let hit = zone.lookup(&key, vary_headers).await;
                        if hit.as_ref().is_some_and(|hit| hit.fresh) {
                            ctx.cache_status = Some("HIT");
                            return Decision::Hit(hit.unwrap());
                        }
                        expired |= hit.is_some();
                        Some(lock)
                    }
                    Err(_) => {
                        store = false;
                        None
                    }
                }
            }
            None => {
                store = false;
                None
            }
        }
    } else {
        None
    };
    ctx.cache_status = Some(if expired { "EXPIRED" } else { "MISS" });
    let (resource, client_resource, request_authority, outbound_uri, outbound_host) =
        make_session_meta(ctx);
    Decision::Forward(Some(Session {
        zone: Some(zone.clone()),
        invalidate_zones: Vec::new(),
        key,
        resource,
        client_resource,
        request_authority,
        outbound_uri,
        outbound_host,
        headers: vary_headers.clone(),
        expired,
        lock,
        store,
        invalidate: false,
        fill: store.then(|| zone.begin_fill()),
    }))
}

pub(crate) fn conditions(
    values: &[String],
    ctx: &Context,
    host: &str,
    response: Option<&HeaderMap>,
) -> bool {
    values.iter().any(|value| {
        // Single-pass variable substitution prevents second-order expansion of
        // untrusted upstream header values and `$upstream_http_x` prefix collisions.
        let mut expanded = String::with_capacity(value.len());
        let bytes = value.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let name = &value[start..end];
                    if let Some(header) = name.strip_prefix("upstream_http_") {
                        if let Some(val) = response
                            .and_then(|h| h.get(header.replace('_', "-")))
                            .and_then(|v| v.to_str().ok())
                        {
                            expanded.push_str(val);
                        }
                    } else {
                        expanded.push_str(&expand(&value[i..end], ctx, false, host));
                    }
                    i = end;
                    continue;
                }
            }
            let ch = value[i..].chars().next().unwrap();
            expanded.push(ch);
            i += ch.len_utf8();
        }
        !expanded.is_empty() && expanded != "0"
    })
}
impl Session {
    pub async fn stale(
        &mut self,
        policy: &Policy,
        status: u16,
        timeout: bool,
        failure: bool,
    ) -> Option<Hit> {
        let status = format!("http_{status}");
        let allowed = policy
            .stale
            .iter()
            .any(|s| s == &status || (failure && s == if timeout { "timeout" } else { "error" }));
        if !allowed || !self.expired {
            return None;
        }
        self.expired = false;
        let hit = self.zone.as_ref()?.lookup(&self.key, &self.headers).await?;
        if !hit.fresh && forbids_stale(&hit.headers) {
            return None;
        }
        Some(hit)
    }
    pub async fn writer(
        mut self,
        policy: &Policy,
        ctx: &Context,
        host: &str,
        status: u16,
        headers: &HeaderMap,
    ) -> Option<cache::Writer> {
        if self.invalidate {
            if (200..400).contains(&status) {
                for zone in &self.invalidate_zones {
                    if !self.key.is_empty() {
                        zone.invalidate(&self.key);
                    }
                    zone.invalidate_resource(&self.resource);
                    zone.invalidate_resource(&self.client_resource);
                    for name in [header::LOCATION, header::CONTENT_LOCATION] {
                        let Some(value) = headers.get(name).and_then(|v| v.to_str().ok()) else {
                            continue;
                        };
                        let mut uris = Vec::new();
                        let mut push_unique = |uri: Option<String>| {
                            if let Some(uri) = uri
                                && !uris.contains(&uri)
                            {
                                uris.push(uri);
                            }
                        };
                        push_unique(resolve_same_origin_uri(
                            value,
                            &ctx.scheme,
                            &self.request_authority,
                            &ctx.original_uri,
                        ));
                        if self.outbound_uri != ctx.original_uri {
                            push_unique(resolve_same_origin_uri(
                                value,
                                &ctx.scheme,
                                &self.request_authority,
                                &self.outbound_uri,
                            ));
                        }
                        if !self
                            .outbound_host
                            .eq_ignore_ascii_case(&self.request_authority)
                            && !self.outbound_host.eq_ignore_ascii_case(&ctx.request.host)
                        {
                            push_unique(resolve_same_origin_uri(
                                value,
                                &ctx.scheme,
                                &self.outbound_host,
                                &self.outbound_uri,
                            ));
                        }
                        for uri in uris {
                            zone.invalidate_resource(&resource_key(
                                &ctx.scheme,
                                &self.outbound_host,
                                host,
                                &uri,
                            ));
                            zone.invalidate_resource(&client_resource_key(
                                &ctx.scheme,
                                &ctx.request.host,
                                &uri,
                            ));
                            if self.outbound_host != ctx.request.host {
                                zone.invalidate_resource(&resource_key(
                                    &ctx.scheme,
                                    &ctx.request.host,
                                    host,
                                    &uri,
                                ));
                                zone.invalidate_resource(&client_resource_key(
                                    &ctx.scheme,
                                    &self.outbound_host,
                                    &uri,
                                ));
                            }
                            if self.zone.is_none() || policy.key == "$scheme$proxy_host$request_uri"
                            {
                                let target = Target {
                                    proxy_host: host,
                                    request_authority: Some(&self.request_authority),
                                    rewritten_uri: Some(&uri),
                                    rewritten_host: Some(&self.outbound_host),
                                    outbound_host: Some(&self.outbound_host),
                                    rewrite_path: None,
                                };
                                let raw = expand_default_key(ctx, &target);
                                if raw.len() <= 8192 {
                                    zone.invalidate(&cache::digest(&raw));
                                }
                            }
                        }
                    }
                }
            }
            return None;
        }
        let zone = self.zone.as_ref()?;
        if !super::buffering::buffering_enabled(headers, policy.buffering) {
            return None;
        }
        if !self.store || conditions(&policy.no_cache, ctx, host, Some(headers)) {
            return None;
        }
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .trim_start();
        if crate::headers::has_grpc_prefix(content_type.as_bytes())
            || content_type
                .get(.."text/event-stream".len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("text/event-stream"))
        {
            return None;
        }
        let mut metadata = cache::metadata(policy, self.key, &self.headers, status, headers)?;
        metadata.resource = Some(self.resource);
        metadata.client_resource = Some(self.client_resource);
        let expected = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        if expected.is_some_and(|size| size > zone.config.max_size.saturating_sub(64 * 1024 + 8)) {
            return None;
        }
        match zone
            .writer_with_fill(metadata, self.lock.take(), self.fill.take())
            .await
        {
            Ok(mut writer) => {
                writer.expected = expected;
                Some(writer)
            }
            Err(error) => {
                log::debug!("cache fill skipped: {error:#}");
                None
            }
        }
    }
}

pub(super) async fn response(hit: Hit, ctx: &mut Context, sendfile: bool) -> Response<Payload> {
    let length = hit.metadata.length;
    let mut headers = (*hit.headers).clone();
    sanitize_cached_headers(&mut headers, length, hit.metadata.stored);
    let body = if ctx.request.method == "HEAD" || length == 0 {
        Payload::Full(http_body_util::Full::new(Bytes::new()))
    } else if cfg!(target_os = "linux") && sendfile {
        #[cfg(target_os = "linux")]
        {
            ctx.cache_reader = Some(hit.lease);
            Payload::SendFile(hyper::ext::SendFile {
                file: Arc::new(hit.file.into_std().await),
                offset: 0,
                length,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!()
        }
    } else {
        super::buffering::file_payload(hit.file, length, hit.lease)
    };
    let mut response = Response::new(body);
    *response.status_mut() =
        http::StatusCode::from_u16(hit.metadata.status).expect("validated cache status");
    *response.headers_mut() = headers;
    response
}

pub(super) fn memory_response(hit: MemoryHit, method: &str) -> Response<Payload> {
    let length = hit.metadata.length;
    let mut headers = (*hit.headers).clone();
    sanitize_cached_headers(&mut headers, length, hit.metadata.stored);
    let body = if method == "HEAD" || length == 0 {
        Payload::Full(http_body_util::Full::new(Bytes::new()))
    } else {
        Payload::Full(http_body_util::Full::new(hit.body))
    };
    let mut response = Response::new(body);
    *response.status_mut() =
        http::StatusCode::from_u16(hit.metadata.status).expect("validated cache status");
    *response.headers_mut() = headers;
    response
}

pub(super) fn sanitize_cached_headers_base(
    headers: &mut HeaderMap,
    length: u64,
    stored: u64,
) -> u64 {
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    headers.remove("x-accel-buffering");
    headers.remove("x-accel-expires");
    headers.insert(header::CONTENT_LENGTH, length.into());
    cache::initial_age(headers, stored)
}

pub(super) fn sanitize_cached_headers(headers: &mut HeaderMap, length: u64, stored: u64) {
    let initial_age = sanitize_cached_headers_base(headers, length, stored);
    headers.insert(
        header::AGE,
        initial_age
            .saturating_add(cache::now().saturating_sub(stored) / 1000)
            .into(),
    );
}
