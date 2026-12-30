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

#[inline]
fn cache_control_bypasses(v: &http::HeaderValue) -> bool {
    // Fail closed on non-UTF-8 Cache-Control values and parse directives on raw bytes.
    if v.to_str().is_err() {
        return true;
    }
    v.as_bytes().split(|&b| b == b',').any(|part| {
        let mut iter = part.splitn(2, |&b| b == b'=');
        let directive = iter.next().unwrap_or(b"").trim_ascii();
        if directive.eq_ignore_ascii_case(b"no-cache")
            || directive.eq_ignore_ascii_case(b"no-store")
            || directive.eq_ignore_ascii_case(b"min-fresh")
        {
            return true;
        }
        if directive.eq_ignore_ascii_case(b"max-age")
            && let Some(val) = iter.next()
        {
            let val = val.trim_ascii();
            let val = val
                .strip_prefix(b"\"")
                .and_then(|s| s.strip_suffix(b"\""))
                .unwrap_or(val);
            if val == b"0" {
                return true;
            }
        }
        false
    })
}

#[inline]
fn pragma_bypasses(v: &http::HeaderValue) -> bool {
    v.as_bytes()
        .split(|&b| b == b',')
        .any(|tok| tok.trim_ascii().eq_ignore_ascii_case(b"no-cache"))
}

pub(crate) fn has_bypass_request_headers(headers: &HeaderMap) -> bool {
    if headers.len() <= 16 {
        return headers.iter().any(|(name, value)| {
            if *name == header::AUTHORIZATION
                || *name == header::COOKIE
                || *name == header::RANGE
                || *name == header::IF_RANGE
                || *name == header::IF_NONE_MATCH
                || *name == header::IF_MODIFIED_SINCE
                || *name == header::IF_MATCH
                || *name == header::IF_UNMODIFIED_SINCE
            {
                true
            } else if *name == header::CACHE_CONTROL {
                cache_control_bypasses(value)
            } else if *name == header::PRAGMA {
                pragma_bypasses(value)
            } else {
                false
            }
        });
    }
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
            .any(cache_control_bypasses)
        || headers.get_all(header::PRAGMA).iter().any(pragma_bypasses)
}

fn tenant_scope(ctx: &Context) -> Option<&str> {
    ctx.route.as_ref().and_then(|r| {
        r.tenant
            .as_ref()
            .map(|t| t.name.as_str())
            .or(r.namespace.as_deref())
    })
}

fn scope_cache_key(ctx: &Context, raw: String) -> String {
    if raw.is_empty() {
        return raw;
    }
    match tenant_scope(ctx) {
        Some(ns) => format!("tenant\0{ns}\0{raw}"),
        None => raw,
    }
}

fn canonical_uri(raw: &str) -> std::borrow::Cow<'_, str> {
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let Ok(norm) = crate::proxy::normalized_path(path) else {
        return std::borrow::Cow::Borrowed(raw);
    };
    let encoded = crate::proxy::encode_path(&norm);
    if query.is_empty() && !raw.contains('?') {
        std::borrow::Cow::Owned(encoded)
    } else {
        std::borrow::Cow::Owned(format!("{encoded}?{query}"))
    }
}

fn expand_default_key(ctx: &Context, target: &Target<'_>) -> String {
    let scheme = if ctx.scheme.is_empty() {
        "http"
    } else {
        ctx.scheme.as_str()
    };
    let outbound_uri = match target.rewritten_uri {
        Some(uri) => std::borrow::Cow::Borrowed(uri),
        None => crate::proxy::canonicalize_raw_uri(&ctx.original_uri),
    };
    let effective_host = target.outbound_host.or(target.rewritten_host);
    if let Some(host) =
        effective_host.filter(|h| !h.is_empty() && !h.eq_ignore_ascii_case(target.proxy_host))
    {
        format!(
            "{scheme}\0{}\0{}{}",
            target.proxy_host,
            host.to_ascii_lowercase(),
            outbound_uri
        )
    } else {
        format!("{scheme}\0{}{}", target.proxy_host, outbound_uri)
    }
}

#[inline]
fn scan_var_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    end
}

fn expand_cache_key(policy: &Policy, ctx: &mut Context, target: &Target<'_>) -> String {
    let raw = if policy.key == cache::DEFAULT_CACHE_KEY {
        expand_default_key(ctx, target)
    } else {
        // Fail closed (bypass cache) if a custom key references a non-UTF-8 $http_* header.
        if policy.key.contains("$http_") {
            let bytes = policy.key.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'$' {
                    let end = scan_var_end(bytes, i + 1);
                    if let Some(header) = policy.key[i + 1..end].strip_prefix("http_") {
                        let name = header.replace('_', "-").to_ascii_lowercase();
                        if ctx.request.headers.has_non_utf8(&name) {
                            return String::new();
                        }
                    }
                    i = end;
                } else {
                    i += 1;
                }
            }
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
    };
    scope_cache_key(ctx, raw)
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

fn resource_key(
    tenant: Option<&str>,
    scheme: &str,
    host: &str,
    proxy_host: &str,
    uri: &str,
) -> String {
    let scheme = if scheme.is_empty() { "http" } else { scheme };
    let uri = canonical_uri(uri);
    let ns = tenant.unwrap_or("");
    cache::digest(&format!(
        "t\0{ns}\0{}\0{}\0{}\0{uri}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        proxy_host.to_ascii_lowercase()
    ))
}

fn client_resource_key(tenant: Option<&str>, scheme: &str, host: &str, uri: &str) -> String {
    let scheme = if scheme.is_empty() { "http" } else { scheme };
    let uri = canonical_uri(uri);
    let ns = tenant.unwrap_or("");
    cache::digest(&format!(
        "client\0{ns}\0{}\0{}\0{uri}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    ))
}

fn resolve_same_origin_uri(
    value: &str,
    scheme: &str,
    authority: &str,
    base_uri: &str,
) -> Option<String> {
    let trimmed = value.trim();
    let max_len = cache::max_cache_key_len();
    if trimmed.is_empty() || trimmed.len() > max_len || authority.is_empty() {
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
    if out.len() > max_len {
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
    host_mtls: bool,
) -> Decision {
    let unsafe_method = !matches!(
        ctx.request.method.as_str(),
        "GET" | "HEAD" | "OPTIONS" | "TRACE"
    );
    let make_session = |ctx: &Context,
                        zone: Option<Arc<Zone>>,
                        invalidate_zones: Vec<Arc<Zone>>,
                        key: String,
                        headers: HeaderMap,
                        expired: bool,
                        lock: Option<tokio::sync::OwnedMutexGuard<()>>,
                        store: bool,
                        invalidate: bool| {
        let outbound_uri = match target.rewritten_uri {
            Some(uri) => std::borrow::Cow::Borrowed(uri),
            None => crate::proxy::canonicalize_raw_uri(&ctx.original_uri),
        };
        let outbound_host = target
            .outbound_host
            .or(target.rewritten_host)
            .unwrap_or(target.proxy_host);
        let ns = tenant_scope(ctx);
        let fill = store
            .then(|| zone.as_ref().map(|z| z.begin_fill()))
            .flatten();
        Session {
            zone,
            invalidate_zones,
            key,
            resource: resource_key(
                ns,
                &ctx.scheme,
                outbound_host,
                target.proxy_host,
                outbound_uri.as_ref(),
            ),
            client_resource: client_resource_key(
                ns,
                &ctx.scheme,
                &ctx.request.host,
                &ctx.original_uri,
            ),
            request_authority: target
                .request_authority
                .filter(|a| !a.is_empty())
                .unwrap_or(&ctx.request.host)
                .to_owned(),
            outbound_uri: outbound_uri.into_owned(),
            outbound_host: outbound_host.to_owned(),
            headers,
            expired,
            lock,
            store,
            invalidate,
            fill,
        }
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
            scope_cache_key(ctx, expand_default_key(ctx, target))
        };
        let key = if !raw_key.is_empty() && raw_key.len() <= cache::max_cache_key_len() {
            cache::digest(&raw_key)
        } else {
            String::new()
        };
        return Decision::Forward(Some(make_session(
            ctx,
            zone.cloned(),
            invalidate_zones,
            key,
            HeaderMap::new(),
            false,
            None,
            false,
            true,
        )));
    }
    let Some(zone) = zone else {
        return Decision::Forward(None);
    };
    let route = ctx.route.as_ref().unwrap();
    let private = host_mtls
        || route.settings.security.jwt.is_some()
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
    if key.is_empty() || key.len() > cache::max_cache_key_len() {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(None);
    }
    let key = cache::digest(&key);
    if conditions(&policy.bypass, ctx, target.proxy_host, None) {
        ctx.cache_status = Some("BYPASS");
        let store = ctx.request.method == "GET";
        return Decision::Forward(Some(make_session(
            ctx,
            Some(zone.clone()),
            Vec::new(),
            key,
            vary_headers.clone(),
            false,
            None,
            store,
            false,
        )));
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
    Decision::Forward(Some(make_session(
        ctx,
        Some(zone.clone()),
        Vec::new(),
        key,
        vary_headers.clone(),
        expired,
        lock,
        store,
        false,
    )))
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
                let end = scan_var_end(bytes, start);
                if end > start {
                    let name = &value[start..end];
                    if let Some(header) = name.strip_prefix("upstream_http_") {
                        let header_name = header.replace('_', "-");
                        if let Some(h) = response {
                            let mut first = true;
                            for val in h.get_all(&header_name) {
                                let Ok(s) = val.to_str() else {
                                    // Fail closed on non-UTF-8 upstream headers in cache conditions.
                                    return true;
                                };
                                if !first {
                                    expanded.push_str(", ");
                                }
                                first = false;
                                expanded.push_str(s);
                            }
                        }
                    } else if let Some(header) = name.strip_prefix("http_") {
                        let header_name = header.replace('_', "-").to_ascii_lowercase();
                        if ctx.request.headers.has_non_utf8(&header_name) {
                            return true;
                        }
                        expanded.push_str(&expand(&value[i..end], ctx, false, host));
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
    pub(super) fn will_store(&self) -> bool {
        !self.invalidate && self.store && self.zone.is_some()
    }

    // Hyper fills a missing Host from the final upstream URI. HTTP/1 omits
    // the default port, while HTTP/2 keeps the URI authority including its port.
    pub(super) fn set_transport_host(
        &mut self,
        ctx: &Context,
        proxy_host: &str,
        address: std::net::SocketAddr,
        tls: bool,
        version: http::Version,
    ) {
        let mut authority = address.to_string();
        let default_port = if tls { 443 } else { 80 };
        if version != http::Version::HTTP_2
            && address.port() == default_port
            && let Some(pos) = authority.rfind(':')
        {
            // Truncating only the port preserves brackets around IPv6 addresses.
            authority.truncate(pos);
        }
        self.resource = resource_key(
            tenant_scope(ctx),
            &ctx.scheme,
            &authority,
            proxy_host,
            &self.outbound_uri,
        );
        self.outbound_host = authority;
    }

    pub async fn stale(
        &mut self,
        policy: &Policy,
        status: u16,
        timeout: bool,
        failure: bool,
    ) -> Option<Hit> {
        let mut status_buf = *b"http_000";
        let status = super::retry::status_condition(status, &mut status_buf);
        let allowed = policy
            .stale
            .iter()
            .any(|s| s == status || (failure && s == if timeout { "timeout" } else { "error" }));
        if !allowed || !self.expired {
            return None;
        }
        self.expired = false;
        let hit = self.zone.as_ref()?.lookup(&self.key, &self.headers).await?;
        if !hit.fresh
            && (hit.metadata.forbids_stale || crate::cache::storage::forbids_stale(&hit.headers))
        {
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
        policy_headers: Option<&HeaderMap>,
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
                        let tenant = tenant_scope(ctx);
                        for uri in uris {
                            zone.invalidate_resource(&resource_key(
                                tenant,
                                &ctx.scheme,
                                &self.outbound_host,
                                host,
                                &uri,
                            ));
                            zone.invalidate_resource(&client_resource_key(
                                tenant,
                                &ctx.scheme,
                                &ctx.request.host,
                                &uri,
                            ));
                            if self.outbound_host != ctx.request.host {
                                zone.invalidate_resource(&resource_key(
                                    tenant,
                                    &ctx.scheme,
                                    &ctx.request.host,
                                    host,
                                    &uri,
                                ));
                                zone.invalidate_resource(&client_resource_key(
                                    tenant,
                                    &ctx.scheme,
                                    &self.outbound_host,
                                    &uri,
                                ));
                            }
                            if self.zone.is_none() || policy.key == cache::DEFAULT_CACHE_KEY {
                                let target = Target {
                                    proxy_host: host,
                                    request_authority: Some(&self.request_authority),
                                    rewritten_uri: Some(&uri),
                                    rewritten_host: Some(&self.outbound_host),
                                    outbound_host: Some(&self.outbound_host),
                                    rewrite_path: None,
                                };
                                let raw = scope_cache_key(ctx, expand_default_key(ctx, &target));
                                if raw.len() <= cache::max_cache_key_len() {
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
        let effective = policy_headers.unwrap_or(headers);
        if !super::buffering::buffering_enabled(effective, policy.buffering) {
            return None;
        }
        if !self.store || conditions(&policy.no_cache, ctx, host, Some(effective)) {
            return None;
        }
        let content_type = effective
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
        let mut metadata = cache::metadata_with_policy_headers(
            policy,
            self.key,
            &self.headers,
            status,
            headers,
            effective,
        )?;
        metadata.resource = Some(self.resource);
        metadata.client_resource = Some(self.client_resource);
        let expected = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        // Pre-check against actual serialized metadata size (+ 28B length headroom + footer)
        // rather than a hardcoded 64 KiB cap so small cache zones (<= 64 KiB) still cache entries.
        if let Some(size) = expected {
            let meta_overhead = serde_json::to_vec(&metadata).ok()?.len() as u64 + 28;
            if size.saturating_add(meta_overhead) > zone.max_size() {
                return None;
            }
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

#[inline]
fn finish_cached_response(
    status: u16,
    mut headers: HeaderMap,
    length: u64,
    stored: u64,
    body: Payload,
) -> Response<Payload> {
    sanitize_cached_headers(&mut headers, length, stored);
    let mut response = Response::new(body);
    *response.status_mut() = http::StatusCode::from_u16(status).expect("validated cache status");
    *response.headers_mut() = headers;
    response
}

pub(super) async fn response(hit: Hit, ctx: &mut Context, sendfile: bool) -> Response<Payload> {
    let length = hit.metadata.length;
    let body = if ctx.request.method == "HEAD" || length == 0 {
        Payload::Full(http_body_util::Full::new(Bytes::new()))
    } else if cfg!(target_os = "linux") && sendfile {
        #[cfg(target_os = "linux")]
        {
            ctx.cache_reader = Some(hit.lease);
            let std_file = match hit.file.try_into_std() {
                Ok(file) => file,
                Err(file) => file.into_std().await,
            };
            Payload::SendFile(hyper::ext::SendFile {
                file: Arc::new(std_file),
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
    finish_cached_response(
        hit.metadata.status,
        (*hit.headers).clone(),
        length,
        hit.metadata.stored,
        body,
    )
}

pub(super) fn memory_response(hit: MemoryHit, method: &str) -> Response<Payload> {
    let length = hit.metadata.length;
    let body = if method == "HEAD" || length == 0 {
        Payload::Full(http_body_util::Full::new(Bytes::new()))
    } else {
        Payload::Full(http_body_util::Full::new(hit.body))
    };
    finish_cached_response(
        hit.metadata.status,
        (*hit.headers).clone(),
        length,
        hit.metadata.stored,
        body,
    )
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
