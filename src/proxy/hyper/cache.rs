use super::body::Payload;
use crate::{
    cache::{self, Hit, MemoryHit, Policy, Zone},
    proxy::{Context, expand},
};
use bytes::Bytes;
use http::{HeaderMap, header};
use hyper::Response;
use std::sync::Arc;

pub(super) struct Session {
    zone: Arc<Zone>,
    key: String,
    headers: HeaderMap,
    expired: bool,
    lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    store: bool,
}
pub(super) enum Decision {
    Hit(Hit),
    MemoryHit(MemoryHit),
    Forward(Option<Session>),
}

pub(super) fn has_bypass_request_headers(
    headers: &HeaderMap,
    vary_headers: Option<&HeaderMap>,
) -> bool {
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
        || vary_headers.is_some_and(|v| {
            v.contains_key(header::AUTHORIZATION) || v.contains_key(header::COOKIE)
        })
        || headers
            .get_all(header::CACHE_CONTROL)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| {
                let directive = v.trim().split('=').next().unwrap_or("");
                directive.eq_ignore_ascii_case("no-cache")
                    || directive.eq_ignore_ascii_case("no-store")
            })
        || headers
            .get_all(header::PRAGMA)
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"no-cache"))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn begin(
    zone: Option<&Arc<Zone>>,
    policy: &Policy,
    ctx: &mut Context,
    proxy_host: &str,
    headers: &HeaderMap,
    vary_headers: &HeaderMap,
    empty_body: bool,
    upgrade: bool,
) -> Decision {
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
        || has_bypass_request_headers(headers, Some(vary_headers));
    if bypass {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(None);
    }
    let key = expand(&policy.key, ctx, false, proxy_host);
    if key.is_empty() || key.len() > 8192 {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(None);
    }
    let key = cache::digest(&key);
    if conditions(&policy.bypass, ctx, proxy_host, None) {
        ctx.cache_status = Some("BYPASS");
        return Decision::Forward(Some(Session {
            zone: zone.clone(),
            key,
            headers: vary_headers.clone(),
            expired: false,
            lock: None,
            store: ctx.request.method == "GET",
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
    Decision::Forward(Some(Session {
        zone: zone.clone(),
        key,
        headers: vary_headers.clone(),
        expired,
        lock,
        store,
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
        self.zone.lookup(&self.key, &self.headers).await
    }
    pub async fn writer(
        mut self,
        policy: &Policy,
        ctx: &Context,
        host: &str,
        status: u16,
        headers: &HeaderMap,
    ) -> Option<cache::Writer> {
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
            .to_ascii_lowercase();
        if content_type.starts_with("application/grpc")
            || content_type.starts_with("text/event-stream")
        {
            return None;
        }
        let metadata = cache::metadata(policy, self.key, &self.headers, status, headers)?;
        let expected = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok());
        if expected
            .is_some_and(|size| size > self.zone.config.max_size.saturating_sub(64 * 1024 + 8))
        {
            return None;
        }
        match self.zone.writer(metadata, self.lock.take()).await {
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
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    headers.remove("x-accel-buffering");
    headers.remove("x-accel-expires");
    headers.insert(header::CONTENT_LENGTH, length.into());
    let initial_age = headers
        .get(header::AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    headers.insert(
        header::AGE,
        initial_age
            .saturating_add(cache::now().saturating_sub(hit.metadata.stored) / 1000)
            .into(),
    );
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

pub(super) fn sanitize_cached_headers(headers: &mut HeaderMap, length: u64, stored: u64) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::TRAILER);
    headers.remove("x-accel-buffering");
    headers.remove("x-accel-expires");
    headers.insert(header::CONTENT_LENGTH, length.into());
    let initial_age = headers
        .get(header::AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    headers.insert(
        header::AGE,
        initial_age
            .saturating_add(cache::now().saturating_sub(stored) / 1000)
            .into(),
    );
}
