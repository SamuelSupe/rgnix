use super::{
    Listener,
    body::{Counters, Payload, RequestBody, ResponseBody},
    io::Connection,
    prepared::{PreparedTarget, Value},
    request::{FailurePhase, failure_response, strip_hop_headers, upstream_error},
};
use crate::{
    cache::Zone,
    model::{Action as RouteAction, PathMatch, Route},
    proxy::{
        Proxy,
        completion::{Completion, UpstreamCompletion},
        error, static_files,
    },
};
use bytes::Bytes;
use cap_std::fs::Dir;
use http::header;
use http_body_util::Full;
use hyper::body::Body as _;
use hyper::{Request, Response};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::{Instant, SystemTime},
};

static TRACEPARENT: http::HeaderName = http::HeaderName::from_static("traceparent");
const STATIC_CACHE_MAX_BYTES: u64 = 128 * 1024;
const WORKER_CACHE_LIMIT: usize = 4096;

struct CachedDir {
    dir: Dir,
    root: PathBuf,
    #[cfg(unix)]
    root_cstr: Option<std::ffi::CString>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl CachedDir {
    fn open(root: &std::path::Path) -> Option<Arc<Self>> {
        let dir = Dir::open_ambient_dir(root, cap_std::ambient_authority()).ok()?;
        #[cfg(unix)]
        let (root_cstr, dev, ino) = {
            use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // Safety: valid directory fd from cap_std::Dir and valid stat out-ptr.
            if unsafe { libc::fstat(dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
                return None;
            }
            let st = unsafe { st.assume_init() };
            #[allow(clippy::unnecessary_cast)]
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                return None;
            }
            let root_cstr = std::ffi::CString::new(root.as_os_str().as_bytes()).ok();
            #[allow(clippy::unnecessary_cast)]
            (root_cstr, st.st_dev as u64, st.st_ino as u64)
        };
        Some(Arc::new(Self {
            dir,
            root: root.to_path_buf(),
            #[cfg(unix)]
            root_cstr,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        }))
    }

    fn is_current(&self) -> bool {
        #[cfg(unix)]
        {
            if let Some(cstr) = &self.root_cstr {
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // Safety: valid NUL-terminated path CString and valid stat out-ptr.
                if unsafe { libc::stat(cstr.as_ptr(), st.as_mut_ptr()) } != 0 {
                    return false;
                }
                let st = unsafe { st.assume_init() };
                #[allow(clippy::unnecessary_cast)]
                return (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                    && st.st_dev as u64 == self.dev
                    && st.st_ino as u64 == self.ino;
            }
            use std::os::unix::fs::MetadataExt;
            let Ok(meta) = std::fs::metadata(&self.root) else {
                return false;
            };
            meta.is_dir() && meta.dev() == self.dev && meta.ino() == self.ino
        }
        #[cfg(not(unix))]
        {
            std::fs::metadata(&self.root).is_ok_and(|meta| meta.is_dir())
        }
    }
}

struct BoundedMap<V> {
    map: HashMap<Box<str>, V>,
    order: std::collections::VecDeque<Box<str>>,
}

impl<V> Default for BoundedMap<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }
}

impl<V> BoundedMap<V> {
    #[inline]
    fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    #[inline]
    fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    #[inline]
    fn remove(&mut self, key: &str) -> Option<V> {
        self.map.remove(key)
    }

    fn retain(&mut self, f: impl FnMut(&Box<str>, &mut V) -> bool) {
        self.map.retain(f);
        if self.map.is_empty() {
            self.order.clear();
        }
    }

    fn insert_bounded(&mut self, key: Box<str>, value: V, limit: usize) {
        if let Some(existing) = self.map.get_mut(key.as_ref()) {
            *existing = value;
            return;
        }
        while self.map.len() >= limit {
            let Some(oldest) = self.order.pop_front() else {
                self.map.clear();
                break;
            };
            self.map.remove(oldest.as_ref());
        }
        if self.order.len() >= limit * 2 {
            self.order.retain(|k| self.map.contains_key(k.as_ref()));
        }
        self.order.push_back(key.clone());
        self.map.insert(key, value);
    }
}

struct CachedDigest {
    tls: bool,
    digest: Box<str>,
}

#[derive(Default)]
pub(super) struct WorkerCache {
    static_dirs: HashMap<PathBuf, Arc<CachedDir>>,
    static_files: Vec<Option<BoundedMap<StaticEntry>>>,
    cache_digests: Vec<Option<BoundedMap<CachedDigest>>>,
    route_cache_hits: Vec<Option<BoundedMap<HotCacheHit>>>,
}

struct StaticEntry {
    dir: Arc<CachedDir>,
    rel: String,
    #[cfg(target_os = "linux")]
    rel_cstr: Option<std::ffi::CString>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: (i64, i64),
    len: u64,
    modified: SystemTime,
    status: http::StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

#[inline]
fn route_slot<V>(slots: &mut Vec<Option<BoundedMap<V>>>, route: usize) -> &mut BoundedMap<V> {
    if slots.len() <= route {
        slots.resize_with(route + 1, || None);
    }
    slots[route].get_or_insert_with(BoundedMap::default)
}

#[derive(Clone)]
struct HotCacheHit {
    digest: Box<str>,
    tls: bool,
    generation: u64,
    headers: http::HeaderMap,
    initial_age: u64,
    stored: u64,
    expires: u64,
    status: http::StatusCode,
    vary: Vec<(String, Vec<Vec<u8>>)>,
    body: Bytes,
    access: Arc<crate::cache::storage::EntryAccess>,
    last_touch_bucket: u64,
}

#[repr(align(128))]
pub(super) struct ReplyWorker {
    headers: Box<[(http::HeaderName, http::HeaderValue)]>,
    body: Bytes,
}

pub(super) enum Action {
    Proxy(PreparedTarget),
    CacheProxy {
        target: PreparedTarget,
        zone: Arc<Zone>,
    },
    Static,
    Reply {
        status: http::StatusCode,
        workers: Box<[ReplyWorker]>,
    },
}

fn target_eligible(target: &PreparedTarget, s: &crate::model::Settings) -> bool {
    matches!(
        target.backend.backend.options.balance,
        crate::backend::Balance::RoundRobin | crate::backend::Balance::LeastConnections
    ) && s.upstream.protocol == crate::upstream::Protocol::Http1
        && (!s.proxy_request.retries()
            || (target.backend.backend.endpoints.len() == 1
                && target
                    .backend
                    .backend
                    .origins
                    .iter()
                    .all(|o| o.host.parse::<std::net::IpAddr>().is_ok())))
}

impl Action {
    pub fn prepare(
        route: &Route,
        target: Option<&PreparedTarget>,
        targets: &HashMap<String, PreparedTarget>,
        cache: Option<&Arc<Zone>>,
        workers: usize,
    ) -> anyhow::Result<Option<Self>> {
        let s = &route.settings;
        // Only policy-free routes can omit the original request view. A later
        // snapshot must re-evaluate this gate before publishing its execution plan.
        if route.script.as_ref().is_some_and(|s| {
            (s.abi != crate::script::PluginAbi::V2
                && !s
                    .fast_request
                    .as_deref()
                    .is_some_and(|f| f.is_plain_eligible()))
                || s.has_response_hook
        }) || (route.script.is_some()
            && (s.proxy.cache.is_some()
                || s.script_policy != crate::model::ScriptPolicy::default()
                || s.experiment.experiments_disabled
                || s.experiment.expires_at_unix.is_some()
                || route.plugin_config.as_ref().is_some_and(|c| {
                    c.lookup("enabled")
                        .is_some_and(|v| v.eq_ignore_ascii_case("false"))
                })))
            || s.body_policy.inspection != crate::body::Inspection::Off
            || route.tenant.is_some()
            || route.rollout.is_some()
            || s.gateway.is_some()
            || s.experiment.declarative.is_some()
            || s.defense.as_ref().is_some_and(|d| d.is_active())
            || (route.script.is_some() && s.access_log.is_some())
            || !s.identity.trusted.is_empty()
            || !s.identity.access.is_empty()
            || s.traffic.rate.is_some()
            || s.traffic.concurrency.is_some()
            || s.traffic.external_rate.is_some()
            || s.security.jwt.is_some()
            || s.security.external.is_some()
            || s.security.mtls.mode != crate::security::mtls::Mode::Off
            || s.https_redirect_port.is_some()
            || s.compression.gzip > 0
            || s.compression.brotli > 0
            || !s.rewrites.is_empty()
            || s.request_headers.iter().any(|(_, v)| v.contains('$'))
            || s.response_headers
                .iter()
                .any(|h| h.value.contains('$') && h.value != "$upstream_cache_status")
        {
            return Ok(None);
        }
        if let Some(script) = &route.script {
            let mut script_target_ineligible = false;
            if let Some(fast) = script.fast_request.as_deref() {
                fast.visit_proxy_targets(&mut |name| {
                    if let Some(key) = route.allowed_backends.get(name)
                        && let Some(t) = targets.get(key)
                        && !target_eligible(t, s)
                    {
                        script_target_ineligible = true;
                    }
                });
            } else {
                for key in route.allowed_backends.values() {
                    if let Some(t) = targets.get(key)
                        && !target_eligible(t, s)
                    {
                        script_target_ineligible = true;
                        break;
                    }
                }
            }
            if script_target_ineligible {
                return Ok(None);
            }
        }
        Ok(match &route.action {
            RouteAction::Proxy { uri: None, .. }
                if target.is_some_and(|b| target_eligible(b, s)) =>
            {
                if s.proxy.cache.is_some() {
                    if let Some(zone) = cache
                        && s.proxy.bypass.is_empty()
                        && s.request_headers.is_empty()
                        && s.proxy.key == "$scheme$proxy_host$request_uri"
                    {
                        Some(Self::CacheProxy {
                            target: target.unwrap().clone(),
                            zone: zone.clone(),
                        })
                    } else {
                        None
                    }
                } else if s.response_headers.iter().any(|h| h.value.contains('$')) {
                    None
                } else {
                    Some(Self::Proxy(target.unwrap().clone()))
                }
            }
            RouteAction::Static
                if s.proxy.cache.is_none()
                    && s.alias.is_none()
                    && s.try_files.is_empty()
                    && !s.response_headers.iter().any(|h| h.value.contains('$')) =>
            {
                Some(Self::Static)
            }
            RouteAction::Return { status, text }
                if s.proxy.cache.is_none()
                    && !text.contains('$')
                    && !s.response_headers.iter().any(|h| h.value.contains('$')) =>
            {
                let redirect =
                    (300..400).contains(status) && !text.contains('$') && !text.is_empty();
                let reply = super::responses::reply(
                    *status,
                    if redirect {
                        String::new()
                    } else {
                        text.clone()
                    },
                    redirect.then(|| text.clone()),
                );
                let (parts, _) = reply.into_parts();
                let body_bytes: &[u8] = if redirect || [204, 304].contains(status) {
                    b""
                } else {
                    text.as_bytes()
                };
                let worker_count = workers.max(1);
                let workers: Box<[ReplyWorker]> = (0..worker_count)
                    .map(|_| {
                        let headers: Box<[(http::HeaderName, http::HeaderValue)]> = parts
                            .headers
                            .iter()
                            .map(|(k, v)| {
                                (
                                    http::HeaderName::from_bytes(k.as_str().as_bytes())
                                        .expect("validated header name"),
                                    http::HeaderValue::from_bytes(v.as_bytes())
                                        .expect("validated header value"),
                                )
                            })
                            .collect::<Vec<_>>()
                            .into_boxed_slice();
                        ReplyWorker {
                            headers,
                            body: if body_bytes.is_empty() {
                                Bytes::new()
                            } else {
                                Bytes::copy_from_slice(body_bytes)
                            },
                        }
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice();
                Some(Self::Reply {
                    status: parts.status,
                    workers,
                })
            }
            _ => None,
        })
    }
}

pub(super) struct CacheHitData {
    pub status: http::StatusCode,
    pub headers: http::HeaderMap,
    pub initial_age: u64,
    pub stored: u64,
    pub body: Bytes,
}

pub(super) struct StaticHitData {
    pub status: http::StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

pub(super) struct Selected {
    snapshot: Arc<crate::runtime::WorkerSnapshot>,
    prepared_route: usize,
    started: Instant,
    path: String,
    cache_hit: Option<CacheHitData>,
    static_hit: Option<StaticHitData>,
}

fn has_custom_connection_tokens(headers: &http::HeaderMap) -> bool {
    headers.get_all(http::header::CONNECTION).iter().any(|v| {
        if v.to_str().is_err() {
            return true;
        }
        v.as_bytes().split(|&b| b == b',').any(|tok| {
            let tok = tok.trim_ascii();
            !tok.is_empty()
                && !tok.eq_ignore_ascii_case(b"keep-alive")
                && !tok.eq_ignore_ascii_case(b"close")
        })
    })
}

fn cache_request_bypass(request: &Request<Payload>) -> bool {
    !matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
        || !request.body().is_end_stream()
        || super::cache::has_bypass_request_headers(request.headers())
        || has_custom_connection_tokens(request.headers())
}

fn vary_matches(vary: &[(String, Vec<Vec<u8>>)], headers: &http::HeaderMap) -> bool {
    vary.iter().all(|(name, values)| {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.as_bytes())
            .eq(values.iter().map(Vec::as_slice))
    })
}

fn try_cache_hit(
    listener: &Listener,
    request: &Request<Payload>,
    prepared: &super::prepared::Prepared,
    prepared_route: usize,
    target: &PreparedTarget,
    zone: &Arc<Zone>,
    tls: bool,
) -> Option<CacheHitData> {
    if cache_request_bypass(request) {
        return None;
    }
    let orig_uri = request.uri().path_and_query().map_or("/", |p| p.as_str());
    if orig_uri.len() > 8000 {
        return None;
    }
    let now_ms = crate::cache::now();
    let mut cache = prepared
        .worker_cache(listener.worker)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(rmap) = cache
        .route_cache_hits
        .get_mut(prepared_route)
        .and_then(|o| o.as_mut())
        && let Some(hit) = rmap.get_mut(orig_uri)
        && hit.tls == tls
        && hit.generation == zone.generation()
        && now_ms < hit.expires
        && vary_matches(&hit.vary, request.headers())
        && hit.access.touch(now_ms, zone.inactive_ms())
    {
        let bucket = now_ms / 5000;
        let still_live = if hit.last_touch_bucket != bucket {
            hit.last_touch_bucket = bucket;
            zone.touch_in_memory(&hit.digest, request.headers())
        } else {
            true
        };
        if still_live {
            return Some(CacheHitData {
                status: hit.status,
                headers: hit.headers.clone(),
                initial_age: hit.initial_age,
                stored: hit.stored,
                body: hit.body.clone(),
            });
        }
        rmap.remove(orig_uri);
    }
    let route = &prepared.routes[prepared_route].route;
    let digest: Box<str> = if let Some(entry) = cache
        .cache_digests
        .get(prepared_route)
        .and_then(|o| o.as_ref())
        .and_then(|m| m.get(orig_uri))
        && entry.tls == tls
    {
        entry.digest.clone()
    } else {
        let scheme = if tls { "https" } else { "http" };
        // Mirror `cache::scope_cache_key` so namespaced Ingress routes never share
        // unscoped cache entries across namespaces.
        let key = match route.namespace.as_deref() {
            Some(ns) => format!(
                "tenant\0{ns}\0{scheme}\0{}{orig_uri}",
                target.backend.backend.host_header
            ),
            None => format!("{scheme}\0{}{orig_uri}", target.backend.backend.host_header),
        };
        if key.is_empty() || key.len() > 8192 {
            return None;
        }
        let d: Box<str> = crate::cache::digest(&key).into_boxed_str();
        let map = route_slot(&mut cache.cache_digests, prepared_route);
        map.insert_bounded(
            orig_uri.into(),
            CachedDigest {
                tls,
                digest: d.clone(),
            },
            WORKER_CACHE_LIMIT,
        );
        d
    };
    drop(cache);
    let (mem_gen, mem_hit) = zone.lookup_in_memory(&digest, request.headers())?;
    let status = http::StatusCode::from_u16(mem_hit.metadata.status).ok()?;
    let mut clean_headers = (*mem_hit.headers).clone();
    let initial_age = super::cache::sanitize_cached_headers_base(
        &mut clean_headers,
        mem_hit.metadata.length,
        mem_hit.metadata.stored,
    );
    let hot = HotCacheHit {
        digest,
        tls,
        generation: mem_gen,
        headers: clean_headers.clone(),
        initial_age,
        stored: mem_hit.metadata.stored,
        expires: mem_hit.metadata.expires,
        status,
        vary: mem_hit.metadata.vary.clone(),
        body: mem_hit.body.clone(),
        access: mem_hit.access,
        last_touch_bucket: now_ms / 5000,
    };
    let mut cache = prepared
        .worker_cache(listener.worker)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let rmap = route_slot(&mut cache.route_cache_hits, prepared_route);
    rmap.insert_bounded(orig_uri.into(), hot, WORKER_CACHE_LIMIT);
    Some(CacheHitData {
        status,
        headers: clean_headers,
        initial_age,
        stored: mem_hit.metadata.stored,
        body: mem_hit.body,
    })
}

#[cfg(test)]
pub(crate) fn selected_for_test(
    listener: &Listener,
    request: &Request<Payload>,
    tls: bool,
) -> bool {
    select(listener, request, tls, None).is_some()
}

pub(super) fn select(
    listener: &Listener,
    request: &Request<Payload>,
    tls: bool,
    sni: Option<&str>,
) -> Option<Selected> {
    if request.version() != http::Version::HTTP_11
        || request.method() == http::Method::CONNECT
        || listener.shared.telemetry.trace_ratio.is_some()
    {
        return None;
    }
    let host = if request.headers().len() <= 16 {
        let mut host_field: Option<&http::HeaderValue> = None;
        let mut multiple_hosts = false;
        let mut has_connection = false;
        let mut first_content_type = true;
        for (name, value) in request.headers().iter() {
            if *name == TRACEPARENT || *name == header::UPGRADE || *name == header::EXPECT {
                return None;
            }
            if *name == header::TRANSFER_ENCODING
                && crate::proxy::validate_request_transfer_encoding(request.headers()).is_err()
            {
                return None;
            }
            if *name == header::CONTENT_TYPE && first_content_type {
                first_content_type = false;
                if crate::headers::has_grpc_prefix(value.as_bytes()) {
                    return None;
                }
            } else if *name == header::CONNECTION {
                has_connection = true;
            } else if *name == header::HOST {
                if host_field.is_some() {
                    multiple_hosts = true;
                } else {
                    host_field = Some(value);
                }
            }
        }
        if has_connection {
            crate::proxy::validate_connection_header(request.headers()).ok()?;
        }
        crate::proxy::request_host_from_field(
            host_field,
            multiple_hosts,
            request.uri(),
            request.version(),
        )
        .ok()?
    } else {
        if request.headers().contains_key(&TRACEPARENT)
            || request.headers().contains_key(header::UPGRADE)
            || request.headers().contains_key(header::EXPECT)
            || (request.headers().contains_key(header::TRANSFER_ENCODING)
                && crate::proxy::validate_request_transfer_encoding(request.headers()).is_err())
            || request
                .headers()
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()))
        {
            return None;
        }
        if request.headers().contains_key(header::CONNECTION) {
            crate::proxy::validate_connection_header(request.headers()).ok()?;
        }
        crate::proxy::request_host_parts(request.headers(), request.uri(), request.version())
            .ok()?
    };
    let started = Instant::now();
    let snapshot = listener.shared.worker_snapshot();
    if tls
        && let Some(sni) = sni
        && !crate::proxy::tls_sni_matches_host(&snapshot, listener.address, sni, &host, true)
    {
        return None;
    }
    let prepared = snapshot.hyper.as_ref()?;
    if snapshot.gateway.is_some() || !prepared.has_plain {
        return None;
    }
    if !prepared.all_zones.is_empty()
        && !matches!(
            request.method(),
            &http::Method::GET
                | &http::Method::HEAD
                | &http::Method::OPTIONS
                | &http::Method::TRACE
        )
    {
        return None;
    }
    #[cfg(feature = "http3")]
    if tls && prepared.quic.contains_key(&listener.address) {
        return None;
    }
    let path = crate::proxy::normalized_path_view(request.uri().path()).ok()?;
    let (h, r) = snapshot.route_position(listener.address, &host, &path)?;
    if !snapshot.hosts[h].rewrites.is_empty() {
        return None;
    }
    let prepared_route = prepared.route_positions[h][r];
    let route = &prepared.routes[prepared_route].route;
    if route.settings.access_log.is_some() && listener.shared.telemetry.otlp.is_some() {
        return None;
    }
    if (matches!(route.action, RouteAction::Proxy { .. }) || route.script.is_some())
        && (route.settings.proxy_request.buffering
            || !route.settings.client_body_total_timeout.is_zero())
        && !request.body().is_end_stream()
    {
        return None;
    }
    let action = prepared.routes[prepared_route].plain.as_ref()?;
    let mut static_hit = None;
    let cache_hit = match action {
        Action::Static => {
            if !matches!(request.method(), &http::Method::GET | &http::Method::HEAD)
                || [
                    header::RANGE,
                    header::IF_MATCH,
                    header::IF_UNMODIFIED_SINCE,
                    header::IF_NONE_MATCH,
                    header::IF_MODIFIED_SINCE,
                    header::IF_RANGE,
                ]
                .iter()
                .any(|h| request.headers().contains_key(h))
            {
                return None;
            }
            if route.script.is_none() {
                static_hit = lookup_static_cache(listener.worker, prepared, prepared_route, &path);
            }
            None
        }
        Action::CacheProxy { target, zone } => {
            let hit = try_cache_hit(
                listener,
                request,
                prepared,
                prepared_route,
                target,
                zone,
                tls,
            )?;
            Some(hit)
        }
        _ => None,
    };
    if prepared.slash_redirects
        && !path.ends_with('/')
        && !matches!(route.matcher, PathMatch::Exact(_))
        && !route.matcher.is_regex()
        && prepared.slash_redirect_paths.contains(path.as_ref())
    {
        let slash = format!("{path}/");
        if snapshot
            .route(listener.address, &host, &slash)
            .is_some_and(|r| {
                matches!(&r.matcher, PathMatch::NginxPrefix(p) if p == &slash)
                    && matches!(r.action, RouteAction::Proxy { .. })
            })
        {
            return None;
        }
    }
    let path_owned = if matches!(action, Action::Static) && static_hit.is_none() {
        path.into_owned()
    } else {
        String::new()
    };
    Some(Selected {
        snapshot,
        prepared_route,
        started,
        path: path_owned,
        cache_hit,
        static_hit,
    })
}

pub(crate) struct Guard {
    pub worker_shared: Arc<super::WorkerShared>,
    pub response_bytes: u64,
    upload_counts: Option<Arc<Counters>>,
    pub snapshot: Arc<crate::runtime::WorkerSnapshot>,
    prepared_route: usize,
    pub started: Instant,
    worker: u16,
    permit_shard: u8,
    tls: bool,
    backend_attempted: bool,
    pub upstream_started: bool,
    pub selected_backend: Option<Box<str>>,
    pub lease: Option<crate::backend::Lease>,
    pub error: Option<Box<crate::error::Error>>,
    access: Option<Box<crate::proxy::completion::PlainAccessInfo>>,
    pub status: u16,
    finished: bool,
}

impl Guard {
    #[inline]
    pub(super) fn shared(&self) -> &crate::runtime::Shared {
        &self.worker_shared.shared
    }

    #[inline]
    pub(super) fn route(&self) -> &Route {
        &self.snapshot.hyper.as_ref().unwrap().routes[self.prepared_route].route
    }

    pub fn finish(&mut self, delivered: bool, io_failure: u8) {
        if self.finished {
            return;
        }
        self.finished = true;
        if !delivered && self.error.is_none() {
            let kind = match io_failure {
                1 => crate::error::ErrorType::ReadTimedout,
                2 => crate::error::ErrorType::WriteTimedout,
                _ => crate::error::ErrorType::ConnectionClosed,
            };
            self.error = Some(
                crate::error::Error::explain(kind, "downstream did not complete response")
                    .into_down(),
            );
        }
        let route = &self.snapshot.hyper.as_ref().unwrap().routes[self.prepared_route].route;
        let backend = self
            .selected_backend
            .as_deref()
            .or_else(|| match &route.action {
                RouteAction::Proxy { backend, .. } => Some(backend.as_str()),
                _ => None,
            });
        let telemetry = &self.shared().telemetry;
        let metrics = backend.and_then(|name| {
            let prepared = &self.snapshot.hyper.as_ref()?.routes[self.prepared_route];
            let target = if self.selected_backend.is_some() {
                prepared.targets.get(name)?
            } else {
                match prepared.plain.as_ref()? {
                    Action::Proxy(target) | Action::CacheProxy { target, .. } => target,
                    _ => return None,
                }
            };
            target.backend.metrics(telemetry, name)
        });
        let label = backend.map(|b| {
            if metrics.is_some() {
                b
            } else {
                telemetry.label("backend", b)
            }
        });
        let completion = Completion {
            version: http::Version::HTTP_11,
            status: self.status,
            request_bytes: self
                .upload_counts
                .as_ref()
                .map_or(0, |counts| counts.request.load(Ordering::Relaxed))
                as usize,
            response_bytes: self.response_bytes as usize,
            error: self.error.as_deref(),
        };
        let worker = usize::from(self.worker);
        let duration = Proxy::record_completion_shared(
            self.shared(),
            worker,
            self.started,
            self.lease.as_ref().and_then(|lease| {
                Some(UpstreamCompletion {
                    failed: route.settings.proxy_request.failed_status(self.status),
                    lease,
                    label: label?,
                    duration_metric: metrics.map(|m| &m.duration),
                    started: self.upstream_started.then_some(self.started)?,
                })
            }),
            &completion,
        );
        let upstream_failed = self
            .error
            .as_ref()
            .is_some_and(|e| e.esource() == &crate::error::ErrorSource::Upstream);
        telemetry.route_completed_duration_at(worker, Some(route), self.status, duration, None);
        if self.backend_attempted {
            if let Some(metrics) = metrics {
                metrics.completed_at(worker, upstream_failed || self.status >= 500);
            } else if let Some(backend_name) = backend {
                let backend_label = telemetry.label("backend", backend_name);
                telemetry.backend_requests.inc_with_label_values(&[
                    backend_label,
                    if upstream_failed || self.status >= 500 {
                        "error"
                    } else {
                        "ok"
                    },
                ]);
            }
        }
        if let Some(e) = &self.error {
            if upstream_failed {
                telemetry.upstream_errors.inc();
            }
            log::warn!(
                "request failed route={} backend={} upstream={:?} version={}: {e}",
                route.id,
                backend.unwrap_or("-"),
                self.lease.as_ref().map(|l| l.address),
                self.snapshot.version
            );
        }
        if let (Some(access), Some(path)) = (&self.access, route.settings.access_log.as_deref()) {
            crate::proxy::completion::log_plain_access(
                telemetry,
                path,
                &route.settings.log_policy,
                access,
                &route.id,
                backend.unwrap_or("-"),
                self.lease.as_ref().map(|l| l.address),
                &self.snapshot.content_hash,
                self.status,
                self.response_bytes as usize,
            );
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.finish(false, 0);
        if self.permit_shard != u8::MAX {
            let shard = self.permit_shard as usize;
            self.permit_shard = u8::MAX;
            self.shared().requests.release_shard(shard);
        }
    }
}

type PlainBoxFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Response<ResponseBody>, std::convert::Infallible>>
            + Send,
    >,
>;

pub(crate) struct PlainFuture {
    state: PlainFutureState,
}

#[allow(clippy::large_enum_variant)]
enum PlainFutureState {
    Ready(Option<Response<ResponseBody>>),
    Proxy {
        guard: Option<Guard>,
        connection: Option<Arc<Connection>>,
        head: bool,
        future: super::inline::RequestFuture,
    },
    Slow(PlainBoxFuture),
}

impl PlainFuture {
    pub(super) fn ready(response: Response<ResponseBody>) -> Self {
        Self {
            state: PlainFutureState::Ready(Some(response)),
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn from_slow(fut: PlainBoxFuture) -> Self {
        Self {
            state: PlainFutureState::Slow(fut),
        }
    }
}

impl std::future::Future for PlainFuture {
    type Output = Result<Response<ResponseBody>, std::convert::Infallible>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match &mut self.state {
            PlainFutureState::Ready(resp) => std::task::Poll::Ready(Ok(resp.take().unwrap())),
            PlainFutureState::Proxy {
                guard,
                connection,
                head,
                future,
            } => {
                let result = match std::pin::Pin::new(future).poll(cx) {
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                    std::task::Poll::Ready(result) => result,
                };
                let mut guard = guard.take().unwrap();
                let connection = connection.take().unwrap();
                let head = *head;
                match result {
                    Ok((response, received)) => {
                        match finish_upstream_response(&mut guard, response, received) {
                            Ok(response) => std::task::Poll::Ready(Ok(finish_response(
                                guard, connection, response, head, false,
                            ))),
                            Err(failure) => {
                                let response = failure_response(&failure);
                                guard.error = Some(failure);
                                std::task::Poll::Ready(Ok(finish_response(
                                    guard, connection, response, head, false,
                                )))
                            }
                        }
                    }
                    Err(failure) => {
                        let err = upstream_failure(&guard, failure);
                        let response = failure_response(&err);
                        guard.error = Some(err);
                        std::task::Poll::Ready(Ok(finish_response(
                            guard, connection, response, head, false,
                        )))
                    }
                }
            }
            PlainFutureState::Slow(fut) => fut.as_mut().poll(cx),
        }
    }
}

#[inline]
fn finish_response(
    mut guard: Guard,
    connection: Arc<Connection>,
    mut response: Response<Payload>,
    head: bool,
    is_cache_hit: bool,
) -> Response<ResponseBody> {
    guard.status = response.status().as_u16();
    let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
    for (name, value, always) in &prepared.response_headers {
        if *always || [200, 201, 204, 206, 301, 302, 303, 304, 307, 308].contains(&guard.status) {
            match value {
                Value::Constant(value) if !value.is_empty() => {
                    response.headers_mut().append(name.clone(), value.clone());
                }
                Value::CacheStatus if is_cache_hit => {
                    response
                        .headers_mut()
                        .append(name.clone(), http::HeaderValue::from_static("HIT"));
                }
                _ => {}
            }
        }
    }
    if head || [204, 304].contains(&guard.status) {
        *response.body_mut() = Payload::Full(Full::new(Bytes::new()));
    }
    if guard.error.is_some()
        || guard.shared().telemetry.draining.get() != 0
        || guard.route().settings.keepalive.is_zero()
    {
        response
            .headers_mut()
            .insert(header::CONNECTION, http::HeaderValue::from_static("close"));
    }
    #[allow(unused_mut)]
    let (mut parts, body) = response.into_parts();
    #[cfg(target_os = "linux")]
    if let Payload::SendFile(file) = &body {
        parts.extensions.insert(file.clone());
    }
    Response::from_parts(parts, ResponseBody::plain(body, guard, connection))
}

#[cold]
#[inline(never)]
fn fail_ready(
    mut guard: Guard,
    connection: &Arc<Connection>,
    failure: Box<crate::error::Error>,
    head: bool,
) -> PlainFuture {
    let resp = failure_response(&failure);
    guard.error = Some(failure);
    PlainFuture {
        state: PlainFutureState::Ready(Some(finish_response(
            guard,
            connection.clone(),
            resp,
            head,
            false,
        ))),
    }
}

#[cold]
#[inline(never)]
fn upstream_failure(guard: &Guard, failure: super::inline::Failure) -> Box<crate::error::Error> {
    if let Some(err) = guard
        .upload_counts
        .as_ref()
        .and_then(|counts| counts.upstream_request_error())
    {
        return err;
    }
    upstream_error(
        &failure,
        if failure.is_connect() {
            FailurePhase::Connect
        } else {
            FailurePhase::Request
        },
    )
}

enum PlainScriptHeaderOps {
    None,
    Fast(Vec<crate::script::fast::FastHeaderOp>),
    Wasm(Vec<crate::script::HeaderOp>),
}

impl PlainScriptHeaderOps {
    #[inline]
    fn apply(&self, headers: &mut http::HeaderMap) {
        match self {
            Self::None => {}
            Self::Fast(ops) => {
                for op in ops {
                    match op {
                        crate::script::fast::FastHeaderOp::Set(name, value) => {
                            headers.insert(name.clone(), value.clone());
                        }
                        crate::script::fast::FastHeaderOp::Remove(name) => {
                            headers.remove(name);
                        }
                    }
                }
            }
            Self::Wasm(ops) => {
                if !ops.is_empty() {
                    crate::script::apply_header_ops(headers, ops);
                }
            }
        }
    }
}

enum PlainScriptOutcome<'a> {
    Pass {
        rewritten_path: Option<String>,
        header_ops: PlainScriptHeaderOps,
    },
    ProxyTargetKey {
        key: std::borrow::Cow<'a, str>,
        header_ops: PlainScriptHeaderOps,
    },
    Reply(Response<Payload>),
}

#[inline(never)]
fn eval_plain_script<'a>(
    listener: &Listener,
    request: &mut Request<Payload>,
    peer: SocketAddr,
    connection: &Connection,
    route: &'a Route,
    fast_plan: Option<&'a crate::script::fast::FastRequestPlan>,
) -> std::result::Result<PlainScriptOutcome<'a>, Box<crate::error::Error>> {
    let plugin = route.script.as_ref().unwrap();
    if let Some(fast) = fast_plan.or(plugin.fast_request.as_deref()) {
        listener
            .shared
            .telemetry
            .plugin_calls
            .inc_at(listener.worker);
        let result = fast.eval_request_detailed(request).map_err(|e| {
            listener.shared.telemetry.plugin_errors.inc();
            log::error!("plugin {}: {e}", route.id);
            error(500, "plugin execution failed")
        })?;
        for op in &result.header_ops {
            let name = match op {
                crate::script::fast::FastHeaderOp::Set(n, _)
                | crate::script::fast::FastHeaderOp::Remove(n) => n.as_str(),
            };
            if route
                .settings
                .script_policy
                .capabilities
                .is_header_protected(name)
            {
                listener.shared.telemetry.plugin_errors.inc();
                log::error!(
                    "plugin {}: capability: modifying protected header {name} forbidden",
                    route.id
                );
                return Err(error(500, "plugin violated capability policy"));
            }
        }
        let header_ops = if result.header_ops.is_empty() {
            PlainScriptHeaderOps::None
        } else {
            PlainScriptHeaderOps::Fast(result.header_ops)
        };
        return match result.decision {
            crate::script::fast::FastDecisionRef::Pass => Ok(PlainScriptOutcome::Pass {
                rewritten_path: result.rewritten_path,
                header_ops,
            }),
            crate::script::fast::FastDecisionRef::Proxy(name) => {
                let Some(key) = route.allowed_backends.get(name) else {
                    listener.shared.telemetry.plugin_errors.inc();
                    return Err(error(500, "plugin selected an undeclared backend"));
                };
                Ok(PlainScriptOutcome::ProxyTargetKey {
                    key: std::borrow::Cow::Borrowed(key.as_str()),
                    header_ops,
                })
            }
            crate::script::fast::FastDecisionRef::Reply { status, body } => {
                Ok(PlainScriptOutcome::Reply(
                    super::responses::reply_structured(crate::proxy::policy::PluginReply {
                        status: status.as_u16(),
                        headers: Default::default(),
                        body: body.to_vec(),
                    }),
                ))
            }
        };
    }
    let permit = listener
        .shared
        .plugins
        .clone()
        .try_acquire_owned()
        .map_err(|_| error(503, "plugin instance budget exhausted"))?;
    let path_str = crate::proxy::normalized_path_view(request.uri().path())
        .map(std::borrow::Cow::into_owned)
        .unwrap_or_else(|_| request.uri().path().to_owned());
    let host_str =
        crate::proxy::request_host_parts(request.headers(), request.uri(), request.version())
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let req_data = Arc::new(crate::script::RequestData {
        claims: Default::default(),
        method: request.method().as_str().to_owned(),
        path: path_str,
        query: request.uri().query().unwrap_or("").to_owned(),
        host: host_str,
        remote_addr: crate::identity::canonical_ip(connection.proxy_address.unwrap_or(peer).ip())
            .to_string(),
        scheme: if connection.tls { "https" } else { "http" }.into(),
        now_ms,
        headers: crate::script::RequestHeaders::from_http(request.headers()),
        body: None,
        backend_health: Default::default(),
        defense: Default::default(),
    });
    listener.shared.telemetry.plugin_calls.inc();
    let outcome = {
        let _timer = listener.shared.telemetry.plugin_duration.start_timer();
        plugin.eval_request_fast(req_data, route.plugin_config.clone())
    };
    drop(permit);
    let outcome = outcome.map_err(|e| {
        listener.shared.telemetry.plugin_errors.inc();
        log::error!("plugin {}: {e:#}", route.id);
        error(500, "plugin execution failed")
    })?;
    if let Err(e) = route
        .settings
        .script_policy
        .capabilities
        .validate_request_outcome(&outcome, |name| route.allowed_backends.contains_key(name))
    {
        listener.shared.telemetry.plugin_errors.inc();
        log::error!("plugin {}: {e:#}", route.id);
        return Err(error(500, "plugin violated capability policy"));
    }
    if outcome.dropped_logs > 0 {
        listener
            .shared
            .telemetry
            .plugin_logs_dropped
            .inc_by(outcome.dropped_logs);
    }
    for (level, msg) in &outcome.logs {
        if !listener.shared.telemetry.allow_plugin_log("default") {
            listener.shared.telemetry.plugin_logs_dropped.inc();
            continue;
        }
        match *level {
            0 => log::error!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            1 => log::warn!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            2 => log::info!(target: "rgnix::plugin", "[{}] {msg}", route.id),
            _ => log::debug!(target: "rgnix::plugin", "[{}] {msg}", route.id),
        }
    }
    for (name, delta) in &outcome.metrics {
        if *delta > 0
            && route
                .plugin_config
                .as_ref()
                .is_some_and(|c| c.allowed_metrics.contains(name.as_str()))
        {
            let label = listener
                .shared
                .telemetry
                .label("plugin_metric", name.as_str());
            listener
                .shared
                .telemetry
                .plugin_metrics
                .with_label_values(&[label])
                .inc_by(*delta);
        }
    }
    let mut rewritten_path = None;
    if outcome.edits.path.is_some() || outcome.edits.query.is_some() {
        let encoded = match outcome.edits.path.as_deref() {
            Some(raw) => {
                let norm = crate::proxy::normalized_decoded_path(raw)
                    .map_err(|e| error(400, e.to_string()))?;
                let enc = crate::proxy::encode_path(&norm);
                rewritten_path = Some(norm);
                std::borrow::Cow::Owned(enc)
            }
            // Untouched request URI path is already percent-encoded; avoid double-encoding.
            None => std::borrow::Cow::Borrowed(request.uri().path()),
        };
        let q = outcome
            .edits
            .query
            .as_deref()
            .or_else(|| request.uri().query());
        let target_uri = match q {
            Some(q) if !q.is_empty() => format!("{encoded}?{q}"),
            _ => encoded.into_owned(),
        };
        *request.uri_mut() = target_uri
            .parse::<http::Uri>()
            .map_err(|_| error(500, "invalid rewritten URI"))?;
    }
    let header_ops = if outcome.edits.headers.is_empty() {
        PlainScriptHeaderOps::None
    } else {
        PlainScriptHeaderOps::Wasm(outcome.edits.headers)
    };
    match outcome.decision {
        crate::script::Decision::Pass => Ok(PlainScriptOutcome::Pass {
            rewritten_path,
            header_ops,
        }),
        crate::script::Decision::Proxy(name) => {
            let Some(key) = route.allowed_backends.get(&name) else {
                listener.shared.telemetry.plugin_errors.inc();
                return Err(error(500, "plugin selected an undeclared backend"));
            };
            Ok(PlainScriptOutcome::ProxyTargetKey {
                key: std::borrow::Cow::Borrowed(key.as_str()),
                header_ops,
            })
        }
        crate::script::Decision::Reply {
            status,
            headers,
            body,
            reason: _,
        } => Ok(PlainScriptOutcome::Reply(
            super::responses::reply_structured(crate::proxy::policy::PluginReply {
                status,
                headers,
                body,
            }),
        )),
    }
}

pub(super) fn serve_h1(
    listener: &Listener,
    mut request: Request<Payload>,
    peer: SocketAddr,
    connection: &Arc<Connection>,
    mut selected: Selected,
    permit_shard: usize,
) -> PlainFuture {
    let cache_hit = selected.cache_hit.take();
    let static_hit = selected.static_hit.take();
    let static_path = std::mem::take(&mut selected.path);
    let access = {
        let route =
            &selected.snapshot.hyper.as_ref().unwrap().routes[selected.prepared_route].route;
        route.settings.access_log.is_some().then(|| {
            let policy = &route.settings.log_policy;
            let uri: Box<str> = request
                .uri()
                .path_and_query()
                .map_or("/", |p| p.as_str())
                .into();
            let referer = if policy.referer {
                request
                    .headers()
                    .get(header::REFERER)
                    .and_then(|v| v.to_str().ok())
                    .map(Box::<str>::from)
            } else {
                None
            };
            let user_agent = request
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(Box::<str>::from);
            Box::new(crate::proxy::completion::PlainAccessInfo {
                peer: crate::identity::canonical_ip(connection.proxy_address.unwrap_or(peer).ip()),
                method: request.method().clone(),
                uri,
                referer,
                user_agent,
                tls_protocol: connection.tls_protocol,
                tls_cipher: connection.tls_cipher,
                tls_group: connection.tls_group,
            })
        })
    };
    let mut guard = Guard {
        worker_shared: listener.worker_shared.clone(),
        response_bytes: 0,
        upload_counts: None,
        snapshot: selected.snapshot,
        prepared_route: selected.prepared_route,
        started: selected.started,
        worker: listener.worker as u16,
        permit_shard: permit_shard as u8,
        tls: connection.tls,
        backend_attempted: false,
        upstream_started: false,
        selected_backend: None,
        lease: None,
        error: None,
        access,
        status: 499,
        finished: false,
    };
    let read_ms = guard
        .route()
        .settings
        .client_body_timeout
        .as_millis()
        .min(u64::MAX as u128) as u64;
    if connection.read_timeout_ms.load(Ordering::Relaxed) != read_ms {
        connection.read_timeout_ms.store(read_ms, Ordering::Relaxed);
    }
    let write_ms = guard
        .route()
        .settings
        .send_timeout
        .as_millis()
        .min(u64::MAX as u128) as u64;
    if connection.write_timeout_ms.load(Ordering::Relaxed) != write_ms {
        connection
            .write_timeout_ms
            .store(write_ms, Ordering::Relaxed);
    }
    let head = request.method() == http::Method::HEAD;
    if let Some(hit) = cache_hit {
        let mut resp = Response::new(if head || hit.body.is_empty() {
            Payload::Full(Full::new(Bytes::new()))
        } else {
            Payload::Full(Full::new(hit.body))
        });
        *resp.status_mut() = hit.status;
        *resp.headers_mut() = hit.headers;
        let age = hit
            .initial_age
            .saturating_add(crate::cache::now().saturating_sub(hit.stored) / 1000);
        resp.headers_mut().insert(header::AGE, age.into());
        return PlainFuture {
            state: PlainFutureState::Ready(Some(finish_response(
                guard,
                connection.clone(),
                resp,
                head,
                true,
            ))),
        };
    }

    let max_body = guard.route().settings.max_body;
    let client_body_timeout = guard.route().settings.client_body_timeout;
    let small_req_headers = request.headers().len() <= 16;
    if let Err(failure) = check_max_body(&request, max_body) {
        return fail_ready(guard, connection, failure, head);
    }
    let (lease, inline_client, backend_host, selected_override, script_header_ops) = {
        let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
        let (override_target_key, script_header_ops) = if prepared.route.script.is_some() {
            let fast_plan = (!prepared.fast_scripts.is_empty()).then(|| {
                prepared.fast_scripts[listener.worker % prepared.fast_scripts.len()].as_ref()
            });
            match eval_plain_script(
                listener,
                &mut request,
                peer,
                connection,
                &prepared.route,
                fast_plan,
            ) {
                Ok(PlainScriptOutcome::Pass {
                    rewritten_path,
                    header_ops,
                }) => {
                    if !static_path.is_empty()
                        && let Some(rewritten) = rewritten_path
                    {
                        if small_req_headers
                            && let Err(failure) = check_max_body(&request, max_body)
                        {
                            return fail_ready(guard, connection, failure, head);
                        }
                        return serve_h1_rewritten_static(
                            listener, request, connection, guard, head, rewritten,
                        );
                    }
                    (None, header_ops)
                }
                Ok(PlainScriptOutcome::ProxyTargetKey { key, header_ops }) => {
                    (Some(key), header_ops)
                }
                Ok(PlainScriptOutcome::Reply(resp)) => {
                    return PlainFuture {
                        state: PlainFutureState::Ready(Some(finish_response(
                            guard,
                            connection.clone(),
                            resp,
                            head,
                            false,
                        ))),
                    };
                }
                Err(failure) => return fail_ready(guard, connection, failure, head),
            }
        } else {
            (None, PlainScriptHeaderOps::None)
        };
        let selected_override: Option<Box<str>> =
            override_target_key.as_deref().map(Box::<str>::from);
        let target = if let Some(key) = override_target_key.as_deref() {
            let Some(t) = prepared.targets.get(key) else {
                return fail_ready(guard, connection, error(503, "backend unavailable"), head);
            };
            debug_assert!(target_eligible(t, &prepared.route.settings));
            t
        } else {
            match prepared.plain.as_ref().unwrap() {
                Action::Static => {
                    if small_req_headers && let Err(failure) = check_max_body(&request, max_body) {
                        return fail_ready(guard, connection, failure, head);
                    }
                    if let Some(hit) = static_hit {
                        return PlainFuture {
                            state: PlainFutureState::Ready(Some(finish_response(
                                guard,
                                connection.clone(),
                                build_static_hit_response(hit, head),
                                head,
                                false,
                            ))),
                        };
                    }
                    if let Some(resp) = serve_static_cache_hit(listener, head, &static_path, &guard)
                    {
                        return PlainFuture {
                            state: PlainFutureState::Ready(Some(finish_response(
                                guard,
                                connection.clone(),
                                resp,
                                head,
                                false,
                            ))),
                        };
                    }
                    let query = request.uri().query().map(str::to_owned);
                    let shared_listener = detached_listener(listener);
                    let connection = connection.clone();
                    return PlainFuture::from_slow(Box::pin(async move {
                        let resp = match serve_static_plain(
                            &shared_listener,
                            head,
                            query,
                            static_path,
                            &mut guard,
                        )
                        .await
                        {
                            Ok(resp) => resp,
                            Err(failure) => {
                                let resp = failure_response(&failure);
                                guard.error = Some(failure);
                                resp
                            }
                        };
                        Ok(finish_response(guard, connection, resp, head, false))
                    }));
                }
                Action::Reply { status, workers } => {
                    if small_req_headers && let Err(failure) = check_max_body(&request, max_body) {
                        return fail_ready(guard, connection, failure, head);
                    }
                    let w = &workers[listener.worker % workers.len()];
                    let mut resp_headers = std::mem::take(request.headers_mut());
                    resp_headers.clear();
                    for (name, value) in &w.headers {
                        resp_headers.append(name.clone(), value.clone());
                    }
                    let mut resp = Response::new(Payload::Full(Full::new(w.body.clone())));
                    *resp.status_mut() = *status;
                    *resp.headers_mut() = resp_headers;
                    return PlainFuture {
                        state: PlainFutureState::Ready(Some(finish_response(
                            guard,
                            connection.clone(),
                            resp,
                            head,
                            false,
                        ))),
                    };
                }
                Action::Proxy(target) | Action::CacheProxy { target, .. } => target,
            }
        };
        let Some(lease) = target
            .backend
            .backend
            .select_for_worker(listener.worker, "")
        else {
            guard.backend_attempted = true;
            return fail_ready(
                guard,
                connection,
                error(503, "no ready endpoint or backend budget exhausted"),
                head,
            );
        };
        let backend_host = if prepared
            .request_headers
            .iter()
            .any(|(n, v)| *n == header::HOST && matches!(v, Value::Constant(_)))
        {
            None
        } else {
            Some(target.backend.host.clone())
        };
        (
            lease,
            target.inline(listener.worker).clone(),
            backend_host,
            selected_override,
            script_header_ops,
        )
    };
    guard.backend_attempted = true;
    guard.selected_backend = selected_override;
    let address = lease.address;
    guard.lease = Some(lease);
    guard.upstream_started = true;
    let single_host_match = {
        let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
        match prepared.request_headers.as_slice() {
            [(name, Value::Constant(val))] if *name == header::HOST && !val.is_empty() => {
                Some(val.as_bytes())
            }
            _ => None,
        }
    };
    let mut skip_request_headers = false;
    let (te, has_trailer, hop_mask) = if small_req_headers {
        let mut te = false;
        let mut hop_mask = 0u16;
        let mut host_matches = 0u8;
        for (name, value) in request.headers().iter() {
            if let Some(expected_host) = single_host_match
                && *name == header::HOST
            {
                if value.as_bytes() == expected_host && host_matches == 0 {
                    host_matches = 1;
                } else {
                    host_matches = 2;
                }
            }
            if let Some(idx) = crate::proxy::hop_header_index(name) {
                hop_mask |= 1 << idx;
                if idx == 5 && value.as_bytes().eq_ignore_ascii_case(b"trailers") {
                    te = true;
                }
            }
        }
        if host_matches == 1 {
            skip_request_headers = true;
        }
        (te, (hop_mask & (1 << 6)) != 0, hop_mask)
    } else {
        let te = request
            .headers()
            .get(header::TE)
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"trailers"));
        let has_trailer = request.headers().contains_key(header::TRAILER);
        (te, has_trailer, 0)
    };
    let body_has_stream = !request.body().is_end_stream();
    let blocked_trailers = if has_trailer || body_has_stream {
        let base = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route]
            .plain_blocked_trailers;
        match &script_header_ops {
            PlainScriptHeaderOps::None => Some(base.clone()),
            PlainScriptHeaderOps::Fast(ops) => {
                let mut merged = Vec::with_capacity(base.len() + ops.len());
                merged.extend_from_slice(base);
                for op in ops {
                    match op {
                        crate::script::fast::FastHeaderOp::Set(n, _)
                        | crate::script::fast::FastHeaderOp::Remove(n) => merged.push(n.clone()),
                    }
                }
                Some(Arc::new(merged))
            }
            PlainScriptHeaderOps::Wasm(ops) => {
                let mut merged = Vec::with_capacity(base.len() + ops.len());
                merged.extend_from_slice(base);
                for op in ops {
                    if let Ok(n) = header::HeaderName::from_bytes(op.name().as_bytes()) {
                        merged.push(n);
                    }
                }
                Some(Arc::new(merged))
            }
        }
    } else {
        None
    };
    let filtered_trailer = if has_trailer {
        crate::proxy::filter_trailer_header_values(
            request.headers(),
            blocked_trailers.as_deref().map_or(&[], Vec::as_slice),
        )
    } else {
        None
    };
    if small_req_headers {
        if hop_mask != 0 {
            crate::proxy::strip_hop_headers_mask(request.headers_mut(), hop_mask);
        }
    } else {
        strip_hop_headers(request.headers_mut());
    }
    let mut touched_host = skip_request_headers;
    if !skip_request_headers {
        let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
        for (name, value) in &prepared.request_headers {
            if let Value::Constant(value) = value {
                if *name == header::HOST {
                    touched_host = true;
                }
                if value.is_empty() {
                    request.headers_mut().remove(name);
                } else {
                    set_header_if_changed(request.headers_mut(), name, value);
                }
            }
        }
    }
    if !touched_host && let Some(backend_host) = backend_host.as_ref() {
        set_header_if_changed(request.headers_mut(), &header::HOST, backend_host);
    }
    script_header_ops.apply(request.headers_mut());
    if te {
        request
            .headers_mut()
            .insert(header::TE, http::HeaderValue::from_static("trailers"));
    }
    if let Some(trailer) = filtered_trailer {
        request.headers_mut().insert(header::TRAILER, trailer);
    }
    if matches!(*request.method(), http::Method::GET | http::Method::HEAD)
        && (!request.body().is_end_stream() || request.headers().contains_key(header::TRAILER))
        && !request.headers().contains_key(header::CONTENT_LENGTH)
        && !request.headers().contains_key(header::TRANSFER_ENCODING)
    {
        request.headers_mut().insert(
            header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
    }
    let informational = if !request.extensions().is_empty()
        && let Some(mut sender) = request
            .extensions_mut()
            .remove::<hyper::ext::SendInformational>()
    {
        sender.forward(|response| strip_hop_headers(response.headers_mut()));
        Some(sender)
    } else {
        connection.informational_inline(|response| strip_hop_headers(response.headers_mut()))
    };
    let request = request.map(|body| {
        if body.is_end_stream() {
            return RequestBody::empty();
        }
        let counts = Arc::new(Counters::default());
        guard.upload_counts = Some(counts.clone());
        let mut body = RequestBody::new(body, counts, max_body, client_body_timeout);
        if let Some(blocked) = blocked_trailers {
            body.set_blocked_trailers(blocked);
        }
        body
    });
    let future = inline_client.request_with_informational(request, address, informational);
    PlainFuture {
        state: PlainFutureState::Proxy {
            guard: Some(guard),
            connection: Some(connection.clone()),
            head,
            future,
        },
    }
}

#[inline]
fn detached_listener(listener: &Listener) -> Listener {
    Listener {
        worker: listener.worker,
        shared: listener.shared.clone(),
        worker_shared: listener.worker_shared.clone(),
        address: listener.address,
        socket: std::sync::Arc::new(std::sync::Mutex::new(None)),
        drain_timeout: listener.drain_timeout,
        config: listener.config.clone(),
    }
}

#[cold]
#[inline(never)]
fn serve_h1_rewritten_static(
    listener: &Listener,
    request: Request<Payload>,
    connection: &Arc<Connection>,
    mut guard: Guard,
    head: bool,
    static_path: String,
) -> PlainFuture {
    let query = request.uri().query().map(str::to_owned);
    let shared_listener = detached_listener(listener);
    let connection = connection.clone();
    PlainFuture::from_slow(Box::pin(async move {
        let resp = match serve_static_plain(&shared_listener, head, query, static_path, &mut guard)
            .await
        {
            Ok(resp) => resp,
            Err(failure) => {
                let resp = failure_response(&failure);
                guard.error = Some(failure);
                resp
            }
        };
        Ok(finish_response(guard, connection, resp, head, false))
    }))
}

pub(super) async fn serve(
    listener: &Listener,
    request: Request<Payload>,
    peer: SocketAddr,
    connection: Arc<Connection>,
    selected: Selected,
    permit_shard: usize,
) -> Response<ResponseBody> {
    serve_h1(listener, request, peer, &connection, selected, permit_shard)
        .await
        .unwrap()
}

fn static_entry_valid_in_dir(entry: &StaticEntry) -> bool {
    #[cfg(target_os = "linux")]
    if let Some(cstr) = &entry.rel_cstr {
        use std::os::fd::AsRawFd;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // Safety: valid directory fd from cap_std::Dir, single-component CString, valid stat out-ptr.
        let rc = unsafe {
            libc::fstatat(
                entry.dir.dir.as_raw_fd(),
                cstr.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return false;
        }
        let st = unsafe { st.assume_init() };
        #[allow(clippy::unnecessary_cast)]
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || st.st_size < 0
            || st.st_size as u64 != entry.len
            || st.st_dev as u64 != entry.dev
            || st.st_ino as u64 != entry.ino
            || st.st_ctime as i64 != entry.ctime.0
            || st.st_ctime_nsec as i64 != entry.ctime.1
        {
            return false;
        }
        if st.st_mtime >= 0 && st.st_mtime_nsec >= 0 {
            let modified = SystemTime::UNIX_EPOCH
                + std::time::Duration::new(st.st_mtime as u64, st.st_mtime_nsec as u32);
            return modified == entry.modified;
        }
    }
    // Reject paths with any symlink segment cleanly via relative component metadata.
    let mut prefix_end = 0;
    while let Some(slash) = entry.rel[prefix_end..].find('/') {
        let dir_rel = &entry.rel[..prefix_end + slash];
        let Ok(meta) = entry.dir.dir.symlink_metadata(dir_rel) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
        prefix_end += slash + 1;
    }
    let Ok(meta) = entry.dir.dir.symlink_metadata(&entry.rel) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    let Ok(modified) = meta.modified() else {
        return false;
    };
    if meta.len() != entry.len || modified.into_std() != entry.modified {
        return false;
    }
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        if meta.dev() != entry.dev
            || meta.ino() != entry.ino
            || meta.ctime() != entry.ctime.0
            || meta.ctime_nsec() != entry.ctime.1
        {
            return false;
        }
    }
    true
}

fn no_symlink_components(dir: &Dir, rel: &str) -> bool {
    let mut prefix_end = 0;
    while let Some(slash) = rel[prefix_end..].find('/') {
        let dir_rel = &rel[..prefix_end + slash];
        let Ok(meta) = dir.symlink_metadata(dir_rel) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return false;
        }
        prefix_end += slash + 1;
    }
    let Ok(meta) = dir.symlink_metadata(rel) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.file_type().is_file()
}

fn lookup_static_cache(
    worker: usize,
    prepared: &super::prepared::Prepared,
    prepared_route: usize,
    path: &str,
) -> Option<StaticHitData> {
    let mut cache = prepared
        .worker_cache(worker)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let stale_dir = {
        let slot = cache.static_files.get_mut(prepared_route)?.as_mut()?;
        let entry = slot.get(path)?;
        if !entry.dir.is_current() {
            let stale = entry.dir.clone();
            slot.retain(|_, e| !Arc::ptr_eq(&e.dir, &stale));
            Some(stale)
        } else if static_entry_valid_in_dir(entry) {
            return Some(StaticHitData {
                status: entry.status,
                headers: entry.headers.clone(),
                body: entry.body.clone(),
            });
        } else {
            slot.remove(path);
            None
        }
    };
    if let Some(stale) = stale_dir
        && cache
            .static_dirs
            .get(&stale.root)
            .is_some_and(|d| Arc::ptr_eq(d, &stale))
    {
        cache.static_dirs.remove(&stale.root);
    }
    None
}

#[inline]
fn build_static_hit_response(hit: StaticHitData, head: bool) -> Response<Payload> {
    let mut response = Response::new(if head {
        Payload::Full(Full::new(Bytes::new()))
    } else {
        Payload::Full(Full::new(hit.body))
    });
    *response.status_mut() = hit.status;
    *response.headers_mut() = hit.headers;
    response
}

fn serve_static_cache_hit(
    listener: &Listener,
    head: bool,
    path: &str,
    guard: &Guard,
) -> Option<Response<Payload>> {
    let prepared = guard.snapshot.hyper.as_ref().unwrap();
    lookup_static_cache(listener.worker, prepared, guard.prepared_route, path)
        .map(|hit| build_static_hit_response(hit, head))
}

#[cold]
#[inline(never)]
fn serve_static_plain<'a>(
    listener: &'a Listener,
    head: bool,
    query: Option<String>,
    path: String,
    guard: &'a mut Guard,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = crate::error::Result<Response<Payload>>> + Send + 'a>,
> {
    Box::pin(async move {
        let path = path.as_str();
        let prepared = guard.snapshot.hyper.as_ref().unwrap();
        let prepared_route = guard.prepared_route;
        let route = guard.route();

        let open_path = path.to_owned();
        let route_clone = route.clone();
        let method_get = !head;
        let cached_dir = {
            let mut cache = prepared
                .worker_cache(listener.worker)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let dir = cache.static_dirs.get(&route.settings.root).cloned();
            match dir {
                Some(d) if d.is_current() => Some(d),
                Some(_) => {
                    cache.static_dirs.remove(&route.settings.root);
                    None
                }
                None => None,
            }
        };
        let (opened, initial, opened_dir, no_symlink, dev_ino) =
            tokio::task::spawn_blocking(move || {
                let mut opened = static_files::open_route(
                    &route_clone.settings,
                    &open_path,
                    route_clone.matcher.path(),
                )?;
                let mut dir_out = None;
                let mut no_sym = false;
                let mut dev_ino = None;
                let rel = open_path.trim_start_matches('/');
                let initial = if let static_files::Opened::File(file) = &mut opened {
                    if file.length <= STATIC_CACHE_MAX_BYTES && !rel.is_empty() {
                        let dir = match cached_dir {
                            Some(d) if d.is_current() => Some(d),
                            _ => CachedDir::open(&route_clone.settings.root),
                        };
                        if let Some(ref d) = dir
                            && d.is_current()
                            && no_symlink_components(&d.dir, rel)
                        {
                            #[cfg(unix)]
                            {
                                use cap_std::fs::MetadataExt as _;
                                use std::os::unix::fs::MetadataExt as _;
                                if let (Ok(m), Ok(file_meta)) =
                                    (d.dir.symlink_metadata(rel), file.file.metadata())
                                    && m.dev() == file_meta.dev()
                                    && m.ino() == file_meta.ino()
                                    && m.ctime() == file_meta.ctime()
                                    && m.ctime_nsec() == file_meta.ctime_nsec()
                                    && static_files::stat_cache_settled(&file_meta)
                                {
                                    no_sym = true;
                                    dev_ino = Some((m.dev(), m.ino(), (m.ctime(), m.ctime_nsec())));
                                    dir_out = Some(d.clone());
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                if file
                                    .file
                                    .metadata()
                                    .is_ok_and(|meta| static_files::stat_cache_settled(&meta))
                                {
                                    no_sym = true;
                                    dir_out = Some(d.clone());
                                }
                            }
                        }
                        if method_get || no_sym {
                            let mut buffer = vec![0; file.length as usize];
                            std::io::Read::read_exact(&mut file.file, &mut buffer)?;
                            Some(Bytes::from(buffer))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok::<_, std::io::Error>((opened, initial, dir_out, no_sym, dev_ino))
            })
            .await
            .map_err(|e| error(500, e.to_string()))?
            .map_err(|_| error(500, "file access failed"))?;

        let file = match opened {
            static_files::Opened::File(file) => file,
            static_files::Opened::Status(status) => {
                return Ok(super::responses::reply(status, String::new(), None));
            }
            static_files::Opened::NotFound => {
                return Ok(super::responses::reply(404, "not found\n".into(), None));
            }
            static_files::Opened::Forbidden => {
                return Ok(super::responses::reply(403, "forbidden\n".into(), None));
            }
            static_files::Opened::Directory => {
                let query = query.as_deref().unwrap_or("");
                let q = if query.is_empty() {
                    String::new()
                } else {
                    format!("?{query}")
                };
                return Ok(super::responses::reply(
                    301,
                    String::new(),
                    Some(format!("{}/{q}", crate::proxy::encode_path(path))),
                ));
            }
        };

        static EMPTY_HEADERS: std::sync::LazyLock<crate::script::RequestHeaders> =
            std::sync::LazyLock::new(crate::script::RequestHeaders::default);
        let selected = static_files::select(&file, &EMPTY_HEADERS)?;
        let headers = selected.response.headers.clone();
        let status = selected.response.status;

        if no_symlink
            && let (Some(bytes), Some(dir), Some((dev, ino, ctime))) =
                (initial.clone(), opened_dir, dev_ino)
        {
            let mut cache = prepared
                .worker_cache(listener.worker)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.static_dirs.contains_key(&route.settings.root)
                || cache.static_dirs.len() < WORKER_CACHE_LIMIT
            {
                cache
                    .static_dirs
                    .insert(route.settings.root.clone(), dir.clone());
            }
            let rel = path.trim_start_matches('/').to_owned();
            #[cfg(target_os = "linux")]
            let rel_cstr = (!rel.is_empty() && !rel.contains('/') && rel != "." && rel != "..")
                .then(|| std::ffi::CString::new(rel.as_str()).ok())
                .flatten();
            let rmap = route_slot(&mut cache.static_files, prepared_route);
            rmap.insert_bounded(
                path.into(),
                StaticEntry {
                    dir,
                    rel,
                    #[cfg(target_os = "linux")]
                    rel_cstr,
                    #[cfg(unix)]
                    dev,
                    #[cfg(unix)]
                    ino,
                    #[cfg(unix)]
                    ctime,
                    len: file.length,
                    modified: file.modified,
                    status,
                    headers: headers.clone(),
                    body: bytes,
                },
                WORKER_CACHE_LIMIT,
            );
        }

        let empty = head || selected.length == 0;
        let body = if empty {
            Payload::Full(Full::new(Bytes::new()))
        } else if let Some(bytes) = initial {
            Payload::Full(Full::new(bytes))
        } else if cfg!(target_os = "linux") && !guard.tls {
            #[cfg(target_os = "linux")]
            {
                Payload::SendFile(hyper::ext::SendFile {
                    file: Arc::new(file.file),
                    offset: selected.start,
                    length: selected.length,
                })
            }
            #[cfg(not(target_os = "linux"))]
            {
                unreachable!()
            }
        } else {
            super::buffering::file_payload_std(file.file, selected.start, selected.length, ())
        };
        let mut response = Response::new(body);
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    })
}

#[inline]
fn finish_upstream_response(
    guard: &mut Guard,
    mut response: Response<Payload>,
    received: Instant,
) -> crate::error::Result<Response<Payload>> {
    let elapsed = received.saturating_duration_since(guard.started);
    let telemetry = &guard.shared().telemetry;
    let prepared = &guard.snapshot.hyper.as_ref().unwrap().routes[guard.prepared_route];
    let (name, target) = if let Some(override_name) = guard.selected_backend.as_deref() {
        let target = prepared
            .targets
            .get(override_name)
            .ok_or_else(|| error(503, "backend unavailable"))?;
        (override_name, target)
    } else {
        let RouteAction::Proxy { backend: name, .. } = &guard.route().action else {
            return Err(error(
                500,
                "unexpected upstream response for non-proxy route",
            ));
        };
        let target = match prepared.plain.as_ref() {
            Some(Action::Proxy(target) | Action::CacheProxy { target, .. }) => target,
            _ => return Err(error(500, "missing prepared proxy target")),
        };
        (name.as_str(), target)
    };
    match target.backend.metrics(telemetry, name) {
        Some(metrics) => {
            metrics
                .headers
                .observe_duration_at(usize::from(guard.worker), elapsed);
        }
        None => telemetry
            .traffic
            .upstream_headers
            .with_label_values(&[telemetry.label("backend", name)])
            .observe_duration(elapsed),
    }
    if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(error(502, "unsolicited upstream upgrade"));
    }
    if response.headers().contains_key(header::TRANSFER_ENCODING)
        && response.headers().contains_key(header::CONTENT_LENGTH)
    {
        return Err(error(
            502,
            "upstream response contained both Transfer-Encoding and Content-Length",
        ));
    }
    let is_no_content = response.status() == http::StatusCode::NO_CONTENT;
    static X_ACCEL_BUFFERING: header::HeaderName =
        header::HeaderName::from_static("x-accel-buffering");
    static X_ACCEL_EXPIRES: header::HeaderName = header::HeaderName::from_static("x-accel-expires");
    let headers = response.headers_mut();
    let mut hop_mask = 0u16;
    let mut has_trailer = false;
    let mut has_accel_buffering = false;
    let mut has_accel_expires = false;
    let mut conn_count = 0u8;
    let mut conn_simple = true;
    for (name, value) in headers.iter() {
        if let Some(idx) = crate::proxy::hop_header_index(name) {
            hop_mask |= 1 << idx;
            if idx == 0 {
                conn_count = conn_count.saturating_add(1);
                conn_simple = conn_count == 1 && {
                    let b = value.as_bytes().trim_ascii();
                    b.eq_ignore_ascii_case(b"keep-alive") || b.eq_ignore_ascii_case(b"close")
                };
            } else if idx == 6 {
                has_trailer = true;
            }
        } else if *name == X_ACCEL_BUFFERING {
            has_accel_buffering = true;
        } else if *name == X_ACCEL_EXPIRES {
            has_accel_expires = true;
        }
    }
    let filtered_trailer = if has_trailer {
        crate::proxy::filter_response_trailer_header(headers)
    } else {
        None
    };
    if hop_mask == 1 && conn_count == 1 && conn_simple {
        headers.remove(header::CONNECTION);
    } else if hop_mask != 0 {
        crate::proxy::strip_hop_headers_mask(headers, hop_mask);
    }
    if let Some(trailer) = filtered_trailer {
        headers.insert(header::TRAILER, trailer);
    }
    if is_no_content {
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);
    }
    let settings = &guard.route().settings;
    if settings.proxy.buffering || has_accel_buffering || has_accel_expires {
        super::buffering::try_coalesce_sync(
            response,
            &settings.proxy,
            settings.read_timeout,
            has_accel_buffering,
            has_accel_expires,
        )
        .map_err(|e| upstream_error(e.as_ref(), FailurePhase::Response))
    } else {
        Ok(response)
    }
}

#[inline]
fn check_max_body(request: &Request<Payload>, max_body: u64) -> crate::error::Result<()> {
    if max_body > 0
        && request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|n| n > max_body)
    {
        return Err(error(413, "request body too large"));
    }
    Ok(())
}

#[inline]
fn set_header_if_changed(
    headers: &mut http::HeaderMap,
    name: &header::HeaderName,
    value: &http::HeaderValue,
) {
    match headers.entry(name) {
        http::header::Entry::Occupied(mut entry) => {
            let mut iter = entry.iter();
            if iter.next() == Some(value) && iter.next().is_none() {
                return;
            }
            entry.insert(value.clone());
        }
        http::header::Entry::Vacant(entry) => {
            entry.insert(value.clone());
        }
    }
}
