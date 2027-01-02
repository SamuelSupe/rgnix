mod completion;
pub(crate) mod hyper;
pub mod l4;
pub(crate) mod mirror;
pub(crate) mod planning;
mod policy;
pub(crate) mod static_files;
use crate::{error::Result, headers::RequestHeader};
use crate::{
    model::*,
    runtime::Shared,
    script::{self, RequestData},
};
pub use hyper::buffering::{max_global_response_spool, set_max_global_response_spool};
use std::{net::SocketAddr, sync::Arc, time::Instant};

pub struct Proxy {
    pub shared: Arc<Shared>,
    pub listener: SocketAddr,
    pub tls: bool,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct StainingContext {
    pub traffic_type: &'static str,
    pub variant: Option<String>,
    pub version: Option<String>,
    pub commit: Option<String>,
    pub experiment_id: Option<String>,
    pub agent_task_id: Option<String>,
    pub pair_id: Option<String>,
    pub warmup: bool,
    pub script_digest: Option<String>,
    pub script_decision: Option<&'static str>,
    pub script_reason: Option<String>,
}

impl StainingContext {
    pub(crate) fn for_each_otlp_attr(&self, mut f: impl FnMut(&'static str, &str)) {
        for (k, v) in [
            (
                "rgnix.traffic_type",
                (!self.traffic_type.is_empty()).then_some(self.traffic_type),
            ),
            ("rgnix.variant", self.variant.as_deref()),
            ("rgnix.service.version", self.version.as_deref()),
            ("rgnix.git.commit", self.commit.as_deref()),
            ("rgnix.exp.id", self.experiment_id.as_deref()),
            ("rgnix.agent.task_id", self.agent_task_id.as_deref()),
            ("rgnix.pair_id", self.pair_id.as_deref()),
            ("rgnix.warmup", self.warmup.then_some("true")),
            ("rgnix.script.digest", self.script_digest.as_deref()),
            ("rgnix.script.decision", self.script_decision),
            ("rgnix.script.reason", self.script_reason.as_deref()),
        ] {
            if let Some(v) = v {
                f(k, v);
            }
        }
    }

    pub(crate) fn otlp_attrs(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        self.for_each_otlp_attr(|k, v| out.push((k.into(), v.into())));
        out
    }

    pub(crate) fn baggage_entries(&self) -> Vec<(&str, &str)> {
        [
            (
                "rgnix.traffic_type",
                (!self.traffic_type.is_empty()).then_some(self.traffic_type),
            ),
            ("rgnix.variant", self.variant.as_deref()),
            ("rgnix.service_version", self.version.as_deref()),
            ("rgnix.exp_id", self.experiment_id.as_deref()),
            ("rgnix.pair_id", self.pair_id.as_deref()),
            ("rgnix.warmup", self.warmup.then_some("true")),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
    }
}

pub struct Context {
    pub(crate) snapshot: Option<Arc<RuntimeSnapshot>>,
    pub(crate) route: Option<Arc<Route>>,
    pub(crate) request: RequestData,
    server_name: String,
    request_authority: String,
    original_uri: String,
    backend: Option<String>,
    uri: Option<String>,
    edits: script::Edits,
    execution: Option<script::Execution>,
    pending_response_edits: Option<Vec<script::HeaderOp>>,
    response_plugin_ran: bool,
    phase_ctx: Option<Box<[u8]>>,
    started: Instant,
    status: u16,
    request_permit: Option<crate::runtime::RequestPermit>,
    plugin_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    upstream_address: Option<SocketAddr>,
    upstream_lease: Option<crate::backend::Lease>,
    upstream_started: Option<Instant>,
    upstream_attempt_started: Option<Instant>,
    upstream_attempt_failed: bool,
    original_peer: String,
    scheme: String,
    traffic_permit: Option<crate::traffic::Permit>,
    pre_auth_permit: Option<crate::traffic::Permit>,
    grpc_status: Option<u16>,
    tenant_request: Option<crate::tenancy::Permit>,
    tenant_plugin: Option<crate::tenancy::Permit>,
    trace: Option<Box<crate::otlp::trace::Trace>>,
    affinity_cookie: Option<String>,
    cache_status: Option<&'static str>,
    cache_error: Option<Box<crate::error::Error>>,
    cache_origin_failed: bool,
    cache_reader: Option<crate::cache::ReaderLease>,
    rollout_stage: usize,
    rollout_epoch: u64,
    mirror: Option<Box<mirror::MirrorRequest>>,
    script_mirrors: Vec<String>,
    pub(crate) defense_mirror: Option<String>,
    pub(crate) mirror_loop_detected: bool,
    pub(crate) defense_exempt: bool,
    pub(crate) defense_headers: Vec<(String, String)>,
    pub(crate) cors_origin: Option<String>,
    staining: StainingContext,
    tls_protocol: Option<&'static str>,
    tls_cipher: Option<&'static str>,
    tls_group: Option<&'static str>,
}
pub(crate) const ADD_HEADER_STATUSES: &[u16] = &[200, 201, 204, 206, 301, 302, 303, 304, 307, 308];

const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'?')
    .add(b'<')
    .add(b'>')
    .add(b'\\')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

fn validate_percent_escapes(bytes: &[u8]) -> anyhow::Result<()> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            anyhow::ensure!(
                i + 2 < bytes.len()
                    && bytes[i + 1].is_ascii_hexdigit()
                    && bytes[i + 2].is_ascii_hexdigit(),
                "invalid percent escape"
            );
            i += 2;
        }
        i += 1;
    }
    Ok(())
}

/// Parses and validates all `Content-Length` headers (RFC 9110 §8.6 / RFC 9114 §4.1.2),
/// rejecting non-numeric, empty, or conflicting duplicate values.
pub(crate) fn parse_validated_content_length(
    headers: &http::HeaderMap,
) -> std::result::Result<Option<u64>, &'static str> {
    let mut expected: Option<u64> = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        let s = value
            .to_str()
            .map_err(|_| "invalid Content-Length header")?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid Content-Length header");
        }
        let parsed = s
            .parse::<u64>()
            .map_err(|_| "invalid Content-Length header")?;
        if let Some(prev) = expected {
            if prev != parsed {
                return Err("conflicting Content-Length headers");
            }
        } else {
            expected = Some(parsed);
        }
    }
    Ok(expected)
}

fn error(status: u16, message: impl Into<String>) -> Box<crate::error::Error> {
    crate::error::Error::explain(crate::error::ErrorType::HTTPStatus(status), message.into())
}

pub fn normalized_path(path: &str) -> anyhow::Result<String> {
    normalized_path_view(path).map(std::borrow::Cow::into_owned)
}

pub(crate) fn max_uri_bytes() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_MAX_URI_BYTES", 8192usize, 1024, 4 * 1024 * 1024)
    })
}

pub(crate) fn normalized_path_view(path: &str) -> anyhow::Result<std::borrow::Cow<'_, str>> {
    let limit = max_uri_bytes();
    anyhow::ensure!(path.len() <= limit, "URI exceeds {limit} bytes");
    let bytes = path.as_bytes();
    if bytes.first() == Some(&b'/') {
        let mut clean = true;
        let mut prev = 0u8;
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, 0 | b'\\' | b'\r' | b'\n' | b'%')
                || (b == b'/' && prev == b'/')
                || (b == b'.' && prev == b'/' && {
                    let next = bytes.get(i + 1).copied();
                    let next2 = bytes.get(i + 2).copied();
                    matches!(next, None | Some(b'/'))
                        || (next == Some(b'.') && matches!(next2, None | Some(b'/')))
                })
            {
                clean = false;
                break;
            }
            prev = b;
            i += 1;
        }
        if clean {
            return Ok(std::borrow::Cow::Borrowed(path));
        }
    }
    let has_encoded_slash = bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'2' && (w[2] == b'f' || w[2] == b'F'));
    if has_encoded_slash {
        // RFC 3986 §2.2 & §5.2.4: `%2f` is a reserved delimiter and must not participate in
        // dot-segment traversal or empty-slash ambiguity across proxy/backend parsers.
        for seg in path.split('/') {
            let seg_dec = if seg.as_bytes().contains(&b'%') {
                validate_percent_escapes(seg.as_bytes())?;
                percent_encoding::percent_decode_str(seg).decode_utf8()?
            } else {
                std::borrow::Cow::Borrowed(seg)
            };
            anyhow::ensure!(
                !matches!(seg_dec.as_ref(), "." | "..")
                    && !seg_dec.contains("//")
                    && !seg_dec.split('/').any(|s| matches!(s, "." | "..")),
                "ambiguous encoded slash in path"
            );
        }
    }
    let decoded = if bytes.contains(&b'%') {
        validate_percent_escapes(bytes)?;
        percent_encoding::percent_decode_str(path).decode_utf8()?
    } else {
        std::borrow::Cow::Borrowed(path)
    };
    anyhow::ensure!(
        decoded.starts_with('/') && !decoded.contains(['\0', '\\', '\r', '\n']),
        "invalid path"
    );
    if has_encoded_slash {
        anyhow::ensure!(
            !decoded.contains("//") && !decoded.split('/').any(|c| matches!(c, "." | "..")),
            "ambiguous encoded slash in path"
        );
    }
    if !decoded.contains("//") && !decoded.split('/').any(|c| matches!(c, "." | "..")) {
        Ok(decoded)
    } else {
        normalize_decoded_path(&decoded).map(std::borrow::Cow::Owned)
    }
}

pub(crate) fn normalized_decoded_path(decoded: &str) -> anyhow::Result<String> {
    normalize_decoded_path(decoded)
}

#[inline]
fn is_raw_single_dot(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

#[inline]
fn is_raw_double_dot(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case("%2e%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
}

/// Returns true if a raw request path contains repeated slashes or dot-segments
/// (literal or percent-encoded `.` / `..`) that could cause proxy-vs-backend
/// routing divergence if forwarded un-normalized.
#[inline]
pub(crate) fn path_needs_canonicalization(raw_path: &str) -> bool {
    let bytes = raw_path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.windows(2).any(|w| w == b"//") {
        return true;
    }
    raw_path
        .split('/')
        .any(|seg| is_raw_single_dot(seg) || is_raw_double_dot(seg))
}

/// Canonicalizes dot-segments (`.`, `..`, `%2e`, `%2e%2e`, `.%2e`, `%2e.`) and
/// repeated slashes (`//`) in a raw URI path while preserving all other
/// percent-encodings (such as `%2F`, `%20`, `%252e%252e`).
pub(crate) fn canonicalize_raw_path(raw_path: &str) -> std::borrow::Cow<'_, str> {
    if !path_needs_canonicalization(raw_path) {
        return std::borrow::Cow::Borrowed(raw_path);
    }
    let trailing_slash = raw_path.ends_with('/')
        || raw_path
            .rsplit('/')
            .next()
            .is_some_and(|seg| is_raw_single_dot(seg) || is_raw_double_dot(seg));
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw_path.split('/') {
        if seg.is_empty() || is_raw_single_dot(seg) {
            continue;
        }
        if is_raw_double_dot(seg) {
            parts.pop();
            continue;
        }
        parts.push(seg);
    }
    let mut out = format!("/{}", parts.join("/"));
    if trailing_slash && out.len() > 1 {
        out.push('/');
    }
    std::borrow::Cow::Owned(out)
}

/// Canonicalizes dot-segments and repeated slashes in a raw origin-form URI
/// (`path` or `path?query`), preserving the query string and non-dot escapes.
pub(crate) fn canonicalize_raw_uri(raw_uri: &str) -> std::borrow::Cow<'_, str> {
    let (path, query) = raw_uri
        .split_once('?')
        .map_or((raw_uri, None), |(p, q)| (p, Some(q)));
    match canonicalize_raw_path(path) {
        std::borrow::Cow::Borrowed(_) => std::borrow::Cow::Borrowed(raw_uri),
        std::borrow::Cow::Owned(canon) => std::borrow::Cow::Owned(match query {
            Some(q) => format!("{canon}?{q}"),
            None => canon,
        }),
    }
}

fn normalize_decoded_path(decoded: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        decoded.starts_with('/') && !decoded.contains(['\0', '\\', '\r', '\n']),
        "invalid path"
    );
    if !decoded.contains("//") && !decoded.split('/').any(|c| matches!(c, "." | "..")) {
        return Ok(decoded.to_owned());
    }
    let mut components = vec![];
    for c in decoded.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                anyhow::ensure!(components.pop().is_some(), "path escapes root");
            }
            _ => components.push(c),
        }
    }
    let mut normalized = format!("/{}", components.join("/"));
    if (decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/.."))
        && normalized != "/"
    {
        normalized.push('/');
    }
    Ok(normalized)
}

impl Proxy {
    pub(crate) fn new_ctx(&self) -> Context {
        Context {
            snapshot: None,
            route: None,
            request: RequestData::default(),
            server_name: String::new(),
            request_authority: String::new(),
            original_uri: String::new(),
            backend: None,
            uri: None,
            edits: script::Edits::default(),
            execution: None,
            pending_response_edits: None,
            response_plugin_ran: false,
            phase_ctx: None,
            started: Instant::now(),
            status: 0,
            request_permit: None,
            plugin_permit: None,
            upstream_address: None,
            upstream_lease: None,
            upstream_started: None,
            upstream_attempt_started: None,
            upstream_attempt_failed: false,
            original_peer: String::new(),
            scheme: if self.tls { "https" } else { "http" }.into(),
            traffic_permit: None,
            pre_auth_permit: None,
            grpc_status: None,
            tenant_request: None,
            tenant_plugin: None,
            trace: None,
            affinity_cookie: None,
            cache_status: None,
            cache_error: None,
            cache_origin_failed: false,
            cache_reader: None,
            rollout_stage: 0,
            rollout_epoch: 0,
            mirror: None,
            script_mirrors: Vec::new(),
            defense_mirror: None,
            mirror_loop_detected: false,
            defense_exempt: false,
            defense_headers: Vec::new(),
            cors_origin: None,
            staining: StainingContext::default(),
            tls_protocol: None,
            tls_cipher: None,
            tls_group: None,
        }
    }
}

pub(crate) fn validate_connection_header(headers: &http::HeaderMap) -> Result<()> {
    for value in headers.get_all(http::header::CONNECTION) {
        let bytes = value.as_bytes();
        // RFC 9110 §7.6.1: Connection lists HTTP token field names; reject obs-text/non-ASCII.
        if !bytes.is_ascii() {
            return Err(error(400, "invalid Connection header"));
        }
        for raw in bytes.split(|&b| b == b',') {
            let trimmed = raw.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            if http::header::HeaderName::from_bytes(trimmed).is_err() {
                return Err(error(400, "invalid Connection header token"));
            }
            if trimmed.eq_ignore_ascii_case(b"content-length")
                || trimmed.eq_ignore_ascii_case(b"transfer-encoding")
                || trimmed.eq_ignore_ascii_case(b"host")
            {
                return Err(error(
                    400,
                    "connection header names a framing or routing field",
                ));
            }
        }
    }
    Ok(())
}

/// Validates HTTP/1.1 `Transfer-Encoding` request headers. Only a single `chunked`
/// coding is decoded by rgnix; duplicate `chunked` is rejected with `400` and any
/// other transfer-coding (e.g. `gzip, chunked`) is rejected with `501` per RFC 9112 §6.1.
pub(crate) fn validate_request_transfer_encoding(headers: &http::HeaderMap) -> Result<()> {
    let mut chunked_count = 0usize;
    for value in headers.get_all(http::header::TRANSFER_ENCODING) {
        let bytes = value.as_bytes();
        if !bytes.is_ascii() {
            return Err(error(400, "invalid Transfer-Encoding header"));
        }
        for raw in bytes.split(|&b| b == b',') {
            let trimmed = raw.trim_ascii();
            if trimmed.is_empty() {
                continue;
            }
            if !trimmed.eq_ignore_ascii_case(b"chunked") {
                return Err(error(501, "unsupported Transfer-Encoding coding"));
            }
            chunked_count += 1;
            if chunked_count > 1 {
                return Err(error(400, "duplicate chunked Transfer-Encoding"));
            }
        }
    }
    Ok(())
}

/// RFC 9110 §6.5.1 forbidden response trailer field names (strict superset of
/// `is_forbidden_trailer`).
pub(crate) fn is_forbidden_response_trailer(name: &http::HeaderName) -> bool {
    is_forbidden_trailer(name)
        || matches!(
            name.as_str(),
            "set-cookie"
                | "vary"
                | "cache-control"
                | "content-encoding"
                | "content-type"
                | "content-range"
                | "location"
                | "www-authenticate"
                | "age"
                | "expires"
                | "date"
        )
}

fn filter_header_map_by(
    trailers: &mut http::HeaderMap,
    is_blocked: impl Fn(&http::HeaderName) -> bool,
) {
    let drop_names: Vec<http::HeaderName> = trailers
        .keys()
        .filter(|name| is_blocked(name))
        .cloned()
        .collect();
    for name in drop_names {
        trailers.remove(name);
    }
}

fn filter_trailer_header_by(
    headers: &http::HeaderMap,
    is_blocked: impl Fn(&http::HeaderName) -> bool,
) -> Option<http::HeaderValue> {
    let mut kept = Vec::new();
    for value in headers.get_all(http::header::TRAILER) {
        for raw in value.as_bytes().split(|&b| b == b',') {
            let tok = raw.trim_ascii();
            if tok.is_empty() {
                continue;
            }
            let Ok(name) = http::header::HeaderName::from_bytes(tok) else {
                continue;
            };
            if !is_blocked(&name) && !kept.contains(&name) {
                kept.push(name);
            }
        }
    }
    if kept.is_empty() {
        return None;
    }
    let joined = kept
        .iter()
        .map(http::HeaderName::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    http::HeaderValue::from_str(&joined).ok()
}

pub(crate) fn filter_response_trailer_map(trailers: &mut http::HeaderMap) {
    filter_header_map_by(trailers, is_forbidden_response_trailer);
}

pub(crate) fn filter_response_trailer_header(
    headers: &http::HeaderMap,
) -> Option<http::HeaderValue> {
    filter_trailer_header_by(headers, is_forbidden_response_trailer)
}

/// RFC 9110 §6.5.1 forbidden trailer field names that must never be forwarded
/// or declared in `Trailer` headers.
pub(crate) fn is_forbidden_trailer(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "upgrade"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "host"
            | "authorization"
            | "content-length"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "expect"
    )
}

pub(crate) fn filter_trailer_map(trailers: &mut http::HeaderMap, blocked: &[http::HeaderName]) {
    filter_header_map_by(trailers, |name| {
        is_forbidden_trailer(name) || blocked.contains(name)
    });
}

pub(crate) fn filter_trailer_header_values(
    headers: &http::HeaderMap,
    blocked: &[http::HeaderName],
) -> Option<http::HeaderValue> {
    filter_trailer_header_by(headers, |name| {
        is_forbidden_trailer(name) || blocked.contains(name)
    })
}

#[inline]
fn resolve_effective_tls_cert(
    host: &crate::model::TlsHost,
    lookup_name: &str,
    acme: Option<&crate::acme::AcmeState>,
    now_unix: Option<i64>,
) -> Option<Arc<crate::model::Certificate>> {
    if let Some(issued) = acme.and_then(|a| a.lookup_issued(lookup_name))
        && issued.matches_name(&host.name)
        && match now_unix {
            Some(now) => issued.valid_time_at(now).is_ok(),
            None => issued.valid_time().is_ok(),
        }
    {
        return Some(issued);
    }
    host.certificate.clone()
}

/// Fast-path SNI + certificate validity + `client_auth == Off` check for `plain.rs`.
/// Returns `Some((not_before_unix, not_after_unix))` when eligible for connection-level caching.
#[inline]
pub(crate) fn tls_plain_verify_host_with_acme(
    snapshot: &RuntimeSnapshot,
    listener: SocketAddr,
    sni: &str,
    request_host: &str,
    now_unix: i64,
    acme: Option<&crate::acme::AcmeState>,
) -> Option<(i64, i64)> {
    let req_tls = snapshot.indexed_tls_host(listener, request_host)?;
    if req_tls.client_auth.mode != crate::security::mtls::Mode::Off {
        return None;
    }
    let req_cert = resolve_effective_tls_cert(req_tls, request_host, acme, Some(now_unix))?;
    req_cert.valid_time_at(now_unix).ok()?;
    let (nb, na) = (req_cert.not_before_unix?, req_cert.not_after_unix?);
    if request_host == sni {
        return Some((nb, na));
    }
    let sni_tls = snapshot.indexed_tls_host(listener, sni)?;
    if std::ptr::eq(sni_tls, req_tls) {
        return Some((nb, na));
    }
    // Gateway API HTTPS listeners (GEP-3567) isolate connections per listener:
    // a request whose Host selects a different Gateway listener than the TLS SNI
    // must fall through to 421 Misdirected Request even when listeners share a cert.
    if snapshot.gateway.is_some() {
        return None;
    }
    if sni_tls.client_auth.mode != crate::security::mtls::Mode::Off
        || sni_tls.client_auth.store_id != req_tls.client_auth.store_id
    {
        return None;
    }
    let sni_cert = resolve_effective_tls_cert(sni_tls, sni, acme, Some(now_unix))?;
    if Arc::ptr_eq(&sni_cert, &req_cert) {
        return Some((nb, na));
    }
    match (
        sni_cert.leaf.digest(openssl::hash::MessageDigest::sha256()),
        req_cert.leaf.digest(openssl::hash::MessageDigest::sha256()),
    ) {
        (Ok(a), Ok(b)) if a.as_ref() == b.as_ref() => Some((nb, na)),
        _ => None,
    }
}

/// Fast-path SNI + certificate validity + `client_auth == Off` check without live ACME state.
#[cfg(test)]
#[inline]
#[allow(dead_code)]
pub(crate) fn tls_plain_verify_host(
    snapshot: &RuntimeSnapshot,
    listener: SocketAddr,
    sni: &str,
    request_host: &str,
    now_unix: i64,
) -> Option<(i64, i64)> {
    tls_plain_verify_host_with_acme(snapshot, listener, sni, request_host, now_unix, None)
}

/// Verifies RFC 9110 §15.5.21 / RFC 9113 §9.1.1 SNI-to-Host binding on TLS listeners.
/// Returns `false` (421 Misdirected Request) when the request host selects a withdrawn/expired
/// certificate, a different TLS certificate than the negotiated SNI, or (when
/// `require_same_client_auth` is true, i.e. OpenSSL TCP listeners) a different mTLS policy.
/// HTTP/3 negotiates a listener-wide CA union and enforces per-host `client_auth.authorize`
/// immediately after this check.
pub(crate) fn tls_sni_matches_host_with_acme(
    snapshot: &RuntimeSnapshot,
    listener: SocketAddr,
    sni: &str,
    request_host: &str,
    require_same_client_auth: bool,
    acme: Option<&crate::acme::AcmeState>,
) -> bool {
    let Some(req_tls) = snapshot.indexed_tls_host(listener, request_host) else {
        return false;
    };
    let Some(req_cert) = resolve_effective_tls_cert(req_tls, request_host, acme, None) else {
        return false;
    };
    if req_cert.valid_time().is_err() {
        return false;
    }
    let Some(sni_tls) = snapshot.indexed_tls_host(listener, sni) else {
        return false;
    };
    if std::ptr::eq(sni_tls, req_tls) {
        return true;
    }
    // Gateway API HTTPS listeners (GEP-3567) require 421 Misdirected Request whenever
    // the request Host/authority selects a different Gateway listener than the TLS SNI,
    // even if both listeners share the same certificate and mTLS policy.
    if snapshot.gateway.is_some() {
        return false;
    }
    if require_same_client_auth
        && (sni_tls.client_auth.mode != req_tls.client_auth.mode
            || sni_tls.client_auth.store_id != req_tls.client_auth.store_id)
    {
        return false;
    }
    let Some(sni_cert) = resolve_effective_tls_cert(sni_tls, sni, acme, None) else {
        return false;
    };
    if Arc::ptr_eq(&sni_cert, &req_cert) {
        return true;
    }
    match (
        sni_cert.leaf.digest(openssl::hash::MessageDigest::sha256()),
        req_cert.leaf.digest(openssl::hash::MessageDigest::sha256()),
    ) {
        (Ok(a), Ok(b)) => a.as_ref() == b.as_ref(),
        _ => false,
    }
}

#[cfg(test)]
pub(crate) fn tls_sni_matches_host(
    snapshot: &RuntimeSnapshot,
    listener: SocketAddr,
    sni: &str,
    request_host: &str,
    require_same_client_auth: bool,
) -> bool {
    tls_sni_matches_host_with_acme(
        snapshot,
        listener,
        sni,
        request_host,
        require_same_client_auth,
        None,
    )
}

pub(crate) fn request_host_from_field<'a>(
    field: Option<&'a http::HeaderValue>,
    multiple_hosts: bool,
    uri: &'a http::Uri,
    version: http::Version,
) -> Result<std::borrow::Cow<'a, str>> {
    fn parse(value: &str) -> Result<std::borrow::Cow<'_, str>> {
        // Only a strict reg-name/decimal-port subset bypasses Authority's owning
        // parser. IPv6, escapes and unusual syntax retain its validation rules.
        let bytes = value.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 1024 {
            let mut colon = None;
            let mut upper = false;
            let mut simple = true;
            for (idx, &b) in bytes.iter().enumerate() {
                if b == b':' {
                    if colon.is_some() {
                        simple = false;
                        break;
                    }
                    colon = Some(idx);
                } else if colon.is_some() {
                    if !b.is_ascii_digit() {
                        simple = false;
                        break;
                    }
                } else if b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-') {
                } else if b.is_ascii_uppercase() {
                    upper = true;
                } else {
                    simple = false;
                    break;
                }
            }
            if simple {
                let host_end = match colon {
                    Some(idx)
                        if idx > 0
                            && idx + 1 < bytes.len()
                            && value[idx + 1..].parse::<u16>().is_ok() =>
                    {
                        idx
                    }
                    None => bytes.len(),
                    _ => 0,
                };
                if host_end > 0 {
                    let host = &value[..host_end];
                    return Ok(if upper {
                        std::borrow::Cow::Owned(host.to_ascii_lowercase())
                    } else {
                        std::borrow::Cow::Borrowed(host)
                    });
                }
            }
        }
        let authority = value
            .parse::<http::uri::Authority>()
            .map_err(|_| error(400, "invalid request authority"))?;
        if authority.host().is_empty() || value.contains('@') {
            return Err(error(400, "invalid request authority"));
        }
        let after_host = &value[authority.host().len()..];
        if !after_host.is_empty() {
            let Some(port_str) = after_host.strip_prefix(':') else {
                return Err(error(400, "invalid request authority"));
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return Err(error(400, "invalid request authority"));
            }
        }
        Ok(std::borrow::Cow::Owned(
            authority.host().to_ascii_lowercase(),
        ))
    }
    let host = field
        .map(|value| {
            let value = value
                .to_str()
                .map_err(|_| error(400, "invalid Host header"))?;
            parse(value)
        })
        .transpose()?;
    if multiple_hosts || (version == http::Version::HTTP_11 && host.is_none()) {
        return Err(error(400, "HTTP/1.1 requires exactly one Host header"));
    }
    if let (Some(authority), Some(field)) = (uri.authority(), field)
        && uri.scheme().is_some()
    {
        // Routing and Gateway forwarding must agree on the authority, including
        // its port. Raw CONNECT forwards opaque TCP and has no HTTP Host egress.
        if !field
            .as_bytes()
            .eq_ignore_ascii_case(authority.as_str().as_bytes())
        {
            return Err(error(400, "Host header differs from request authority"));
        }
    }
    // HTTP/2 may supply :authority without an HTTP/1 Host header.
    Ok(uri
        .authority()
        .map(|authority| parse(authority.as_str()))
        .transpose()?
        .or(host)
        .unwrap_or_default())
}

pub(crate) fn request_host_parts<'a>(
    headers: &'a http::HeaderMap,
    uri: &'a http::Uri,
    version: http::Version,
) -> Result<std::borrow::Cow<'a, str>> {
    let mut fields = headers.get_all(http::header::HOST).iter();
    let field = fields.next();
    let multiple = fields.next().is_some();
    request_host_from_field(field, multiple, uri, version)
}

pub(crate) fn request_authority_str<'a>(
    headers: &'a http::HeaderMap,
    uri: &'a http::Uri,
) -> Option<&'a str> {
    uri.authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
        })
}

pub(crate) fn encode_path(path: &str) -> String {
    percent_encoding::utf8_percent_encode(path, PATH_ESCAPE).to_string()
}

/// Encodes a configured URI path while preserving valid `%XX` escape triplets.
pub(crate) fn encode_configured_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            out.push_str(&path[i..i + 3]);
            i += 3;
            continue;
        }
        let ch = path[i..].chars().next().unwrap();
        let next = i + ch.len_utf8();
        out.extend(percent_encoding::utf8_percent_encode(
            &path[i..next],
            PATH_ESCAPE,
        ));
        i = next;
    }
    out
}

pub(crate) const HOP_HEADER_NAMES: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub(crate) static PROXY_CONNECTION: http::HeaderName =
    http::HeaderName::from_static("proxy-connection");
pub(crate) static KEEP_ALIVE: http::HeaderName = http::HeaderName::from_static("keep-alive");

static HOP_HEADERS: [http::HeaderName; 9] = [
    http::header::CONNECTION,
    http::HeaderName::from_static("proxy-connection"),
    http::HeaderName::from_static("keep-alive"),
    http::header::PROXY_AUTHENTICATE,
    http::header::PROXY_AUTHORIZATION,
    http::header::TE,
    http::header::TRAILER,
    http::header::TRANSFER_ENCODING,
    http::header::UPGRADE,
];

#[inline]
pub(crate) fn hop_header_index(name: &http::HeaderName) -> Option<usize> {
    use http::header;
    if *name == header::CONNECTION {
        Some(0)
    } else if *name == PROXY_CONNECTION {
        Some(1)
    } else if *name == KEEP_ALIVE {
        Some(2)
    } else if *name == header::PROXY_AUTHENTICATE {
        Some(3)
    } else if *name == header::PROXY_AUTHORIZATION {
        Some(4)
    } else if *name == header::TE {
        Some(5)
    } else if *name == header::TRAILER {
        Some(6)
    } else if *name == header::TRANSFER_ENCODING {
        Some(7)
    } else if *name == header::UPGRADE {
        Some(8)
    } else {
        None
    }
}

pub(crate) fn strip_hop_headers_mask(headers: &mut http::HeaderMap, mut present: u16) {
    if (present & 1) != 0 {
        let mut names: Vec<http::HeaderName> = Vec::new();
        let mut push_token = |raw: &[u8]| {
            let token = raw.trim_ascii();
            if !token.is_empty()
                && !HOP_HEADERS
                    .iter()
                    .any(|name| token.eq_ignore_ascii_case(name.as_str().as_bytes()))
                && let Ok(name) = http::HeaderName::from_bytes(token)
            {
                names.push(name);
            }
        };
        for value in headers.get_all(http::header::CONNECTION) {
            let bytes = value.as_bytes();
            if !bytes.contains(&b',') {
                push_token(bytes);
                continue;
            }
            for raw in bytes.split(|&b| b == b',') {
                push_token(raw);
            }
        }
        for name in names {
            headers.remove(name);
        }
    }
    while present != 0 {
        let index = present.trailing_zeros() as usize;
        present &= present - 1;
        headers.remove(&HOP_HEADERS[index]);
    }
}

pub(crate) fn strip_hop_headers(headers: &mut http::HeaderMap) {
    if headers.len() > 16 {
        if headers.contains_key(http::header::CONNECTION) {
            strip_hop_headers_mask(headers, 0x1ff);
        } else {
            for name in &HOP_HEADERS[1..] {
                headers.remove(name);
            }
        }
        return;
    }
    let mut present = 0u16;
    for name in headers.keys() {
        if let Some(index) = hop_header_index(name) {
            present |= 1 << index;
        }
    }
    if present != 0 {
        strip_hop_headers_mask(headers, present);
    }
}
fn expand(input: &str, ctx: &Context, _tls: bool, proxy_host: &str) -> String {
    let input = if input.contains("$upstream_cache_status") {
        std::borrow::Cow::Owned(
            input.replace("$upstream_cache_status", ctx.cache_status.unwrap_or("")),
        )
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    planning::Variables {
        request: &ctx.request,
        edits: &ctx.edits,
        original_uri: &ctx.original_uri,
        original_peer: &ctx.original_peer,
        scheme: &ctx.scheme,
        server_name: &ctx.server_name,
        tls_protocol: ctx.tls_protocol.unwrap_or(""),
        tls_cipher: ctx.tls_cipher.unwrap_or(""),
        tls_curve: ctx.tls_group.unwrap_or(""),
    }
    .expand(&input, proxy_host)
}

pub(crate) fn https_redirect_checked(host: &str, uri: &str, port: u16) -> Option<String> {
    if host.trim().is_empty() {
        return None;
    }
    Some(https_redirect(host, uri, port))
}

pub(crate) fn https_redirect(host: &str, uri: &str, port: u16) -> String {
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let port = if port == 443 {
        String::new()
    } else {
        format!(":{port}")
    };
    let path = uri
        .parse::<http::Uri>()
        .ok()
        .and_then(|u| u.path_and_query().map(|p| p.as_str().to_owned()))
        .unwrap_or_else(|| "/".into());
    format!("https://{host}{port}{path}")
}

#[cfg(test)]
mod request_validation_tests {
    use super::*;

    #[test]
    fn routing_rejects_conflicting_hosts_and_ports_before_forwarding() {
        for version in [
            http::Version::HTTP_11,
            http::Version::HTTP_2,
            http::Version::HTTP_3,
        ] {
            for (target, host, accepted) in [
                ("http://public.test/", "private.test", false),
                ("http://public.test:8080/", "public.test:8081", false),
                ("http://public.test:8080/", "public.test", false),
                ("http://Public.test:8080/", "PUBLIC.test:8080", true),
                ("https://[2001:db8::1]:8443/", "[2001:DB8::1]:8443", true),
                ("https://[2001:db8::1]:8443/", "[2001:db8::2]:8443", false),
            ] {
                let uri = target.parse().unwrap();
                let mut headers = http::HeaderMap::new();
                headers.insert(http::header::HOST, host.parse().unwrap());
                assert_eq!(
                    request_host_parts(&headers, &uri, version).is_ok(),
                    accepted,
                    "{version:?} {target} {host}"
                );
            }
            let uri = "https://public.test/path".parse().unwrap();
            assert_eq!(
                request_host_parts(&http::HeaderMap::new(), &uri, version).is_ok(),
                version != http::Version::HTTP_11
            );
        }
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::HOST, "proxy.test".parse().unwrap());
        assert_eq!(
            request_host_parts(
                &headers,
                &"public.test:443".parse().unwrap(),
                http::Version::HTTP_11
            )
            .unwrap(),
            "public.test"
        );
    }

    #[test]
    fn plain_and_encoded_paths_keep_normalization_and_rejection_boundaries() {
        for (input, expected) in [
            ("/", "/"),
            ("/a/b", "/a/b"),
            ("/中", "/中"),
            ("/%E4%B8%AD", "/中"),
            ("/a//b/../c", "/a/c"),
            ("/a/%2e%2e/c", "/c"),
        ] {
            assert_eq!(normalized_path_view(input).unwrap(), expected);
        }
        for input in [
            "relative", "/%", "/%0", "/%GG", "/%FF", "/%00", "/%5C", "/\\", "/\0", "/\r", "/\n",
        ] {
            assert!(normalized_path_view(input).is_err(), "{input:?}");
        }
        assert!(normalized_path_view(&"/".repeat(8193)).is_err());
    }

    #[test]
    fn borrowed_hosts_preserve_authority_validation_and_header_cardinality() {
        let uri: http::Uri = "/".parse().unwrap();
        let base = b"Example.test:8080";
        let mut cases = vec![
            b"[2001:DB8::A]:443".to_vec(),
            b"[2001:DB8::A]:99999".to_vec(),
            b"[2001:DB8::A]garbage".to_vec(),
            b"test:999999999".to_vec(),
            b"app:99999".to_vec(),
            b"app:abc".to_vec(),
            b"".to_vec(),
            b"user@host".to_vec(),
            b"test:".to_vec(),
            vec![b'a'; 1100],
        ];
        for position in 0..base.len() {
            for byte in 0..=127 {
                let mut value = base.to_vec();
                value[position] = byte;
                cases.push(value);
            }
        }
        for value in cases {
            let Ok(value) = http::HeaderValue::from_bytes(&value) else {
                continue;
            };
            let expected = value.to_str().ok().and_then(|text| {
                let a = text.parse::<http::uri::Authority>().ok()?;
                if a.host().is_empty() || text.contains('@') {
                    return None;
                }
                let after = &text[a.host().len()..];
                if !after.is_empty() {
                    let port = after.strip_prefix(':')?;
                    if port.is_empty() || port.parse::<u16>().is_err() {
                        return None;
                    }
                }
                Some(a.host().to_ascii_lowercase())
            });
            let mut headers = http::HeaderMap::new();
            headers.insert(http::header::HOST, value);
            let actual = request_host_parts(&headers, &uri, http::Version::HTTP_11);
            assert_eq!(actual.ok().map(|v| v.into_owned()), expected, "{headers:?}");
        }
        for bad in [
            "app:99999",
            "app:abc",
            "app:",
            "[::1]:99999",
            "[::1]trailing",
        ] {
            let mut h = http::HeaderMap::new();
            h.insert(
                http::header::HOST,
                http::HeaderValue::from_str(bad).unwrap(),
            );
            assert!(
                request_host_parts(&h, &uri, http::Version::HTTP_11).is_err(),
                "invalid host port {bad:?} must return 400"
            );
        }
        assert!(
            crate::proxy::policy::STAINING_HEADERS.contains(&"x-rgnix-mirror-classification"),
            "mirror classification header must be stripped from client inputs"
        );
        let mut headers = http::HeaderMap::new();
        assert!(request_host_parts(&headers, &uri, http::Version::HTTP_11).is_err());
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("one.test"),
        );
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("two.test"),
        );
        assert!(request_host_parts(&headers, &uri, http::Version::HTTP_11).is_err());
    }
}
