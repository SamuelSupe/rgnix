//! Property tests covering HTTP validation, URI normalization, hop-by-hop stripping,
//! variables, error status mapping, redirects, and static file serving (B01-B06, B09-B15).

use super::{Rng, Shrink, cases, forall};
use crate::{
    error::{Error, ErrorType},
    model::{PathMatch, Settings},
    proxy::{
        self, encode_path, https_redirect, normalized_path, planning, request_host_parts,
        static_files, strip_hop_headers, validate_connection_header,
    },
    script::{Edits, RequestData, RequestHeaders},
};
use http::{HeaderMap, HeaderName, HeaderValue, Uri, Version, header};
use std::collections::BTreeMap;

fn reference_strip_hop(headers: &mut HeaderMap) {
    const HOP: [&str; 9] = [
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
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter_map(|n| n.parse().ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in HOP {
        headers.remove(name);
    }
}

#[derive(Clone, Debug)]
struct HostCase {
    host: String,
    port: Option<u16>,
    uri_host: Option<String>,
    uri_port: Option<u16>,
    h2: bool,
    duplicate_host: bool,
}
impl Shrink for HostCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.duplicate_host {
            let mut c = self.clone();
            c.duplicate_host = false;
            out.push(c);
        }
        if self.port.is_some() {
            let mut c = self.clone();
            c.port = None;
            out.push(c);
        }
        out
    }
}

#[test]
fn prop_b01_b02_host_authority_validation_and_conflict() {
    let labels = [
        "example.com",
        "API.Example.COM",
        "a-1.sub.test",
        "127.0.0.1",
        "[::1]",
        "example.com.",
        "bad host",
        "user@example.com",
        "",
        "foo:bar",
    ];
    forall(
        "b01_b02_host_authority",
        cases(300),
        |rng: &mut Rng| HostCase {
            host: (*rng.pick(&labels)).into(),
            port: rng.bool().then(|| rng.range_u64(1, 65535) as u16),
            uri_host: rng.bool().then(|| (*rng.pick(&labels)).into()),
            uri_port: rng.bool().then(|| rng.range_u64(1, 65535) as u16),
            h2: rng.bool(),
            duplicate_host: rng.chance(1, 5),
        },
        |case| {
            let version = if case.h2 {
                Version::HTTP_2
            } else {
                Version::HTTP_11
            };
            let mut headers = HeaderMap::new();
            let host_field = match case.port {
                Some(p) if !case.host.is_empty() => format!("{}:{p}", case.host),
                _ => case.host.clone(),
            };
            if let Ok(val) = HeaderValue::from_str(&host_field) {
                headers.append(header::HOST, val.clone());
                if case.duplicate_host {
                    headers.append(header::HOST, val);
                }
            }
            let uri_str = match (&case.uri_host, case.uri_port) {
                (Some(h), Some(p)) if !h.is_empty() => format!("http://{h}:{p}/x"),
                (Some(h), None) if !h.is_empty() => format!("http://{h}/x"),
                _ => "/x".into(),
            };
            let Ok(uri) = uri_str.parse::<Uri>() else {
                return Ok(());
            };
            let res = request_host_parts(&headers, &uri, version);
            if case.duplicate_host && headers.get_all(header::HOST).iter().count() > 1 {
                if res.is_ok() {
                    return Err("duplicate Host headers must be rejected".into());
                }
                return Ok(());
            }
            if !case.h2 && headers.get(header::HOST).is_none() {
                if res.is_ok() {
                    return Err("HTTP/1.1 without Host header must be rejected".into());
                }
                return Ok(());
            }
            if let (Some(auth), Some(field)) = (uri.authority(), headers.get(header::HOST))
                && uri.scheme().is_some()
                && !field
                    .as_bytes()
                    .eq_ignore_ascii_case(auth.as_str().as_bytes())
                && res.is_ok()
            {
                return Err(format!(
                    "conflicting authority {} vs Host {:?} must fail",
                    auth.as_str(),
                    field
                ));
            }
            if let Ok(parsed) = res {
                if parsed.bytes().any(|b| b.is_ascii_uppercase()) {
                    return Err(format!("returned host must be lowercase: {parsed}"));
                }
                if host_field.contains('@') && uri.authority().is_none() {
                    return Err("userinfo '@' must be rejected".into());
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct PathCase {
    raw: String,
    new_query: Option<String>,
}
impl Shrink for PathCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.raw.len() > 2 {
            out.push(Self {
                raw: self.raw[..self.raw.len() / 2].into(),
                new_query: self.new_query.clone(),
            });
        }
        if self.new_query.is_some() {
            out.push(Self {
                raw: self.raw.clone(),
                new_query: None,
            });
        }
        out
    }
}

#[test]
fn prop_b03_b04_b05_path_normalization_raw_preservation_and_encode() {
    let tokens = [
        "/",
        "a",
        "b",
        "..",
        ".",
        "//",
        "%2F",
        "%20",
        "%2e%2e",
        "%252e%252e",
        "%00",
        "%5c",
        "%ZZ",
        "hello world",
        "a#b",
        "x?y",
        "\\",
        "\r",
    ];
    forall(
        "b03_b04_b05_paths",
        cases(350),
        |rng: &mut Rng| {
            let count = rng.range_usize(1, 8);
            let mut raw = String::from("/");
            for _ in 0..count {
                raw.push_str(rng.pick::<&str>(&tokens));
            }
            let new_query = rng
                .bool()
                .then(|| format!("k={}", rng.ascii_string(b"abc123=&_-", 0, 12)));
            PathCase { raw, new_query }
        },
        |case| {
            let norm = normalized_path(&case.raw);
            if let Ok(n) = &norm {
                if !n.starts_with('/') {
                    return Err(format!("normalized path must start with '/': {n:?}"));
                }
                if n.contains(['\0', '\\', '\r', '\n']) {
                    return Err(format!("forbidden control/backslash leaked: {n:?}"));
                }
                if n.contains("//") || n.split('/').any(|s| matches!(s, "." | "..")) {
                    return Err(format!("uncollapsed dot/slash segment: {n:?}"));
                }
                // Idempotence on already-normalized decoded path when re-encoded.
                let encoded = encode_path(n);
                let roundtrip = normalized_path(&encoded)
                    .map_err(|e| format!("encode_path({n:?})={encoded:?} failed norm: {e}"))?;
                if roundtrip != *n {
                    return Err(format!(
                        "encode_path roundtrip mismatch: {n:?} -> {encoded:?} -> {roundtrip:?}"
                    ));
                }
                // Single-decode check: double-encoded dots must not trigger traversal.
                if case.raw == "/%252e%252e/x" && n != "/%2e%2e/x" {
                    return Err(format!("double decode occurred: {n:?}"));
                }
                // B03: set_query must preserve raw percent-encoded path without re-encoding.
                if !case.raw.contains('?')
                    && let Some(q) = &case.new_query
                {
                    let req = RequestData {
                        path: n.clone(),
                        query: "old=1".into(),
                        ..Default::default()
                    };
                    let edits = Edits {
                        query: Some(q.clone()),
                        ..Default::default()
                    };
                    let orig = format!("{}?old=1", case.raw);
                    let out = planning::outbound_uri(
                        &orig,
                        &req,
                        &edits,
                        &PathMatch::NginxPrefix("/".into()),
                        None,
                    );
                    let canon_raw = crate::proxy::canonicalize_raw_path(&case.raw);
                    let expected = if q.is_empty() {
                        canon_raw.into_owned()
                    } else {
                        format!("{canon_raw}?{q}")
                    };
                    if out != expected {
                        return Err(format!(
                            "set_query altered raw path: expected {expected:?}, got {out:?}"
                        ));
                    }
                }
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct HopHeadersCase {
    entries: Vec<(String, String)>,
}
impl Shrink for HopHeadersCase {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.entries.len() > 1 {
            out.push(Self {
                entries: self.entries[..self.entries.len() / 2].to_vec(),
            });
            out.push(Self {
                entries: self.entries[1..].to_vec(),
            });
        }
        out
    }
}

#[test]
fn prop_b06_connection_header_and_strip_hop_headers_wide_narrow_parity() {
    let pool = [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length",
        "x-custom-1",
        "x-custom-2",
        "x-custom-3",
        "x-hop-a",
        "x-hop-b",
        "authorization",
        "accept",
        "user-agent",
        "x-extra-1",
        "x-extra-2",
        "x-extra-3",
        "x-extra-4",
        "x-extra-5",
        "x-extra-6",
        "x-extra-7",
        "x-extra-8",
        "x-extra-9",
    ];
    forall(
        "b06_hop_headers",
        cases(300),
        |rng: &mut Rng| {
            // Span both <=16 bitmask fast path and >16 fallback loop.
            let count = rng.range_usize(0, 26);
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let name = (*rng.pick(&pool)).to_string();
                let val = if name == "connection" {
                    let n = rng.range_usize(1, 4);
                    (0..n)
                        .map(|_| *rng.pick(&pool))
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    rng.ascii_string(b"abc012-_", 1, 8)
                };
                entries.push((name, val));
            }
            HopHeadersCase { entries }
        },
        |case| {
            let mut map = HeaderMap::new();
            for (k, v) in &case.entries {
                map.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            let has_protected_in_conn = map
                .get_all(header::CONNECTION)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .any(|tok| {
                    ["content-length", "transfer-encoding", "host"]
                        .iter()
                        .any(|p| tok.trim().eq_ignore_ascii_case(p))
                });
            let valid = validate_connection_header(&map);
            if has_protected_in_conn && valid.is_ok() {
                return Err("protected header in Connection must be rejected".into());
            }
            if !has_protected_in_conn && valid.is_err() {
                return Err("valid Connection header was rejected".into());
            }

            let mut actual = map.clone();
            let mut expected = map;
            strip_hop_headers(&mut actual);
            reference_strip_hop(&mut expected);
            if actual != expected {
                return Err(format!(
                    "strip_hop_headers diverged from reference:\nactual={actual:?}\nexpected={expected:?}"
                ));
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct VarRedirectCase {
    host: String,
    host_header: Option<String>,
    server_name: String,
    uri: String,
    port: u16,
    err_kind: u8,
}
impl Shrink for VarRedirectCase {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

#[test]
fn prop_b09_b10_b15_variables_error_mapping_and_https_redirect() {
    let hosts = [
        "",
        "example.com",
        "example.com:8080",
        "127.0.0.1:8080",
        "[::1]",
        "[::1]:8080",
    ];
    let ports = [443u16, 8443, 80, 9443];
    forall(
        "b09_b10_b15_vars_errors_redirect",
        cases(256),
        |rng: &mut Rng| VarRedirectCase {
            host: (*rng.pick(&hosts)).into(),
            host_header: rng.bool().then(|| (*rng.pick(&hosts)).into()),
            server_name: (*rng.pick(&["default.local", "srv.test", ""])).into(),
            uri: format!("/{}", rng.ascii_string(b"abc123/?=&", 0, 12)),
            port: *rng.pick(&ports),
            err_kind: rng.range_u64(0, 8) as u8,
        },
        |case| {
            let mut hdrs = BTreeMap::new();
            if let Some(h) = &case.host_header {
                hdrs.insert("host".into(), h.clone());
            }
            let req = RequestData {
                host: case.host.clone(),
                headers: hdrs.into(),
                ..Default::default()
            };
            let edits = Edits::default();
            let vars = planning::Variables {
                request: &req,
                edits: &edits,
                original_uri: &case.uri,
                original_peer: "127.0.0.1",
                scheme: "http",
                server_name: &case.server_name,
                tls_protocol: "",
                tls_cipher: "",
                tls_curve: "",
            };
            // B09: $host falls back to server_name when request.host is empty.
            let expanded_host = vars.expand("$host", "backend:80");
            let expected_host = if case.host.is_empty() {
                case.server_name.as_str()
            } else {
                case.host.as_str()
            };
            if expanded_host != expected_host {
                return Err(format!(
                    "$host mismatch: {expanded_host:?} != {expected_host:?}"
                ));
            }
            let expanded_http_host = vars.expand("$http_host", "backend:80");
            let expected_http_host = case.host_header.as_deref().unwrap_or("");
            if expanded_http_host != expected_http_host {
                return Err(format!(
                    "$http_host mismatch: {expanded_http_host:?} != {expected_http_host:?}"
                ));
            }
            // B15: https_redirect preserves IPv6 brackets and omits :443.
            let redir = https_redirect(&case.host, &case.uri, case.port);
            if !redir.starts_with("https://") || !redir.ends_with(&case.uri) {
                return Err(format!("malformed https redirect: {redir:?}"));
            }
            if case.port == 443 && redir.contains(":443/") {
                return Err(format!("default :443 should be omitted: {redir:?}"));
            }
            if case.host.starts_with('[') && !redir.starts_with("https://[::1]") {
                return Err(format!("IPv6 brackets broken in redirect: {redir:?}"));
            }
            // B10: failure_response status mapping.
            let (err, expected_status) = match case.err_kind {
                0 => (Error::explain(ErrorType::HTTPStatus(401), "auth"), 401),
                1 => (Error::explain(ErrorType::HTTPStatus(413), "big"), 413),
                2 => (Error::explain(ErrorType::HTTPStatus(408), "slow"), 408),
                3 => (Error::explain(ErrorType::ConnectTimedout, "ct"), 504),
                4 => (Error::explain(ErrorType::ReadTimedout, "rt"), 504),
                5 => (Error::explain(ErrorType::WriteTimedout, "wt"), 504),
                6 => (
                    Error::explain(ErrorType::Custom("UpstreamTimedout"), "ut"),
                    504,
                ),
                7 => (Error::explain(ErrorType::ConnectError, "ce"), 502),
                _ => (Error::explain(ErrorType::ConnectionClosed, "cc"), 502),
            };
            let resp = proxy::hyper::request::failure_response(&err);
            if resp.status().as_u16() != expected_status {
                return Err(format!(
                    "failure_response status {} != {expected_status}",
                    resp.status()
                ));
            }
            if expected_status == 401
                && resp
                    .headers()
                    .get(header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    != Some("Bearer")
            {
                return Err("401 failure_response missing WWW-Authenticate: Bearer".into());
            }
            Ok(())
        },
    );
}

#[derive(Clone, Debug)]
struct RangeCase {
    file_len: u64,
    header: String,
    weak_if_range: bool,
}
impl Shrink for RangeCase {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

#[test]
fn prop_b11_b14_static_files_sandbox_and_range_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let secret = dir.path().join("secret.txt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&secret, b"top-secret").unwrap();
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&secret, root.join("escape.txt"));
    let settings = Settings {
        root: root.clone(),
        ..Default::default()
    };
    #[cfg(unix)]
    {
        let opened = static_files::open_route(&settings, "/escape.txt", "/").unwrap();
        assert!(
            matches!(
                opened,
                static_files::Opened::Forbidden | static_files::Opened::NotFound
            ),
            "B11: symlink escaping root must never open"
        );
    }

    let sample_file = root.join("sample.bin");
    std::fs::write(&sample_file, vec![b'x'; 256]).unwrap();
    forall(
        "b12_b14_range_and_if_range",
        cases(300),
        |rng: &mut Rng| {
            let file_len = rng.range_u64(0, 256);
            let mode = rng.next_usize(7);
            let header = match mode {
                0 => format!("bytes={}-{}", rng.range_u64(0, 300), rng.range_u64(0, 300)),
                1 => format!("bytes={}-", rng.range_u64(0, 300)),
                2 => format!("bytes=-{}", rng.range_u64(0, 300)),
                3 => format!("bytes=+0-+{}", rng.range_u64(1, 20)),
                4 => "bytes=0-1, 2-3".into(),
                5 => "items=0-5".into(),
                _ => "bytes=abc-def".into(),
            };
            RangeCase {
                file_len,
                header,
                weak_if_range: rng.bool(),
            }
        },
        |case| {
            std::fs::write(&sample_file, vec![b'x'; case.file_len as usize]).unwrap();
            let opened = static_files::open_route(&settings, "/sample.bin", "/").unwrap();
            let static_files::Opened::File(sf) = opened else {
                return Err("expected static file".into());
            };
            let mut req_headers = HeaderMap::new();
            req_headers.insert(header::RANGE, HeaderValue::from_str(&case.header).unwrap());
            if case.weak_if_range {
                req_headers.insert(
                    header::IF_RANGE,
                    HeaderValue::from_str(&format!("W/{}", sf.etag)).unwrap(),
                );
            }
            let headers = RequestHeaders::from_http(&req_headers);
            let sel = static_files::select(&sf, &headers).map_err(|e| format!("{e}"))?;
            let status = sel.response.status.as_u16();
            if case.weak_if_range && status == 206 {
                return Err("B13: weak ETag in If-Range must never produce 206".into());
            }
            if case.header.contains('+') && status == 206 {
                return Err(format!(
                    "CE-12: plus-signed Range {:?} produced 206",
                    case.header
                ));
            }
            if status == 206 {
                if sel.length == 0 || sel.start.saturating_add(sel.length) > case.file_len {
                    return Err(format!(
                        "206 range out of bounds: start={} len={} file_len={}",
                        sel.start, sel.length, case.file_len
                    ));
                }
            } else if status == 416 {
                if sel.length != 0 {
                    return Err("416 response must have length 0".into());
                }
            } else if status == 200 && sel.length != case.file_len {
                return Err(format!(
                    "200 response length {} != file_len {}",
                    sel.length, case.file_len
                ));
            }
            Ok(())
        },
    );
}
