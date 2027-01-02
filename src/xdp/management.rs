use super::{config, service::State};
use anyhow::Result;
use prometheus::Encoder;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
};

pub async fn serve_with_extensions(
    listener: TcpListener,
    state: Arc<Mutex<State>>,
    auth_verifier: Option<Arc<dyn crate::diagnostics::auth::AuthVerifier>>,
    tls_source: Option<Arc<dyn crate::admission::tls::CertificateSource>>,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(32));
    let (tls_acceptor, _reloader_guard) = match tls_source {
        Some(src) => {
            let registry = state
                .lock()
                .map_err(|_| anyhow::anyhow!("XDP state poisoned"))?
                .registry
                .clone();
            let acceptor = Arc::new(crate::runtime::http::ControlTlsAcceptor::from_source(
                src,
                &registry,
                "xdp_admin",
            )?);
            let reloader = acceptor.reloader();
            let (tx, rx) = tokio::sync::watch::channel(false);
            tokio::spawn(async move {
                use crate::runtime::BackgroundService;
                reloader.start(rx).await;
            });
            (Some(acceptor), Some(tx))
        }
        None => (None, None),
    };
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                log::warn!("XDP management accept failed (retrying): {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if let Ok(permit) = permits.clone().try_acquire_owned() {
            let state = state.clone();
            let auth_verifier = auth_verifier.clone();
            let tls_acceptor = tls_acceptor.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(Duration::from_secs(5), async move {
                    if let Some(acceptor) = tls_acceptor {
                        let Ok(mut tls_stream) = acceptor
                            .accept(stream, crate::proxy::hyper::tls_handshake_timeout())
                            .await
                        else {
                            return;
                        };
                        let _ = respond(&mut tls_stream, state, auth_verifier).await;
                    } else {
                        let mut stream = stream;
                        let _ = respond(&mut stream, state, auth_verifier).await;
                    }
                })
                .await;
            });
        }
    }
}

pub(super) enum HeadRead {
    Eof,
    TooLarge,
    Ready { raw: Vec<u8>, header_end: usize },
}

pub(super) async fn read_http_head<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    max_bytes: usize,
) -> Result<HeadRead> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(HeadRead::Eof);
        }
        let search_from = raw.len().saturating_sub(3);
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = search_from + pos + 4;
            if header_end > max_bytes {
                return Ok(HeadRead::TooLarge);
            }
            return Ok(HeadRead::Ready { raw, header_end });
        }
        if raw.len() >= max_bytes {
            return Ok(HeadRead::TooLarge);
        }
    }
}

pub(super) async fn write_http_reply<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: u16,
    content_type: &str,
    extra_headers: &str,
    body: &str,
    head_only: bool,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {}\r\n{extra_headers}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_reason(status),
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body.as_bytes()).await?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedRequest<'a> {
    Valid { method: &'a str, path: &'a str },
    MethodNotAllowed,
    BadRequest,
}

fn parse_request_line(line: &[u8]) -> ParsedRequest<'_> {
    let Ok(text) = std::str::from_utf8(line) else {
        return ParsedRequest::BadRequest;
    };
    let text = text.trim_end_matches('\r');
    let mut parts = text.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ParsedRequest::BadRequest;
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return ParsedRequest::BadRequest;
    }
    if !matches!(method, "GET" | "HEAD") {
        return ParsedRequest::MethodNotAllowed;
    }
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    ParsedRequest::Valid { method, path }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn parse_headers(raw_head: &[u8]) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    let Ok(text) = std::str::from_utf8(raw_head) else {
        return map;
    };
    for line in text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once(':')
            && let (Ok(name), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.trim().as_bytes()),
                http::header::HeaderValue::from_str(v.trim()),
            )
        {
            map.append(name, val);
        }
    }
    map
}

async fn respond<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    state: Arc<Mutex<State>>,
    auth_verifier: Option<Arc<dyn crate::diagnostics::auth::AuthVerifier>>,
) -> Result<()> {
    let (request, header_end) = match read_http_head(stream, 8192).await? {
        HeadRead::Eof => return Ok(()),
        HeadRead::TooLarge => {
            return write_http_reply(
                stream,
                431,
                "text/plain",
                "",
                "request header fields too large\n",
                false,
            )
            .await;
        }
        HeadRead::Ready { raw, header_end } => (raw, header_end),
    };
    let first = request[..header_end]
        .split(|b| *b == b'\n')
        .next()
        .unwrap_or_default();
    let (head_only, path) = match parse_request_line(first) {
        ParsedRequest::Valid { method, path } => (method == "HEAD", path.to_owned()),
        ParsedRequest::MethodNotAllowed => {
            return write_http_reply(
                stream,
                405,
                "text/plain",
                "Allow: GET, HEAD\r\n",
                "method not allowed\n",
                false,
            )
            .await;
        }
        ParsedRequest::BadRequest => {
            return write_http_reply(stream, 400, "text/plain", "", "bad request\n", false).await;
        }
    };
    if !matches!(path.as_str(), "/healthz" | "/readyz")
        && let Some(verifier) = auth_verifier
    {
        let headers = parse_headers(&request[..header_end]);
        let decision = if verifier.may_block() {
            tokio::task::spawn_blocking(move || verifier.verify(&headers))
                .await
                .unwrap_or(crate::diagnostics::auth::AuthDecision::Abstain)
        } else {
            verifier.verify(&headers)
        };
        match decision {
            crate::diagnostics::auth::AuthDecision::Authenticated(_) => {}
            crate::diagnostics::auth::AuthDecision::Deny { .. }
            | crate::diagnostics::auth::AuthDecision::Abstain => {
                return write_http_reply(
                    stream,
                    401,
                    "text/plain",
                    "",
                    "authentication required\n",
                    head_only,
                )
                .await;
            }
        }
    }
    let (status, content_type, body): (u16, &'static str, String) = if path == "/healthz" {
        (200, "text/plain", "ok\n".into())
    } else {
        tokio::task::spawn_blocking(move || -> Result<(u16, &'static str, String)> {
            let state = state
                .lock()
                .map_err(|_| anyhow::anyhow!("XDP state poisoned"))?;
            Ok(match path.as_str() {
                "/readyz" => {
                    if state.last_error.is_none()
                        && state.desired == state.loaded.candidate.input_digest
                    {
                        (200, "text/plain", "ok\n".into())
                    } else {
                        (
                            503,
                            "text/plain",
                            "active policy retained; desired revision not applied\n".into(),
                        )
                    }
                }
                "/status" => (
                    200,
                    "application/json",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "abi": config::ABI, "interface": state.interface, "interfaces": state.interfaces, "mode": format!("{:?}", state.mode).to_lowercase(), "persistent": state.persistent,
                        "desired_revision": state.desired, "applied_revision": state.loaded.candidate.input_digest,
                        "policy_revision": state.loaded.candidate.digest, "object_sha256": state.loaded.candidate.object_digest,
                        "revision": state.loaded.candidate.config.revision, "observe": state.loaded.candidate.config.observe,
                        "generation": state.generation, "applied_at": state.applied_at, "last_error": state.last_error, "history_error": state.history_error,
                        "rate_entries": state.rate_entries, "rate_capacity": config::RATE_CAPACITY,
                        "rate_mode": format!("{:?}", state.loaded.candidate.config.rate_mode).to_lowercase(),
                        "syncookie_enabled": state.loaded.candidate.config.syncookie.enabled,
                        "dynamic_bans_enabled": state.loaded.candidate.config.dynamic_bans.enabled,
                        "dynamic_ban_entries": state.dynamic_ban_entries,
                        "rules": state.rules()?
                    }))?,
                ),
                "/metrics" => (200, "text/plain; version=0.0.4", metrics(&state)?),
                _ => (404, "text/plain", "not found\n".into()),
            })
        })
        .await
        .map_err(|e| anyhow::anyhow!("XDP management handler panicked: {e}"))??
    };
    write_http_reply(stream, status, content_type, "", &body, head_only).await
}
fn metrics(state: &State) -> Result<String> {
    use std::fmt::Write;
    let mut stats = state.all_stats()?;
    for (value, previous) in stats.iter_mut().zip(state.previous) {
        *value = value.saturating_add(previous);
    }
    let mut text = String::with_capacity(4096);
    for (name, help, ty) in [
        ("packets_total", "Actual XDP packet decisions", "counter"),
        (
            "rule_packets_total",
            "Rule verdicts including observation mode",
            "counter",
        ),
        (
            "rule_bytes_total",
            "Ethernet bytes matched by rule verdict",
            "counter",
        ),
    ] {
        let _ = writeln!(
            text,
            "# HELP rgnix_xdp_{name} {help}\n# TYPE rgnix_xdp_{name} {ty}"
        );
    }
    for (i, action) in ["pass", "drop"].into_iter().enumerate() {
        let _ = writeln!(
            text,
            "rgnix_xdp_packets_total{{action=\"{action}\"}} {}",
            stats[i]
        );
    }
    for row in state.rules()? {
        for (action, count) in [
            ("pass", row.pass),
            ("drop", row.drop),
            ("would_drop", row.would_drop),
        ] {
            let _ = writeln!(
                text,
                "rgnix_xdp_rule_packets_total{{rule=\"{}\",action=\"{action}\"}} {}\nrgnix_xdp_rule_bytes_total{{rule=\"{}\",action=\"{action}\"}} {}",
                row.rule, count.packets, row.rule, count.bytes
            );
        }
    }
    let converged = u64::from(
        state.last_error.is_none() && state.desired == state.loaded.candidate.input_digest,
    );
    let scalars: [(&str, u64, &str, &str); 20] = [
        (
            "malformed_total",
            stats[2],
            "counter",
            "Malformed packets within configured scope",
        ),
        (
            "rate_denied_total",
            stats[3],
            "counter",
            "Rate budget denials",
        ),
        (
            "would_drop_total",
            stats[4],
            "counter",
            "Packets passed by observation mode",
        ),
        (
            "scope_bypass_total",
            stats[5],
            "counter",
            "Packets outside the configured scope",
        ),
        (
            "rate_contention_total",
            stats[6],
            "counter",
            "Rate checks denied due to atomic contention",
        ),
        (
            "rate_state_errors_total",
            stats[7],
            "counter",
            "Rate checks denied because state was unavailable",
        ),
        (
            "rate_insertions_total",
            stats[8],
            "counter",
            "New keyed buckets including LRU replacement",
        ),
        (
            "events_lost_total",
            stats[9],
            "counter",
            "Samples discarded by event budget or full ring",
        ),
        (
            "config_generation",
            state.generation,
            "gauge",
            "Successful policy generations in this process",
        ),
        (
            "reload_failures_total",
            state.reload_failures,
            "counter",
            "Rejected policy updates",
        ),
        (
            "rate_entries",
            state.rate_entries as u64,
            "gauge",
            "Keyed state entries sampled periodically",
        ),
        (
            "rate_capacity",
            config::RATE_CAPACITY as u64,
            "gauge",
            "Maximum keyed state entries",
        ),
        (
            "config_converged",
            converged,
            "gauge",
            "Desired revision has been applied",
        ),
        (
            "last_apply_timestamp_seconds",
            state.applied_at,
            "gauge",
            "Last successful publication time",
        ),
        (
            "observe",
            u64::from(state.loaded.candidate.config.observe),
            "gauge",
            "Policy is in observation mode",
        ),
        (
            "history_errors",
            u64::from(state.history_error.is_some()),
            "gauge",
            "Last publication could not be saved to history",
        ),
        (
            "dynamic_bans_drops_total",
            stats[13],
            "counter",
            "Packets dropped by dynamic L7-triggered ban trie",
        ),
        (
            "dynamic_bans_active",
            state.dynamic_ban_entries as u64,
            "gauge",
            "Active dynamic LPM ban entries",
        ),
        (
            "dynamic_bans_capacity",
            config::DYNAMIC_BAN_CAPACITY as u64,
            "gauge",
            "Maximum dynamic ban trie capacity",
        ),
        (
            "dynamic_bans_rejected_total",
            state.dynamic_ban_rejected,
            "counter",
            "Dynamic ban API requests rejected by safety guardrails",
        ),
    ];
    for (name, value, ty, help) in scalars {
        let _ = writeln!(
            text,
            "# HELP rgnix_xdp_{name} {help}\n# TYPE rgnix_xdp_{name} {ty}\nrgnix_xdp_{name} {value}"
        );
    }
    text.push_str("# HELP rgnix_xdp_syncookie_total XDP SYN-Cookie challenge and validation packets\n# TYPE rgnix_xdp_syncookie_total counter\n");
    for (label, val) in [
        ("sent", stats[10]),
        ("valid", stats[11]),
        ("invalid", stats[12]),
    ] {
        let _ = writeln!(
            text,
            "rgnix_xdp_syncookie_total{{action=\"{label}\"}} {val}"
        );
    }
    let mut encoded = Vec::new();
    prometheus::TextEncoder::new().encode(&state.registry.gather(), &mut encoded)?;
    text.push_str(std::str::from_utf8(&encoded)?);
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn management_request_line_supports_get_head_http10_http11_and_query_strings() {
        assert_eq!(
            parse_request_line(b"GET /healthz HTTP/1.1\r"),
            ParsedRequest::Valid {
                method: "GET",
                path: "/healthz"
            }
        );
        assert_eq!(
            parse_request_line(b"HEAD /healthz HTTP/1.0\r"),
            ParsedRequest::Valid {
                method: "HEAD",
                path: "/healthz"
            }
        );
        assert_eq!(
            parse_request_line(b"GET /metrics?format=prom&foo=1 HTTP/1.1\r"),
            ParsedRequest::Valid {
                method: "GET",
                path: "/metrics"
            }
        );
        assert_eq!(
            parse_request_line(b"POST /metrics HTTP/1.1\r"),
            ParsedRequest::MethodNotAllowed
        );
        assert_eq!(
            parse_request_line(b"GET /healthz HTTP/2.0\r"),
            ParsedRequest::BadRequest
        );
        assert_eq!(parse_request_line(b"GARBAGE"), ParsedRequest::BadRequest);
    }

    #[tokio::test]
    async fn read_http_head_rejects_oversized_unterminated_headers() {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        let writer = tokio::spawn(async move {
            let mut req = b"GET /healthz HTTP/1.1\r\nX-Pad: ".to_vec();
            req.resize(9000, b'a');
            let _ = client.write_all(&req).await;
        });
        let res = read_http_head(&mut server, 8192).await.unwrap();
        assert!(matches!(res, HeadRead::TooLarge));
        let _ = writer.await;
    }
}
