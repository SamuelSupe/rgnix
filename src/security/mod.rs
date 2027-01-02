pub mod jwt;
pub mod mtls;
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

#[inline]
pub(crate) fn monotonic_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_nanos()
        .min(u64::MAX as u128) as u64
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Security {
    pub jwt: Option<Arc<jwt::Jwt>>,
    pub external: Option<External>,
    pub mtls: mtls::Policy,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct External {
    pub url: String,
    pub endpoints: Vec<std::net::SocketAddr>,
    #[serde(skip)]
    pub pool: Option<Arc<crate::backend::Backend>>,

    pub timeout: Duration,
    pub response_headers: Vec<String>,
    /// HTTP method used to invoke the external auth service (`GET`, `POST`, or `HEAD`; default `GET`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Additional client request headers forwarded to the external auth service (beyond `Authorization`/`Cookie`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_headers: Vec<String>,
    /// Optional TLS SNI / certificate DNS hostname when connecting to HTTPS pod endpoints directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Optional PEM CA certificate bundle trusted for HTTPS external auth connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

fn auth_tls_client(
    resolve: Option<(&str, std::net::SocketAddr)>,
    ca_pem: Option<&str>,
) -> std::result::Result<crate::http_client::Client, u16> {
    use sha2::Digest;
    type CacheKey = (
        Option<String>,
        Option<std::net::SocketAddr>,
        Option<[u8; 32]>,
    );
    static CACHE: OnceLock<
        std::sync::Mutex<std::collections::HashMap<CacheKey, crate::http_client::Client>>,
    > = OnceLock::new();
    let ca_digest = ca_pem.map(|p| -> [u8; 32] { sha2::Sha256::digest(p.as_bytes()).into() });
    let key: CacheKey = (
        resolve.map(|(h, _)| h.to_owned()),
        resolve.map(|(_, a)| a),
        ca_digest,
    );
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Some(existing) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(existing.clone());
    }
    crate::tls_policy::init_crypto_provider();
    let connect_secs =
        crate::runtime::env_parse_clamped("RGNIX_AUTH_CONNECT_TIMEOUT_SECS", 3u64, 1, 30);
    let request_secs =
        crate::runtime::env_parse_clamped("RGNIX_AUTH_REQUEST_TIMEOUT_SECS", 30u64, 1, 300);
    let idle_per_host =
        crate::runtime::env_parse_clamped("RGNIX_AUTH_POOL_IDLE_PER_HOST", 8usize, 1, 256);
    let respect_proxy = std::env::var("RGNIX_AUTH_RESPECT_PROXY")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on"));
    let tls_cfg = crate::tls_policy::TlsPolicy::default()
        .rustls_client_config(ca_pem, None)
        .map_err(|_| 503u16)?;
    let mut builder = crate::http_client::Client::builder()
        .redirect(crate::http_client::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(connect_secs))
        .timeout(Duration::from_secs(request_secs))
        .pool_max_idle_per_host(idle_per_host)
        .use_preconfigured_tls(tls_cfg);
    if !respect_proxy {
        builder = builder.no_proxy();
    }
    if let Some((host, addr)) = resolve {
        builder = builder.resolve(host, addr);
    }
    let client = builder.build().map_err(|_| 503u16)?;
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(key, client.clone());
    Ok(client)
}
fn auth_max_forward_header_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_AUTH_REQUEST_MAX_FORWARD_HEADER_BYTES",
            16384usize,
            4096,
            262_144,
        )
    })
}

fn auth_max_identity_header_bytes() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_AUTH_REQUEST_MAX_IDENTITY_HEADER_BYTES",
            4096usize,
            1024,
            65_536,
        )
    })
}

fn auth_max_identity_headers() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_AUTH_REQUEST_MAX_IDENTITY_HEADERS",
            16usize,
            1,
            128,
        )
    })
}

fn auth_max_fails() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_AUTH_REQUEST_MAX_FAILS", 1usize, 0, 100)
    })
}

fn auth_fail_timeout() -> Duration {
    static TIMEOUT: OnceLock<Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_AUTH_REQUEST_FAIL_TIMEOUT_SECS",
            2u64,
            1,
            300,
        ))
    })
}

impl External {
    pub fn validate(&self) -> Result<()> {
        let url = url::Url::parse(&self.url)?;
        ensure!(
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "auth URL requires HTTP/HTTPS without credentials or fragments"
        );
        let max_hdrs = auth_max_identity_headers();
        ensure!(
            !self.timeout.is_zero()
                && self.timeout <= Duration::from_secs(30)
                && self.response_headers.len() <= max_hdrs,
            "auth timeout must be 1ms..30s and at most {max_hdrs} identity headers"
        );
        if let Some(m) = &self.method {
            ensure!(
                matches!(m.to_ascii_uppercase().as_str(), "GET" | "POST" | "HEAD"),
                "auth request method must be GET, POST, or HEAD"
            );
        }
        ensure!(
            self.forward_headers.len() <= max_hdrs,
            "auth forward_headers exceeds limit of {max_hdrs}"
        );
        for hdr in &self.forward_headers {
            http::header::HeaderName::from_bytes(hdr.as_bytes())?;
        }
        for header in &self.response_headers {
            http::header::HeaderName::from_bytes(header.as_bytes())?;
            let lower = header.to_ascii_lowercase();
            let forbidden = lower.starts_with("x-forwarded-")
                || lower.starts_with("x-rgnix-")
                || lower.starts_with(crate::defense::DEFENSE_HEADER_PREFIX)
                || matches!(
                    lower.as_str(),
                    "x-real-ip"
                        | "forwarded"
                        | "via"
                        | "host"
                        | "authorization"
                        | "cookie"
                        | "set-cookie"
                        | "connection"
                        | "transfer-encoding"
                        | "content-length"
                        | "upgrade"
                        | "te"
                );
            ensure!(
                !forbidden,
                "auth identity header `{header}` is security-restricted"
            );
        }
        if let Some(sn) = &self.server_name {
            crate::upstream::validate_server_name(sn)?;
        }
        if let Some(pem) = &self.ca_pem {
            ensure!(pem.len() <= 1024 * 1024, "auth CA bundle exceeds 1 MiB");
            let certs = crate::crypto::parse_pem_certificates(pem.as_bytes())?;
            ensure!(!certs.is_empty(), "empty auth CA bundle");
        }
        Ok(())
    }
    pub async fn authorize(
        &self,
        client: &crate::http_client::Client,
        request: &crate::script::RequestData,
        uri: &str,
        trace: Option<&crate::otlp::trace::Trace>,
        exporter: Option<&crate::otlp::Exporter>,
    ) -> std::result::Result<BTreeMap<String, String>, u16> {
        let attempts = self
            .pool
            .as_ref()
            .map_or_else(|| self.endpoints.len(), |p| p.endpoint_count())
            .clamp(1, 3);
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut tried: Vec<std::net::SocketAddr> = Vec::with_capacity(attempts);
        for attempt in 0..attempts {
            let lease = match &self.pool {
                Some(pool) => Some(pool.select_excluding("", &tried).ok_or(503u16)?),
                None => None,
            };
            if let Some(l) = &lease {
                tried.push(l.address);
            }
            let mut url = url::Url::parse(&self.url).map_err(|_| 503u16)?;
            let is_https = url.scheme() == "https";
            let resolved_dns = if is_https {
                self.server_name.as_deref().or_else(|| {
                    url.host_str()
                        .filter(|h| h.parse::<std::net::IpAddr>().is_err())
                })
            } else {
                None
            }
            .map(str::to_owned);
            let active_client: std::borrow::Cow<'_, crate::http_client::Client> =
                if let Some(lease) = &lease {
                    if let Some(dns_host) = resolved_dns.as_deref() {
                        url.set_host(Some(dns_host)).map_err(|_| 503u16)?;
                        url.set_port(Some(lease.address.port()))
                            .map_err(|_| 503u16)?;
                        std::borrow::Cow::Owned(auth_tls_client(
                            Some((dns_host, lease.address)),
                            self.ca_pem.as_deref(),
                        )?)
                    } else {
                        url.set_ip_host(lease.address.ip()).map_err(|_| 503u16)?;
                        url.set_port(Some(lease.address.port()))
                            .map_err(|_| 503u16)?;
                        if is_https && self.ca_pem.is_some() {
                            std::borrow::Cow::Owned(auth_tls_client(None, self.ca_pem.as_deref())?)
                        } else {
                            std::borrow::Cow::Borrowed(client)
                        }
                    }
                } else if is_https && self.ca_pem.is_some() {
                    std::borrow::Cow::Owned(auth_tls_client(None, self.ca_pem.as_deref())?)
                } else {
                    std::borrow::Cow::Borrowed(client)
                };
            let method_str = self.method.as_deref().unwrap_or("GET");
            let req_method = match method_str.to_ascii_uppercase().as_str() {
                "POST" => crate::http_client::Method::POST,
                "HEAD" => crate::http_client::Method::HEAD,
                _ => crate::http_client::Method::GET,
            };
            let mut span = trace.map(|t| {
                t.client(
                    req_method.as_str(),
                    url.host_str().unwrap_or("auth"),
                    "auth",
                )
            });
            let mut check = active_client
                .request(req_method, url)
                .timeout(self.timeout)
                .header("X-Original-Method", &request.method)
                .header("X-Original-URI", uri)
                .header("X-Original-Host", &request.host)
                .header("X-Real-IP", &request.remote_addr);
            if request.headers.count_raw_all("authorization") > 1
                || request.headers.has_non_utf8("authorization")
                || request.headers.has_non_utf8("cookie")
            {
                return Err(400);
            }
            let max_fwd = auth_max_forward_header_bytes();
            if let Some(value) = request.headers.get("authorization") {
                if value.len() > max_fwd {
                    return Err(400);
                }
                check = check.header("authorization", value);
            }
            // RFC 9113 §8.2.3: HTTP/2 clients may split Cookie across multiple header fields.
            let mut cookies = request.headers.iter_all("cookie").peekable();
            if cookies.peek().is_some() {
                let mut combined = String::new();
                for part in cookies {
                    if !combined.is_empty() {
                        combined.push_str("; ");
                    }
                    if combined.len() + part.len() > max_fwd {
                        return Err(400);
                    }
                    combined.push_str(part);
                }
                check = check.header("cookie", combined);
            }
            for fwd in &self.forward_headers {
                let lower = fwd.to_ascii_lowercase();
                if matches!(lower.as_str(), "authorization" | "cookie" | "host") {
                    continue;
                }
                if request.headers.has_non_utf8(&lower) {
                    return Err(400);
                }
                let mut total_bytes = 0usize;
                for val in request.headers.iter_all(&lower) {
                    total_bytes = total_bytes.saturating_add(val.len());
                    if total_bytes > max_fwd {
                        return Err(400);
                    }
                    check = check.header(fwd.as_str(), val);
                }
            }
            if let Some(span) = &span {
                let mut headers = http::HeaderMap::new();
                span.inject(&mut headers);
                check = check.headers(headers);
            }
            let result = tokio::time::timeout_at(deadline, check.send()).await;
            if let (Some(span), Some(exporter)) = (&mut span, exporter) {
                let error = match &result {
                    Ok(Ok(response)) => {
                        span.status = Some(response.status().as_u16());
                        None
                    }
                    Ok(Err(e)) if e.is_timeout() => Some("request_timeout"),
                    Err(_) => Some("request_timeout"),
                    _ => Some("connect"),
                };
                span.export(exporter, error, None);
            }
            let retryable = match &result {
                Ok(Ok(response)) if response.status().is_server_error() => lease.is_some(),
                Ok(Ok(_)) => false,
                _ => true,
            };
            if retryable {
                if let Some(lease) = &lease {
                    self.pool.as_ref().unwrap().record_result(
                        lease.address,
                        true,
                        auth_max_fails(),
                        auth_fail_timeout(),
                    );
                }
                if attempt + 1 < attempts && tokio::time::Instant::now() < deadline {
                    continue;
                }
                return Err(503);
            }
            let response = match result {
                Ok(Ok(response)) => response,
                _ => return Err(503),
            };
            if let Some(lease) = &lease {
                self.pool.as_ref().unwrap().record_result(
                    lease.address,
                    false,
                    auth_max_fails(),
                    auth_fail_timeout(),
                );
            }
            match response.status() {
                http::StatusCode::UNAUTHORIZED => return Err(401),
                http::StatusCode::FORBIDDEN => return Err(403),
                s if !s.is_success() => return Err(503),
                _ => {}
            }
            let max_id_bytes = auth_max_identity_header_bytes();
            let mut headers = BTreeMap::new();
            for name in &self.response_headers {
                if let Some(value) = response.headers().get(name) {
                    if value.len() > max_id_bytes {
                        return Err(503);
                    }
                    headers.insert(name.clone(), value.to_str().map_err(|_| 503u16)?.to_owned());
                }
            }
            return Ok(headers);
        }
        Err(503)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_validate_blocks_mixed_case_forwarded_and_defense_headers() {
        for forbidden in [
            "x-Forwarded-For",
            "X-FORWARDED-PROTO",
            "x-Real-Ip",
            "X-Rgnix-Defense-Action",
            "X-RGNIX-DEFENSE-SCORE",
        ] {
            let ext = External {
                url: "https://auth.internal/verify".into(),
                timeout: Duration::from_secs(1),
                response_headers: vec![forbidden.into()],
                ..Default::default()
            };
            assert!(
                ext.validate().is_err(),
                "expected forbidden mixed-case response_header {forbidden} to be rejected"
            );
        }

        // Custom non-x- identity headers, POST method, and forward_headers are permitted,
        // while security-restricted headers remain blocked.
        let ok_ext = External {
            url: "https://auth.internal/verify".into(),
            timeout: Duration::from_secs(1),
            response_headers: vec!["remote-user".into(), "x-tenant-id".into()],
            method: Some("POST".into()),
            forward_headers: vec!["x-api-key".into()],
            ..Default::default()
        };
        assert!(ok_ext.validate().is_ok());

        for restricted in [
            "host",
            "authorization",
            "cookie",
            "set-cookie",
            "x-rgnix-exp-id",
        ] {
            let bad = External {
                url: "https://auth.internal/verify".into(),
                timeout: Duration::from_secs(1),
                response_headers: vec![restricted.into()],
                ..Default::default()
            };
            assert!(bad.validate().is_err(), "{restricted} must be rejected");
        }
    }
}
