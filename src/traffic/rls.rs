//! Standard Envoy RateLimitService v3 gRPC client (`envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit`).
//!
//! Supports both cleartext HTTP/2 (`h2c`, `http://`) and TLS HTTP/2 (`https://` with PQC + ALPN `h2`
//! and optional custom CA), with multi-endpoint and multi-A/AAAA DNS round-robin HTTP/2 pooling so
//! traffic distributes across multiple RLS pods instead of pinning onto a single ClusterIP connection.

use crate::{
    proxy::hyper::{body::BoxError, tls},
    script::RequestData,
    traffic::{ExternalRateLimit, FailureMode},
};
use anyhow::{Context, Result, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::{
    client::legacy::{
        Client as HyperClient,
        connect::{Connected, Connection},
    },
    rt::{TokioExecutor, TokioIo},
};
use prost::Message;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};
use tokio::{io::AsyncWrite, net::TcpStream, sync::Semaphore};
use tower_service::Service;

pub const GRPC_PATH: &str = "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const DEFAULT_MAX_INFLIGHT_RPCS: usize = 128;
const DNS_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_CACHED_CLIENTS: usize = 64;
const MAX_CACHED_DNS: usize = 128;
const MAX_CACHED_ENDPOINTS: usize = 128;

// ---------------------------------------------------------------------------
// Standard Envoy v3 protobuf wire types
// (envoy/service/ratelimit/v3/rls.proto & envoy/extensions/common/ratelimit/v3/ratelimit.proto)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct RateLimitRequest {
    #[prost(string, tag = "1")]
    pub domain: String,
    #[prost(message, repeated, tag = "2")]
    pub descriptors: Vec<RateLimitDescriptor>,
    #[prost(uint32, tag = "3")]
    pub hits_addend: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RateLimitDescriptor {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<DescriptorEntry>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DescriptorEntry {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RateLimitResponse {
    /// 0 = UNKNOWN, 1 = OK, 2 = OVER_LIMIT
    #[prost(int32, tag = "1")]
    pub overall_code: i32,
    #[prost(message, repeated, tag = "2")]
    pub statuses: Vec<DescriptorStatus>,
    #[prost(message, repeated, tag = "3")]
    pub response_headers_to_add: Vec<EnvoyHeaderValue>,
    #[prost(message, repeated, tag = "4")]
    pub request_headers_to_add: Vec<EnvoyHeaderValue>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DescriptorStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(uint32, tag = "3")]
    pub limit_remaining: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvoyHeaderValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

pub const CODE_UNKNOWN: i32 = 0;
pub const CODE_OK: i32 = 1;
pub const CODE_OVER_LIMIT: i32 = 2;

/// Outcome of an external RateLimitService evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed {
        request_headers: Vec<(String, String)>,
    },
    OverLimit {
        response_headers: Vec<(String, String)>,
    },
    /// RPC failed and policy selected `FailureMode::Local`; caller should run local bucket fallback.
    FallbackLocal,
    /// RPC failed and policy selected `FailureMode::Open`.
    FallbackOpen,
    /// RPC failed and policy selected `FailureMode::Closed`.
    FailClosed,
}

struct RlsIo(TokioIo<tls::Stream>);

impl RlsIo {
    fn new(stream: tls::Stream) -> Self {
        Self(TokioIo::new(stream))
    }
}

impl Connection for RlsIo {
    fn connected(&self) -> Connected {
        Connected::new().negotiated_h2()
    }
}

impl hyper::rt::Read for RlsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl hyper::rt::Write for RlsIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(self.0.inner_mut()), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(self.0.inner_mut()), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(self.0.inner_mut()), cx)
    }
    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(self.0.inner())
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write_vectored(Pin::new(self.0.inner_mut()), cx, bufs)
    }
}

#[derive(Clone)]
struct RlsConnector {
    tls: Option<(String, openssl::ssl::SslConnector)>,
}

impl Service<Uri> for RlsConnector {
    type Response = RlsIo;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let tls_cfg = self.tls.clone();
        Box::pin(async move {
            let authority = uri
                .authority()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing authority"))?;
            let addr: SocketAddr = authority.as_str().parse().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid resolved RLS socket address `{authority}`: {e}"),
                )
            })?;
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let stream = match tls_cfg {
                Some((hostname, connector)) => tls::connect(&connector, &hostname, stream, true)
                    .await
                    .map_err(|e| io::Error::other(format!("RLS TLS handshake failed: {e:#}")))?,
                None => tls::Stream::Plain(stream),
            };
            Ok(RlsIo::new(stream))
        })
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    https: bool,
    sni_host: String,
    ca_digest: Option<[u8; 32]>,
}

type RlsHyperClient = HyperClient<RlsConnector, Full<Bytes>>;

#[derive(Clone)]
pub(crate) struct ParsedEndpoint {
    pub(crate) scheme: &'static str,
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) sni_lower: String,
    pub(crate) port: u16,
    pub(crate) literal_addr: Option<SocketAddr>,
}

struct CachedClient {
    client: Arc<RlsHyperClient>,
    created: Instant,
}

struct CachedAddrs {
    addrs: Vec<SocketAddr>,
    fetched: Instant,
}

pub struct Client {
    pools: RwLock<HashMap<PoolKey, CachedClient>>,
    dns: RwLock<HashMap<String, CachedAddrs>>,
    endpoints: RwLock<HashMap<String, Arc<Vec<ParsedEndpoint>>>>,
    ca_digests: RwLock<HashMap<String, [u8; 32]>>,
    rr: AtomicUsize,
    inflight: Arc<Semaphore>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self::with_max_inflight(DEFAULT_MAX_INFLIGHT_RPCS)
    }

    pub fn with_max_inflight(max_inflight: usize) -> Self {
        Self {
            pools: RwLock::new(HashMap::new()),
            dns: RwLock::new(HashMap::new()),
            endpoints: RwLock::new(HashMap::new()),
            ca_digests: RwLock::new(HashMap::new()),
            rr: AtomicUsize::new(0),
            inflight: Arc::new(Semaphore::new(max_inflight.max(1))),
        }
    }

    /// P21b: Cached endpoint parsing avoids splitting and `url::Url::parse` + `http::Uri::parse`
    /// on every single incoming HTTP request hitting an external rate-limit route.
    pub(crate) fn cached_endpoints(
        &self,
        policy: &ExternalRateLimit,
    ) -> Result<Arc<Vec<ParsedEndpoint>>> {
        if let Some(hit) = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&policy.endpoint)
            .cloned()
        {
            return Ok(hit);
        }
        let uris = policy.endpoints()?;
        let parsed: Vec<ParsedEndpoint> = uris
            .into_iter()
            .map(|uri| {
                let https = uri.scheme_str() == Some("https");
                let scheme = if https { "https" } else { "http" };
                let clean_host = uri.host().unwrap_or("").trim_matches(['[', ']']).to_owned();
                let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
                let literal_addr = clean_host
                    .parse::<std::net::IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, port));
                let sni_lower = if https {
                    clean_host.to_ascii_lowercase()
                } else {
                    String::new()
                };
                ParsedEndpoint {
                    scheme,
                    https,
                    host: clean_host,
                    sni_lower,
                    port,
                    literal_addr,
                }
            })
            .collect();
        let arc = Arc::new(parsed);
        let mut guard = self.endpoints.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CACHED_ENDPOINTS {
            guard.clear();
        }
        guard.insert(policy.endpoint.clone(), arc.clone());
        Ok(arc)
    }

    fn ca_digest_for(&self, pem: &str) -> [u8; 32] {
        if let Some(hit) = self
            .ca_digests
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(pem)
            .copied()
        {
            return hit;
        }
        let digest: [u8; 32] = Sha256::digest(pem.as_bytes()).into();
        let mut guard = self.ca_digests.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CACHED_CLIENTS {
            guard.clear();
        }
        guard.insert(pem.to_owned(), digest);
        digest
    }

    fn client_for(
        &self,
        https: bool,
        sni_host: &str,
        sni_lower: &str,
        ca_pem: Option<&str>,
    ) -> Result<Arc<RlsHyperClient>> {
        let ca_digest = ca_pem.map(|p| self.ca_digest_for(p));
        let key = PoolKey {
            https,
            sni_host: if https {
                sni_lower.to_owned()
            } else {
                String::new()
            },
            ca_digest,
        };
        if let Some(entry) = self
            .pools
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(entry.client.clone());
        }

        let tls_cfg = if https {
            let mut transport = crate::upstream::Transport::default();
            transport.protocol = crate::upstream::Protocol::Http2;
            transport.server_name = Some(sni_host.to_owned());
            if let Some(pem) = ca_pem {
                transport.set_ca(pem.to_owned())?;
            }
            let connector = tls::connector(&transport)?;
            Some((sni_host.to_owned(), connector))
        } else {
            None
        };
        let built = Arc::new(
            HyperClient::builder(TokioExecutor::new())
                .http2_only(true)
                .pool_idle_timeout(Duration::from_secs(60))
                .pool_max_idle_per_host(16)
                .build(RlsConnector { tls: tls_cfg }),
        );
        let mut guard = self.pools.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CACHED_CLIENTS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.created)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            key,
            CachedClient {
                client: built.clone(),
                created: Instant::now(),
            },
        );
        Ok(built)
    }

    async fn resolve_endpoint(&self, endpoint: &ParsedEndpoint) -> Result<SocketAddr> {
        if let Some(addr) = endpoint.literal_addr {
            return Ok(addr);
        }
        let cache_key = format!("{}:{}", endpoint.host, endpoint.port);
        {
            let guard = self.dns.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.get(&cache_key)
                && entry.fetched.elapsed() < DNS_CACHE_TTL
                && !entry.addrs.is_empty()
            {
                let idx = self.rr.fetch_add(1, Ordering::Relaxed) % entry.addrs.len();
                return Ok(entry.addrs[idx]);
            }
        }
        let resolved: Vec<SocketAddr> =
            tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
                .await
                .with_context(|| format!("DNS lookup failed for RLS endpoint {cache_key}"))?
                .filter(|addr| !is_forbidden_dns_ip(addr.ip()))
                .collect();
        ensure!(
            !resolved.is_empty(),
            "DNS lookup returned no permitted addresses for RLS endpoint {cache_key}"
        );
        let idx = self.rr.fetch_add(1, Ordering::Relaxed) % resolved.len();
        let chosen = resolved[idx];
        let mut guard = self.dns.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_CACHED_DNS
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.fetched)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
        guard.insert(
            cache_key,
            CachedAddrs {
                addrs: resolved,
                fetched: Instant::now(),
            },
        );
        Ok(chosen)
    }
}

pub(crate) fn is_forbidden_dns_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_dns_ip(std::net::IpAddr::V4(v4));
            }
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            // Well-known NAT64 (64:ff9b::/96) and Local-Use NAT64 (64:ff9b:1::/48)
            // can translate arbitrary embedded IPv4 addresses (e.g. 169.254.169.254).
            let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b;
            // Deprecated IPv4-compatible IPv6 (::/96, e.g. ::169.254.169.254).
            let is_v4_compat = segs[..6] == [0; 6] && (segs[6] != 0 || segs[7] > 1);
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_link_local
                || is_aws_imds_v6
                || is_nat64
                || is_v4_compat
        }
    }
}

impl Client {
    pub async fn check(
        &self,
        policy: &ExternalRateLimit,
        route_id: &str,
        request: &RequestData,
        claims: &BTreeMap<String, String>,
        trace: Option<&crate::otlp::trace::Trace>,
        traces: Option<&crate::otlp::Exporter>,
    ) -> Verdict {
        let endpoints = self.cached_endpoints(policy);
        let selected = endpoints.as_ref().ok().and_then(|list| {
            if list.is_empty() {
                None
            } else {
                let idx = self.rr.fetch_add(1, Ordering::Relaxed) % list.len();
                Some(list[idx].clone())
            }
        });
        let host = selected
            .as_ref()
            .map(|e| e.host.as_str())
            .filter(|h| !h.is_empty())
            .unwrap_or("ratelimit");
        let mut span = trace.map(|t| t.client("POST", host, "rate_limit"));
        let rpc = match selected {
            Some(endpoint) => {
                self.call_rpc(policy, &endpoint, route_id, request, claims, span.as_ref())
                    .await
            }
            None => Err(endpoints
                .err()
                .unwrap_or_else(|| anyhow::anyhow!("invalid rate-limit service URI"))),
        };
        if let (Some(span), Some(exporter)) = (&mut span, traces) {
            let error = match &rpc {
                Ok(resp) if resp.overall_code == CODE_OK => {
                    span.status = Some(200);
                    None
                }
                Ok(resp) if resp.overall_code == CODE_OVER_LIMIT => {
                    span.status = Some(429);
                    None
                }
                _ => {
                    span.status = Some(503);
                    Some("rate_limit_error")
                }
            };
            span.export(exporter, error, None);
        }
        match rpc {
            Ok(resp) if resp.overall_code == CODE_OK => {
                let request_headers = if policy.headers_passthrough {
                    sanitize_headers(&resp.request_headers_to_add)
                } else {
                    vec![]
                };
                Verdict::Allowed { request_headers }
            }
            Ok(resp) if resp.overall_code == CODE_OVER_LIMIT => {
                let response_headers = if policy.headers_passthrough {
                    sanitize_headers(&resp.response_headers_to_add)
                } else {
                    vec![]
                };
                Verdict::OverLimit { response_headers }
            }
            Ok(_) | Err(_) => match policy.failure {
                FailureMode::Open => Verdict::FallbackOpen,
                FailureMode::Closed => Verdict::FailClosed,
                FailureMode::Local => Verdict::FallbackLocal,
            },
        }
    }

    async fn call_rpc(
        &self,
        policy: &ExternalRateLimit,
        endpoint: &ParsedEndpoint,
        route_id: &str,
        request: &RequestData,
        claims: &BTreeMap<String, String>,
        span: Option<&crate::otlp::trace::ClientSpan>,
    ) -> Result<RateLimitResponse> {
        let _permit = self
            .inflight
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("external rate-limit concurrency budget exhausted"))?;
        let scheme = endpoint.scheme;
        let https = endpoint.https;
        let key_value = policy.key.value(request, claims);
        let req_msg = RateLimitRequest {
            domain: policy.domain.clone(),
            descriptors: vec![RateLimitDescriptor {
                entries: vec![
                    DescriptorEntry {
                        key: "route".into(),
                        value: route_id.to_owned(),
                    },
                    DescriptorEntry {
                        key: policy.descriptor_key.clone(),
                        value: key_value,
                    },
                ],
            }],
            hits_addend: 1,
        };
        let frame = encode_grpc_frame(&req_msg);

        // Apply a single end-to-end deadline across DNS resolution, TLS/TCP connect, and RPC response.
        tokio::time::timeout(policy.timeout, async {
            let addr = self.resolve_endpoint(endpoint).await?;
            let client = self.client_for(
                https,
                &endpoint.host,
                &endpoint.sni_lower,
                policy.ca_pem.as_deref(),
            )?;
            let target_uri: Uri = format!("{scheme}://{addr}{GRPC_PATH}")
                .parse()
                .context("build target RLS RPC URI")?;
            let mut http_req = Request::post(target_uri)
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .body(Full::new(frame))?;
            if let Some(span) = span {
                span.inject(http_req.headers_mut());
            }
            let response = client
                .request(http_req)
                .await
                .context("rate-limit service transport error")?;
            ensure!(
                response.status() == http::StatusCode::OK,
                "rate-limit service returned HTTP {}",
                response.status()
            );
            let header_grpc_status = extract_grpc_status(response.headers());
            // Cap response collection before buffering so a rogue or broken RLS server
            // cannot OOM the proxy with an unbounded body stream (CE-21a).
            let collected = Limited::new(response.into_body(), MAX_RESPONSE_BYTES + 5)
                .collect()
                .await
                .map_err(|e| {
                    anyhow::anyhow!("rate-limit service body error or limit exceeded: {e}")
                })?;
            let trailer_grpc_status = collected.trailers().and_then(extract_grpc_status);
            let grpc_status = trailer_grpc_status.or(header_grpc_status).unwrap_or(0);
            ensure!(
                grpc_status == 0,
                "rate-limit service returned grpc-status {grpc_status}"
            );
            let bytes = collected.to_bytes();
            decode_grpc_frame(&bytes)
        })
        .await
        .context("rate-limit service RPC timed out")?
    }
}

pub fn encode_grpc_frame<M: Message>(msg: &M) -> Bytes {
    let len = msg.encoded_len();
    let mut buf = BytesMut::with_capacity(5 + len);
    buf.put_u8(0); // uncompressed
    buf.put_u32(len as u32);
    msg.encode(&mut buf)
        .expect("encoding into BytesMut cannot fail");
    buf.freeze()
}

pub fn decode_grpc_frame<M: Message + Default>(bytes: &[u8]) -> Result<M> {
    ensure!(bytes.len() >= 5, "truncated gRPC frame");
    ensure!(
        bytes[0] == 0,
        "compressed gRPC rate-limit frames are unsupported"
    );
    let len = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    ensure!(
        len <= MAX_RESPONSE_BYTES && bytes.len() >= 5 + len,
        "invalid or oversized gRPC rate-limit payload"
    );
    M::decode(&bytes[5..5 + len]).context("invalid RateLimitResponse protobuf")
}

fn extract_grpc_status(headers: &HeaderMap) -> Option<i32> {
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok())
}

pub(crate) fn sanitize_headers(headers: &[EnvoyHeaderValue]) -> Vec<(String, String)> {
    headers
        .iter()
        .take(16)
        .filter_map(|h| {
            let name = h.key.to_ascii_lowercase();
            let allowed = name == "retry-after" || name.starts_with("x-ratelimit-");
            if !allowed || h.value.len() > 1024 {
                return None;
            }
            HeaderName::from_bytes(name.as_bytes()).ok()?;
            HeaderValue::from_str(&h.value).ok()?;
            Some((name, h.value.clone()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traffic::Key;
    use hyper::{Response, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    #[test]
    fn grpc_frame_roundtrip_matches_envoy_v3_wire_format() {
        let req = RateLimitRequest {
            domain: "payments".into(),
            descriptors: vec![RateLimitDescriptor {
                entries: vec![DescriptorEntry {
                    key: "tenant".into(),
                    value: "acme".into(),
                }],
            }],
            hits_addend: 1,
        };
        let framed = encode_grpc_frame(&req);
        assert_eq!(framed[0], 0);
        let decoded: RateLimitRequest = decode_grpc_frame(&framed).unwrap();
        assert_eq!(decoded, req);
    }

    #[tokio::test]
    async fn envoy_rls_client_handles_ok_over_limit_and_failure_modes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(|req: Request<hyper::body::Incoming>| async move {
                                assert_eq!(req.uri().path(), GRPC_PATH);
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let parsed: RateLimitRequest = decode_grpc_frame(&body).unwrap();
                                let tenant = parsed.descriptors[0]
                                    .entries
                                    .iter()
                                    .find(|e| e.key == "tenant")
                                    .map(|e| e.value.as_str())
                                    .unwrap_or("");
                                let resp_msg = if tenant == "blocked" {
                                    RateLimitResponse {
                                        overall_code: CODE_OVER_LIMIT,
                                        statuses: vec![],
                                        response_headers_to_add: vec![
                                            EnvoyHeaderValue {
                                                key: "X-RateLimit-Remaining".into(),
                                                value: "0".into(),
                                            },
                                            EnvoyHeaderValue {
                                                key: "Set-Cookie".into(),
                                                value: "evil=1".into(),
                                            },
                                        ],
                                        request_headers_to_add: vec![],
                                    }
                                } else {
                                    RateLimitResponse {
                                        overall_code: CODE_OK,
                                        statuses: vec![],
                                        response_headers_to_add: vec![],
                                        request_headers_to_add: vec![],
                                    }
                                };
                                let resp = Response::builder()
                                    .status(200)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(Full::new(encode_grpc_frame(&resp_msg)))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }),
                        )
                        .await;
                });
            }
        });

        let client = Client::new();
        let policy = ExternalRateLimit {
            endpoint: format!("http://{addr}"),
            domain: "payments".into(),
            timeout: Duration::from_secs(1),
            failure: FailureMode::Local,
            key: Key::Header("x-tenant".into()),
            descriptor_key: "tenant".into(),
            headers_passthrough: true,
            ca_pem: None,
        };
        let mut req_ok = RequestData::default();
        req_ok.headers.insert("x-tenant".into(), "vip".into());
        assert_eq!(
            client
                .check(&policy, "route-1", &req_ok, &BTreeMap::new(), None, None)
                .await,
            Verdict::Allowed {
                request_headers: vec![]
            }
        );

        let mut req_blocked = RequestData::default();
        req_blocked
            .headers
            .insert("x-tenant".into(), "blocked".into());
        // Unsafe Set-Cookie is stripped; safe x-ratelimit-remaining is kept.
        assert_eq!(
            client
                .check(
                    &policy,
                    "route-1",
                    &req_blocked,
                    &BTreeMap::new(),
                    None,
                    None
                )
                .await,
            Verdict::OverLimit {
                response_headers: vec![("x-ratelimit-remaining".into(), "0".into())]
            }
        );

        server.abort();
        // After server stops, unreachable endpoint honors failure mode.
        let closed = ExternalRateLimit {
            endpoint: "http://127.0.0.1:1".into(),
            timeout: Duration::from_millis(100),
            failure: FailureMode::Closed,
            ..policy.clone()
        };
        assert_eq!(
            client
                .check(&closed, "route-1", &req_ok, &BTreeMap::new(), None, None)
                .await,
            Verdict::FailClosed
        );
        let local = ExternalRateLimit {
            failure: FailureMode::Local,
            ..closed
        };
        assert_eq!(
            client
                .check(&local, "route-1", &req_ok, &BTreeMap::new(), None, None)
                .await,
            Verdict::FallbackLocal
        );
    }

    #[tokio::test]
    async fn envoy_rls_client_supports_https_tls_with_custom_ca() {
        use openssl::ssl::{AlpnError, SslAcceptor, SslMethod};

        let (cert, key, _) =
            crate::certificates::test_self_signed("127.0.0.1", &[], &["127.0.0.1"], 1);
        let ca_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();

        let mut acc_b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc_b.set_certificate(&cert).unwrap();
        acc_b.set_private_key(&key).unwrap();
        acc_b.set_alpn_select_callback(|_, offered| {
            openssl::ssl::select_next_proto(b"\x02h2", offered).ok_or(AlpnError::NOACK)
        });
        let acceptor = acc_b.build();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(ssl) = openssl::ssl::Ssl::new(acc.context())
                        && let Ok(tls) = tls::accept_ssl(ssl, stream, Duration::from_secs(5)).await
                    {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(tls),
                                service_fn(|_req: Request<hyper::body::Incoming>| async move {
                                    let resp_msg = RateLimitResponse {
                                        overall_code: CODE_OK,
                                        statuses: vec![],
                                        response_headers_to_add: vec![],
                                        request_headers_to_add: vec![EnvoyHeaderValue {
                                            key: "X-RateLimit-Remaining".into(),
                                            value: "42".into(),
                                        }],
                                    };
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "application/grpc")
                                            .header("grpc-status", "0")
                                            .body(Full::new(encode_grpc_frame(&resp_msg)))
                                            .unwrap(),
                                    )
                                }),
                            )
                            .await;
                    }
                });
            }
        });

        let client = Client::new();
        let policy = ExternalRateLimit {
            endpoint: format!("https://{addr}"),
            domain: "secure-api".into(),
            timeout: Duration::from_secs(2),
            failure: FailureMode::Closed,
            key: Key::Ip,
            descriptor_key: "remote_address".into(),
            headers_passthrough: true,
            ca_pem: Some(ca_pem),
        };
        policy.validate().unwrap();
        let verdict = client
            .check(
                &policy,
                "route-tls",
                &RequestData::default(),
                &BTreeMap::new(),
                None,
                None,
            )
            .await;
        assert_eq!(
            verdict,
            Verdict::Allowed {
                request_headers: vec![("x-ratelimit-remaining".into(), "42".into())]
            }
        );

        // Missing custom CA against self-signed server must fail closed.
        let untrusted = ExternalRateLimit {
            ca_pem: None,
            ..policy
        };
        assert_eq!(
            client
                .check(
                    &untrusted,
                    "route-tls",
                    &RequestData::default(),
                    &BTreeMap::new(),
                    None,
                    None,
                )
                .await,
            Verdict::FailClosed
        );
        server.abort();
    }

    #[tokio::test]
    async fn envoy_rls_client_distributes_across_multiple_endpoints() {
        async fn spawn_rls() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = hits.clone();
            let handle = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let hits_conn = hits_srv.clone();
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(
                                TokioIo::new(stream),
                                service_fn(move |_req: Request<hyper::body::Incoming>| {
                                    let hits_req = hits_conn.clone();
                                    async move {
                                        hits_req.fetch_add(1, Ordering::Relaxed);
                                        let resp_msg = RateLimitResponse {
                                            overall_code: CODE_OK,
                                            statuses: vec![],
                                            response_headers_to_add: vec![],
                                            request_headers_to_add: vec![],
                                        };
                                        Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(200)
                                                .header("content-type", "application/grpc")
                                                .header("grpc-status", "0")
                                                .body(Full::new(encode_grpc_frame(&resp_msg)))
                                                .unwrap(),
                                        )
                                    }
                                }),
                            )
                            .await;
                    });
                }
            });
            (addr, hits, handle)
        }

        let (a1, h1, t1) = spawn_rls().await;
        let (a2, h2, t2) = spawn_rls().await;
        let client = Client::new();
        let policy = ExternalRateLimit {
            endpoint: format!("http://{a1},http://{a2}"),
            domain: "multi".into(),
            timeout: Duration::from_secs(1),
            failure: FailureMode::Closed,
            key: Key::Ip,
            descriptor_key: "remote_address".into(),
            headers_passthrough: false,
            ca_pem: None,
        };
        policy.validate().unwrap();
        for _ in 0..8 {
            assert_eq!(
                client
                    .check(
                        &policy,
                        "route-multi",
                        &RequestData::default(),
                        &BTreeMap::new(),
                        None,
                        None,
                    )
                    .await,
                Verdict::Allowed {
                    request_headers: vec![]
                }
            );
        }
        assert_eq!(h1.load(Ordering::Relaxed), 4);
        assert_eq!(h2.load(Ordering::Relaxed), 4);
        t1.abort();
        t2.abort();
    }
}
