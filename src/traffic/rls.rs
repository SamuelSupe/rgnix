//! Standard Envoy RateLimitService v3 gRPC client (`envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit`).
//!
//! Uses direct HTTP/2 (`hyper`) + protobuf (`prost`) framing so `rgnix` supports standard
//! distributed rate-limit backends (e.g. `envoyproxy/ratelimit`) without extra runtime dependencies.

use crate::{
    script::RequestData,
    traffic::{ExternalRateLimit, FailureMode},
};
use anyhow::{Context, Result, ensure};
use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::{
    client::legacy::{Client as HyperClient, connect::HttpConnector},
    rt::TokioExecutor,
};
use prost::Message;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

pub const GRPC_PATH: &str = "/envoy.service.ratelimit.v3.RateLimitService/ShouldRateLimit";
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_INFLIGHT_RPCS: usize = 128;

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

pub struct Client {
    h2c: HyperClient<HttpConnector, Full<Bytes>>,
    inflight: Arc<Semaphore>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.enforce_http(true);
        let h2c = HyperClient::builder(TokioExecutor::new())
            .http2_only(true)
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(16)
            .build(connector);
        Self {
            h2c,
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_RPCS)),
        }
    }

    pub async fn check(
        &self,
        policy: &ExternalRateLimit,
        route_id: &str,
        request: &RequestData,
        claims: &BTreeMap<String, String>,
        trace: Option<&crate::otlp::trace::Trace>,
        traces: Option<&crate::otlp::Exporter>,
    ) -> Verdict {
        let parsed_uri: Result<Uri, _> =
            format!("{}{GRPC_PATH}", policy.endpoint.trim_end_matches('/')).parse();
        let host = parsed_uri
            .as_ref()
            .ok()
            .and_then(|u| u.host())
            .unwrap_or("ratelimit");
        let mut span = trace.map(|t| t.client("POST", host, "rate_limit"));
        let rpc = match parsed_uri {
            Ok(uri) => {
                self.call_rpc(policy, uri, route_id, request, claims, span.as_ref())
                    .await
            }
            Err(err) => Err(anyhow::Error::from(err).context("invalid rate-limit service URI")),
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
        uri: Uri,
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
        ensure!(
            uri.scheme_str() == Some("http"),
            "external rate-limit endpoint currently supports h2c http:// URLs"
        );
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
        let mut http_req = Request::post(uri)
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(Full::new(frame))?;
        if let Some(span) = span {
            span.inject(http_req.headers_mut());
        }
        // Apply a single end-to-end deadline across request headers and gRPC frame collection.
        tokio::time::timeout(policy.timeout, async {
            let response = self
                .h2c
                .request(http_req)
                .await
                .context("rate-limit service transport error")?;
            ensure!(
                response.status() == http::StatusCode::OK,
                "rate-limit service returned HTTP {}",
                response.status()
            );
            let header_grpc_status = extract_grpc_status(response.headers());
            let collected = response
                .into_body()
                .collect()
                .await
                .context("rate-limit service body error")?;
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
}
