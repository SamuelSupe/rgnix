use super::{body::RequestBody, request::strip_hop_headers};
use crate::{proxy::error, upstream::Protocol};
use http::{HeaderValue, Request, Response, header};
use hyper::body::Incoming;

pub(super) struct Handshake {
    extended: bool,
    upstream_h2: bool,
    key: Option<HeaderValue>,
}
impl Handshake {
    pub fn prepare(
        request: &mut Request<RequestBody>,
        extended: bool,
        protocol: &Protocol,
    ) -> crate::error::Result<Self> {
        let mut websocket_key = None;
        if !extended {
            // RFC 6455 §4.1: HTTP/1.1 WebSocket requests MUST supply a single valid
            // base64-encoded 16-byte Sec-WebSocket-Key (verified against upstream 101).
            let mut keys = request.headers().get_all("sec-websocket-key").iter();
            let raw_key = keys
                .next()
                .ok_or_else(|| error(400, "WebSocket key missing"))?;
            if keys.next().is_some() {
                return Err(error(400, "duplicate WebSocket key"));
            }
            let key_str = raw_key
                .to_str()
                .map_err(|_| error(400, "invalid WebSocket key"))?
                .trim();
            let decoded = openssl::base64::decode_block(key_str)
                .map_err(|_| error(400, "invalid WebSocket key"))?;
            if decoded.len() != 16 {
                return Err(error(400, "invalid WebSocket key length"));
            }
            websocket_key = Some(raw_key.clone());
        }
        if *protocol == Protocol::Http2 {
            *request.method_mut() = http::Method::CONNECT;
            request
                .extensions_mut()
                .insert(hyper::ext::Protocol::from_static("websocket"));
            request.headers_mut().remove("sec-websocket-key");
        } else {
            if extended {
                *request.method_mut() = http::Method::GET;
                let mut key = [0; 16];
                openssl::rand::rand_bytes(&mut key).map_err(|e| error(500, e.to_string()))?;
                let key = http::HeaderValue::from_str(&openssl::base64::encode_block(&key))
                    .map_err(|e| error(500, e.to_string()))?;
                request
                    .headers_mut()
                    .insert("sec-websocket-key", key.clone());
                websocket_key = Some(key);
            }
            request.headers_mut().insert(
                header::CONNECTION,
                http::HeaderValue::from_static("upgrade"),
            );
            request
                .headers_mut()
                .insert(header::UPGRADE, http::HeaderValue::from_static("websocket"));
        }
        Ok(Self {
            extended,
            upstream_h2: *protocol == Protocol::Http2,
            key: websocket_key,
        })
    }
    pub fn accept(&self, response: &mut Response<Incoming>) -> crate::error::Result<bool> {
        let upstream_websocket = if self.upstream_h2 {
            response.status() == http::StatusCode::OK
        } else {
            response.status() == http::StatusCode::SWITCHING_PROTOCOLS
        };
        if upstream_websocket {
            if !self.upstream_h2 {
                if !response
                    .headers()
                    .get(header::UPGRADE)
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
                {
                    return Err(error(502, "invalid upstream upgrade"));
                }
                let has_conn_upgrade =
                    response
                        .headers()
                        .get_all(header::CONNECTION)
                        .iter()
                        .any(|v| {
                            v.as_bytes()
                                .split(|&b| b == b',')
                                .any(|t| t.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
                        });
                if !has_conn_upgrade {
                    return Err(error(502, "invalid upstream upgrade connection header"));
                }
                let expected_accept = self.key.as_ref().map(websocket_accept).transpose()?;
                let mut accepts = response.headers().get_all("sec-websocket-accept").iter();
                let got_accept = accepts.next();
                if accepts.next().is_some()
                    || expected_accept.is_none()
                    || got_accept != expected_accept.as_ref()
                {
                    return Err(error(502, "invalid upstream WebSocket accept"));
                }
            }
            if self.extended {
                *response.status_mut() = http::StatusCode::OK;
                strip_hop_headers(response.headers_mut());
                response.headers_mut().remove("sec-websocket-accept");
            } else if self.upstream_h2 {
                *response.status_mut() = http::StatusCode::SWITCHING_PROTOCOLS;
                strip_hop_headers(response.headers_mut());
                response.headers_mut().remove(header::CONTENT_LENGTH);
                response.headers_mut().insert(
                    header::CONNECTION,
                    http::HeaderValue::from_static("upgrade"),
                );
                response
                    .headers_mut()
                    .insert(header::UPGRADE, http::HeaderValue::from_static("websocket"));
                let key = self
                    .key
                    .as_ref()
                    .ok_or_else(|| error(400, "WebSocket key missing"))?;
                response
                    .headers_mut()
                    .insert("sec-websocket-accept", websocket_accept(key)?);
            } else {
                // RFC 9110 §7.8: strip non-WebSocket hop-by-hop and framing headers on 101.
                strip_hop_headers(response.headers_mut());
                response.headers_mut().remove(header::CONTENT_LENGTH);
                response.headers_mut().insert(
                    header::CONNECTION,
                    http::HeaderValue::from_static("upgrade"),
                );
                response
                    .headers_mut()
                    .insert(header::UPGRADE, http::HeaderValue::from_static("websocket"));
            }
        }
        Ok(upstream_websocket)
    }
}

fn websocket_accept(key: &http::HeaderValue) -> crate::error::Result<http::HeaderValue> {
    let mut value = key.as_bytes().to_vec();
    value.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    http::HeaderValue::from_str(&openssl::base64::encode_block(&openssl::sha::sha1(&value)))
        .map_err(|e| error(502, e.to_string()))
}
