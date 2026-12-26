use crate::headers::ResponseHeader;
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    sync::atomic::{AtomicUsize, Ordering},
};

const DEFAULT_MAX_CONCURRENT_BROTLI: usize = 64;
static ACTIVE_BROTLI: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn max_concurrent_brotli() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        std::env::var("RGNIX_MAX_CONCURRENT_BROTLI")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_MAX_CONCURRENT_BROTLI)
    })
}

pub(crate) struct BrotliPermit;
impl BrotliPermit {
    pub(crate) fn try_acquire() -> Option<Self> {
        let limit = max_concurrent_brotli();
        let mut cur = ACTIVE_BROTLI.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match ACTIVE_BROTLI.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}
impl Drop for BrotliPermit {
    fn drop(&mut self) {
        ACTIVE_BROTLI.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) enum Negotiated {
    Brotli(BrotliPermit),
    Gzip,
}

pub(crate) struct Encoder(Option<Writer>);
enum Writer {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>, BrotliPermit),
}
fn brotli_lgwin(head: &ResponseHeader) -> u32 {
    let known = head
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    // Cap Brotli window at 18 (256 KiB) instead of 22 (4 MiB) to prevent per-stream
    // heap amplification across multiplexed H2/H3 streams, shrinking further for small bodies.
    match known {
        Some(n) if n <= 4 * 1024 => 12,
        Some(n) if n <= 32 * 1024 => 15,
        Some(n) if n <= 128 * 1024 => 17,
        _ => 18,
    }
}
fn add_vary_accept_encoding(head: &mut ResponseHeader) -> crate::error::Result<()> {
    use crate::headers::HeaderExt;
    let varies = head.headers.get_all("vary").iter().any(|v| {
        v.as_bytes().split(|&b| b == b',').any(|tok| {
            let tok = tok.trim_ascii();
            tok == b"*" || tok.eq_ignore_ascii_case(b"accept-encoding")
        })
    });
    if !varies {
        head.append_header("Vary", "Accept-Encoding")?;
    }
    Ok(())
}
fn weaken_etag(head: &mut ResponseHeader) -> crate::error::Result<()> {
    use crate::headers::HeaderExt;
    if let Some(tag) = head.headers.get("etag") {
        let tag = tag.as_bytes();
        if tag.starts_with(b"\"") {
            head.insert_header("ETag", [b"W/", tag].concat())?;
        } else if !tag.starts_with(b"W/") {
            head.remove_header("etag");
        }
    }
    Ok(())
}
impl Encoder {
    pub(crate) fn from_negotiated(
        negotiated: Negotiated,
        policy: &Compression,
        head: &mut ResponseHeader,
    ) -> crate::error::Result<Self> {
        use crate::headers::HeaderExt;
        let (actual_encoding, writer) = match negotiated {
            Negotiated::Brotli(permit) => {
                let lgwin = brotli_lgwin(head);
                (
                    "br",
                    Writer::Brotli(
                        Box::new(brotli::CompressorWriter::new(
                            Vec::new(),
                            4096,
                            policy.brotli,
                            lgwin,
                        )),
                        permit,
                    ),
                )
            }
            Negotiated::Gzip => (
                "gzip",
                Writer::Gzip(flate2::write::GzEncoder::new(
                    Vec::new(),
                    flate2::Compression::new(policy.gzip),
                )),
            ),
        };
        head.insert_header("Content-Encoding", actual_encoding)?;
        head.remove_header("content-length");
        head.remove_header("accept-ranges");
        head.remove_header("transfer-encoding");
        add_vary_accept_encoding(head)?;
        weaken_etag(head)?;
        Ok(Self(Some(writer)))
    }

    #[cfg(test)]
    pub fn new(
        encoding: &str,
        policy: &Compression,
        head: &mut ResponseHeader,
    ) -> crate::error::Result<Self> {
        let negotiated = if encoding == "br" {
            if let Some(permit) = BrotliPermit::try_acquire() {
                Negotiated::Brotli(permit)
            } else {
                return Err(crate::error::Error::explain(
                    crate::error::ErrorType::HTTPStatus(503),
                    "brotli concurrency budget exhausted",
                ));
            }
        } else {
            Negotiated::Gzip
        };
        Self::from_negotiated(negotiated, policy, head)
    }
    pub fn encode(
        &mut self,
        data: Option<&bytes::Bytes>,
        end: bool,
    ) -> std::io::Result<bytes::Bytes> {
        let writer = self
            .0
            .as_mut()
            .ok_or_else(|| std::io::Error::other("compression already finished"))?;
        if let Some(data) = data {
            match writer {
                Writer::Gzip(w) => w.write_all(data)?,
                Writer::Brotli(w, _) => w.write_all(data)?,
            }
        }
        let output = if end {
            match self.0.take().unwrap() {
                Writer::Gzip(w) => w.finish()?,
                Writer::Brotli(w, _permit) => w.into_inner(),
            }
        } else {
            let take_preserving_cap = |buf: &mut Vec<u8>| -> Vec<u8> {
                if buf.is_empty() {
                    Vec::new()
                } else {
                    let next_cap = buf.capacity().min(64 * 1024);
                    std::mem::replace(buf, Vec::with_capacity(next_cap))
                }
            };
            match writer {
                Writer::Gzip(w) => {
                    w.flush()?;
                    take_preserving_cap(w.get_mut())
                }
                Writer::Brotli(w, _) => {
                    w.flush()?;
                    take_preserving_cap(w.get_mut())
                }
            }
        };
        Ok(bytes::Bytes::from(output))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Compression {
    pub gzip: u32,
    pub brotli: u32,
    pub min_length: u64,
    pub types: Vec<String>,
}
impl Default for Compression {
    fn default() -> Self {
        Self {
            gzip: 0,
            brotli: 0,
            min_length: 1024,
            types: vec![
                "text/html".into(),
                "text/plain".into(),
                "text/css".into(),
                "application/javascript".into(),
                "application/json".into(),
                "image/svg+xml".into(),
            ],
        }
    }
}
fn has_no_transform(headers: &http::HeaderMap, response: &ResponseHeader) -> bool {
    response
        .headers
        .get_all("cache-control")
        .iter()
        .chain(headers.get_all("cache-control").iter())
        .any(|v| {
            v.as_bytes()
                .split(|&b| b == b',')
                .any(|d| d.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
        })
}
fn is_compressible_type(response: &ResponseHeader, policy: &Compression) -> bool {
    let content_type = response
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    !content_type.eq_ignore_ascii_case("text/event-stream")
        && !crate::headers::has_grpc_prefix(content_type.as_bytes())
        && policy
            .types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(content_type))
}
/// RFC 9110 §12.5.5 & §15.4.5: `200`, `304`, and `HEAD` responses for a compressible
/// resource on a compression-enabled route must carry `Vary: Accept-Encoding` even when
/// the request opted out of compression (`identity` / omitted `Accept-Encoding`), and
/// `304`/`HEAD` must not upgrade a previously weakened compressed `ETag` back to strong.
pub(crate) fn apply_metadata_headers(
    method: &http::Method,
    headers: &http::HeaderMap,
    response: &mut ResponseHeader,
    policy: &Compression,
) -> crate::error::Result<()> {
    if (policy.gzip == 0 && policy.brotli == 0)
        || *method == http::Method::CONNECT
        || response.headers.contains_key("content-encoding")
        || response.headers.contains_key("content-range")
        || headers.contains_key("range")
        || has_no_transform(headers, response)
    {
        return Ok(());
    }
    let small = response
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n < policy.min_length);
    if small {
        return Ok(());
    }
    let status = response.status.as_u16();
    if status == 304 {
        let type_matches = is_compressible_type(response, policy)
            || !response.headers.contains_key("content-type");
        if type_matches {
            add_vary_accept_encoding(response)?;
            if negotiated_encoding(headers, policy).is_some() {
                weaken_etag(response)?;
            }
        }
    } else if status == 200 && is_compressible_type(response, policy) {
        add_vary_accept_encoding(response)?;
        if *method == http::Method::HEAD && negotiated_encoding(headers, policy).is_some() {
            weaken_etag(response)?;
        }
    }
    Ok(())
}
fn eligible_for_compression(
    method: &http::Method,
    headers: &http::HeaderMap,
    response: &ResponseHeader,
    policy: &Compression,
) -> bool {
    let no_transform = has_no_transform(headers, response);
    let small = response
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n < policy.min_length);
    !(*method == http::Method::HEAD
        || *method == http::Method::CONNECT
        || headers.contains_key("range")
        || response.status.as_u16() != 200
        || response.headers.contains_key("content-encoding")
        || response.headers.contains_key("content-range")
        || no_transform
        || small
        || !is_compressible_type(response, policy))
}

/// Atomically acquires a `BrotliPermit` during negotiation so concurrent requests never hit a
/// TOCTOU race that either sends unnegotiated `gzip` or fails valid responses with HTTP 500.
pub(crate) fn negotiate_encoding(
    method: &http::Method,
    headers: &http::HeaderMap,
    response: &ResponseHeader,
    policy: &Compression,
) -> Option<Negotiated> {
    if (policy.gzip == 0 && policy.brotli == 0)
        || !eligible_for_compression(method, headers, response, policy)
    {
        return None;
    }
    match negotiated_encoding(headers, policy)? {
        "br" => {
            if let Some(permit) = BrotliPermit::try_acquire() {
                Some(Negotiated::Brotli(permit))
            } else if policy.gzip > 0 && accepts_gzip(headers) {
                Some(Negotiated::Gzip)
            } else {
                None
            }
        }
        _ => Some(Negotiated::Gzip),
    }
}

#[cfg(test)]
pub(crate) fn selected_encoding(
    method: &http::Method,
    headers: &http::HeaderMap,
    response: &ResponseHeader,
    policy: &Compression,
) -> Option<&'static str> {
    if (policy.gzip == 0 && policy.brotli == 0)
        || !eligible_for_compression(method, headers, response, policy)
    {
        return None;
    }
    let mut encoding = negotiated_encoding(headers, policy)?;
    if encoding == "br" && ACTIVE_BROTLI.load(Ordering::Relaxed) >= max_concurrent_brotli() {
        if policy.gzip > 0 && accepts_gzip(headers) {
            encoding = "gzip";
        } else {
            return None;
        }
    }
    Some(encoding)
}
fn accepts_gzip(headers: &http::HeaderMap) -> bool {
    negotiated_encoding_for(headers, true, false) == Some("gzip")
}

fn negotiated_encoding(headers: &http::HeaderMap, policy: &Compression) -> Option<&'static str> {
    negotiated_encoding_for(headers, policy.gzip > 0, policy.brotli > 0)
}

fn negotiated_encoding_for(
    headers: &http::HeaderMap,
    allow_gzip: bool,
    allow_brotli: bool,
) -> Option<&'static str> {
    let mut qualities: [Option<u16>; 4] = [None; 4];
    let mut bytes = 0;
    for value in headers.get_all("accept-encoding") {
        bytes += value.len();
        if bytes > 8192 {
            return None;
        }
        for item in value.to_str().ok()?.split(',') {
            let mut parts = item.trim().split(';');
            let name = parts.next()?.trim();
            if name.is_empty() {
                continue;
            }
            let quality = match parts.next() {
                None => 1000,
                Some(parameter) => {
                    let (key, value) = parameter.trim().split_once('=')?;
                    if !key.eq_ignore_ascii_case("q") || parts.next().is_some() {
                        return None;
                    }
                    quality(value.trim())?
                }
            };
            let index = if name.eq_ignore_ascii_case("br") {
                0
            } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                1
            } else if name == "*" {
                2
            } else if name.eq_ignore_ascii_case("identity") {
                3
            } else {
                continue;
            };
            qualities[index] = Some(qualities[index].map_or(quality, |old| old.min(quality)));
        }
    }
    let wildcard = qualities[2].unwrap_or(0);
    let br = if allow_brotli {
        qualities[0].unwrap_or(wildcard)
    } else {
        0
    };
    let gzip = if allow_gzip {
        qualities[1].unwrap_or(wildcard)
    } else {
        0
    };
    let best = br.max(gzip);
    let identity = qualities[3].unwrap_or(wildcard);
    if best == 0 || identity > best {
        None
    } else if br >= gzip {
        Some("br")
    } else {
        Some("gzip")
    }
}

fn quality(value: &str) -> Option<u16> {
    let (integer, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match integer {
        "0" => Some(fraction.parse::<u16>().unwrap_or(0) * 10_u16.pow(3 - fraction.len() as u32)),
        "1" if fraction.bytes().all(|b| b == b'0') => Some(1000),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers::HeaderExt;
    use std::io::Read;

    #[test]
    fn streaming_encoders_finish_complete_representations_and_keep_header_contracts() {
        let expected = (0..70 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let policy = Compression {
            gzip: 3,
            brotli: 4,
            ..Default::default()
        };
        for encoding in ["gzip", "br"] {
            let mut head = crate::headers::response(200).unwrap();
            head.insert_header("ETag", "\"representation\"").unwrap();
            head.insert_header("Content-Length", expected.len().to_string())
                .unwrap();
            head.append_header("Vary", "Origin").unwrap();
            let mut encoder = Encoder::new(encoding, &policy, &mut head).unwrap();
            let mut encoded = Vec::new();
            for chunk in expected.chunks(511) {
                encoded.extend_from_slice(
                    &encoder
                        .encode(Some(&bytes::Bytes::copy_from_slice(chunk)), false)
                        .unwrap(),
                );
            }
            encoded.extend_from_slice(&encoder.encode(None, true).unwrap());
            let mut decoded = Vec::new();
            if encoding == "gzip" {
                flate2::read::GzDecoder::new(&encoded[..])
                    .read_to_end(&mut decoded)
                    .unwrap();
            } else {
                brotli::Decompressor::new(&encoded[..], 4096)
                    .read_to_end(&mut decoded)
                    .unwrap();
            }
            assert_eq!(decoded, expected);
            assert_eq!(head.headers["content-encoding"], encoding);
            assert!(!head.headers.contains_key("content-length"));
            assert_eq!(head.headers["etag"], "W/\"representation\"");
            assert_eq!(
                head.headers
                    .get_all("vary")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect::<Vec<_>>(),
                ["Origin", "Accept-Encoding"]
            );
        }
        // RFC 9110 §8.4.1.3: x-gzip alias negotiates gzip encoding.
        let mut req = http::HeaderMap::new();
        req.insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("x-gzip"),
        );
        let mut head = crate::headers::response(200).unwrap();
        head.insert_header("Content-Type", "text/plain").unwrap();
        head.insert_header("Content-Length", "4096").unwrap();
        assert_eq!(
            selected_encoding(&http::Method::GET, &req, &head, &policy),
            Some("gzip")
        );
    }
}
