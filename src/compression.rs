use crate::headers::ResponseHeader;
use serde::{Deserialize, Serialize};
use std::io::Write;

pub(crate) struct Encoder(Option<Writer>);
enum Writer {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
}
impl Encoder {
    pub fn new(
        encoding: &str,
        policy: &Compression,
        head: &mut ResponseHeader,
    ) -> crate::error::Result<Self> {
        use crate::headers::HeaderExt;
        let writer = if encoding == "br" {
            Writer::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                policy.brotli,
                22,
            )))
        } else {
            Writer::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(policy.gzip),
            ))
        };
        head.insert_header("Content-Encoding", encoding)?;
        head.remove_header("content-length");
        head.remove_header("accept-ranges");
        head.remove_header("transfer-encoding");
        let varies = head
            .headers
            .get_all("vary")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|v| v.trim() == "*" || v.trim().eq_ignore_ascii_case("accept-encoding"));
        if !varies {
            head.append_header("Vary", "Accept-Encoding")?;
        }
        if let Some(tag) = head.headers.get("etag") {
            let tag = tag.as_bytes();
            if tag.starts_with(b"\"") {
                head.insert_header("ETag", [b"W/", tag].concat())?;
            } else if !tag.starts_with(b"W/") {
                head.remove_header("etag");
            }
        }
        Ok(Self(Some(writer)))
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
                Writer::Brotli(w) => w.write_all(data)?,
            }
        }
        let output = if end {
            match self.0.take().unwrap() {
                Writer::Gzip(w) => w.finish()?,
                Writer::Brotli(w) => w.into_inner(),
            }
        } else {
            match writer {
                Writer::Gzip(w) => {
                    w.flush()?;
                    std::mem::take(w.get_mut())
                }
                Writer::Brotli(w) => {
                    w.flush()?;
                    std::mem::take(w.get_mut())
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
pub(crate) fn selected_encoding(
    method: &http::Method,
    headers: &http::HeaderMap,
    response: &ResponseHeader,
    policy: &Compression,
) -> Option<&'static str> {
    if policy.gzip == 0 && policy.brotli == 0 {
        return None;
    }
    let encoding = negotiated_encoding(headers, policy)?;
    let content_type = response
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let no_transform = response
        .headers
        .get_all("cache-control")
        .iter()
        .chain(headers.get_all("cache-control").iter())
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
        });
    let small = response
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n < policy.min_length);
    if *method == http::Method::HEAD
        || headers.contains_key("range")
        || response.status.as_u16() != 200
        || response.headers.contains_key("content-encoding")
        || response.headers.contains_key("content-range")
        || no_transform
        || small
        || content_type.eq_ignore_ascii_case("text/event-stream")
        || content_type
            .get(.."application/grpc".len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/grpc"))
        || !policy
            .types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(content_type))
    {
        return None;
    }
    Some(encoding)
}

fn negotiated_encoding(headers: &http::HeaderMap, policy: &Compression) -> Option<&'static str> {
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
            } else if name.eq_ignore_ascii_case("gzip") {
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
    let br = if policy.brotli > 0 {
        qualities[0].unwrap_or(wildcard)
    } else {
        0
    };
    let gzip = if policy.gzip > 0 {
        qualities[1].unwrap_or(wildcard)
    } else {
        0
    };
    let best = br.max(gzip);
    if best == 0 || qualities[3].is_some_and(|identity| identity > best) {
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
    }
}
