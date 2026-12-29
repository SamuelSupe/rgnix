use super::now;
use crate::cache::Policy;
use anyhow::Result;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg_attr(not(test), allow(dead_code))]
pub(super) const META_LIMIT: u64 = 64 * 1024;
pub(super) const SUFFIX: &str = ".rgnix-cache";

pub(super) fn meta_limit() -> u64 {
    static LIMIT: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let default = META_LIMIT.max(crate::proxy::hyper::upstream_max_header_buf_size(0) as u64);
        crate::runtime::env_parse_clamped(
            "RGNIX_CACHE_META_MAX_BYTES",
            default,
            16 * 1024,
            8 * 1024 * 1024,
        )
    })
}

mod compact_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    #[derive(Serialize)]
    #[serde(untagged)]
    enum Encoded<'a> {
        Utf8(&'a str),
        B64 { b64: String },
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Decoded {
        Utf8(String),
        B64 { b64: String },
        Legacy(Vec<u8>),
    }

    fn serialize_value<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(bytes) {
            Ok(s) => Encoded::Utf8(s).serialize(serializer),
            Err(_) => Encoded::B64 {
                b64: openssl::base64::encode_block(bytes),
            }
            .serialize(serializer),
        }
    }

    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        match Decoded::deserialize(deserializer)? {
            Decoded::Utf8(s) => Ok(s.into_bytes()),
            Decoded::B64 { b64 } => {
                if b64.is_empty() {
                    return Ok(Vec::new());
                }
                openssl::base64::decode_block(&b64).map_err(de::Error::custom)
            }
            Decoded::Legacy(v) => Ok(v),
        }
    }

    #[derive(Serialize)]
    struct HeaderRef<'a>(
        &'a str,
        #[serde(serialize_with = "serialize_value")] &'a [u8],
    );

    #[derive(Deserialize)]
    struct HeaderOwned(
        String,
        #[serde(deserialize_with = "deserialize_value")] Vec<u8>,
    );

    pub(super) mod headers {
        use super::*;
        use serde::ser::SerializeSeq;

        pub fn serialize<S: Serializer>(
            items: &[(String, Vec<u8>)],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(items.len()))?;
            for (k, v) in items {
                seq.serialize_element(&HeaderRef(k, v))?;
            }
            seq.end()
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<(String, Vec<u8>)>, D::Error> {
            let raw = Vec::<HeaderOwned>::deserialize(deserializer)?;
            Ok(raw.into_iter().map(|HeaderOwned(k, v)| (k, v)).collect())
        }
    }

    #[derive(Serialize)]
    struct ValueRef<'a>(#[serde(serialize_with = "serialize_value")] &'a [u8]);

    #[derive(Deserialize)]
    struct ValueOwned(#[serde(deserialize_with = "deserialize_value")] Vec<u8>);

    pub(super) mod vary {
        use super::*;
        use serde::ser::SerializeSeq;

        type VaryEntry = (String, Vec<Vec<u8>>);

        pub fn serialize<S: Serializer>(
            items: &[VaryEntry],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(items.len()))?;
            for (k, vals) in items {
                let refs: Vec<ValueRef<'_>> = vals.iter().map(|v| ValueRef(v)).collect();
                seq.serialize_element(&(k.as_str(), refs))?;
            }
            seq.end()
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<VaryEntry>, D::Error> {
            let raw = Vec::<(String, Vec<ValueOwned>)>::deserialize(deserializer)?;
            Ok(raw
                .into_iter()
                .map(|(k, vals)| (k, vals.into_iter().map(|ValueOwned(v)| v).collect()))
                .collect())
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Metadata {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_resource: Option<String>,
    generation: [u8; 16],
    #[serde(with = "compact_bytes::vary")]
    pub vary: Vec<(String, Vec<Vec<u8>>)>,
    pub status: u16,
    #[serde(with = "compact_bytes::headers")]
    pub headers: Vec<(String, Vec<u8>)>,
    #[serde(default)]
    pub forbids_stale: bool,
    pub length: u64,
    pub stored: u64,
    pub expires: u64,
}

pub(crate) fn forbids_stale(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .any(|v| {
            if v.to_str().is_err() {
                return true;
            }
            v.as_bytes().split(|&b| b == b',').any(|part| {
                let directive = part
                    .splitn(2, |&b| b == b'=')
                    .next()
                    .unwrap_or(b"")
                    .trim_ascii();
                directive.eq_ignore_ascii_case(b"must-revalidate")
                    || directive.eq_ignore_ascii_case(b"proxy-revalidate")
                    || directive.eq_ignore_ascii_case(b"s-maxage")
                    || directive.eq_ignore_ascii_case(b"no-cache")
            })
        })
}

impl Metadata {
    pub fn headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        for (name, value) in &self.headers {
            headers.append(
                HeaderName::from_bytes(name.as_bytes())?,
                HeaderValue::from_bytes(value)?,
            );
        }
        Ok(headers)
    }
    pub(super) fn matches(&self, headers: &HeaderMap) -> bool {
        self.vary.iter().all(|(name, values)| {
            headers
                .get_all(name)
                .iter()
                .map(|v| v.as_bytes())
                .eq(values.iter().map(Vec::as_slice))
        })
    }
    pub(super) fn same_vary_fields(&self, other: &Self) -> bool {
        self.vary
            .iter()
            .map(|(name, _)| name)
            .eq(other.vary.iter().map(|(name, _)| name))
    }
    pub(super) fn replaces(&self, old: &Self) -> bool {
        self.vary == old.vary || !self.same_vary_fields(old)
    }
    pub(super) fn resource_ids(&self) -> impl Iterator<Item = &str> {
        let primary = self.resource.as_deref();
        let client = self
            .client_resource
            .as_deref()
            .filter(|c| Some(*c) != primary);
        primary.into_iter().chain(client)
    }
    pub(super) fn id(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&(&self.key, &self.vary, self.generation)).unwrap())
        )
    }
}

fn parse_age_header_value(value: &HeaderValue) -> Option<u64> {
    let text = value.to_str().ok()?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(text.parse::<u64>().unwrap_or(u64::MAX))
}

pub(crate) fn initial_age(headers: &HeaderMap, stored_ms: u64) -> u64 {
    let mut age_header = 0u64;
    for value in headers.get_all(http::header::AGE) {
        if let Some(parsed) = parse_age_header_value(value) {
            age_header = age_header.max(parsed);
        }
    }
    let apparent_age = headers
        .get(http::header::DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok())
        .and_then(|date| {
            let stored_time = UNIX_EPOCH.checked_add(Duration::from_millis(stored_ms))?;
            stored_time.duration_since(date).ok()
        })
        .map_or(0, |d| d.as_secs());
    age_header.max(apparent_age)
}

#[cfg(test)]
pub(crate) fn metadata(
    policy: &Policy,
    key: String,
    request: &HeaderMap,
    status: u16,
    headers: &HeaderMap,
) -> Option<Metadata> {
    metadata_with_policy_headers(policy, key, request, status, headers, headers)
}

pub(crate) fn metadata_with_policy_headers(
    policy: &Policy,
    key: String,
    request: &HeaderMap,
    status: u16,
    stored_headers: &HeaderMap,
    headers: &HeaderMap,
) -> Option<Metadata> {
    if headers.contains_key(http::header::SET_COOKIE)
        || headers.contains_key(http::header::TRAILER)
        || matches!(status, 101 | 204 | 205 | 206 | 304)
        || status < 200
    {
        return None;
    }
    for value in headers.get_all(http::header::AGE) {
        parse_age_header_value(value)?;
    }
    let mut vary = Vec::new();
    for field in headers.get_all(http::header::VARY).iter() {
        for name in field.to_str().ok()?.split(',').map(str::trim) {
            if name.is_empty() {
                continue;
            }
            let name: HeaderName = name.parse().ok()?;
            if name == "*" || vary.iter().any(|(n, _)| n == name.as_str()) {
                if name == "*" {
                    return None;
                } else {
                    continue;
                }
            }
            vary.push((
                name.as_str().to_owned(),
                request
                    .get_all(&name)
                    .iter()
                    .map(|v| v.as_bytes().to_vec())
                    .collect(),
            ));
        }
    }
    vary.sort_by(|a, b| a.0.cmp(&b.0));
    let stored = now();
    let explicit_status_valid = policy.valid.contains_key(&status) || policy.valid.contains_key(&0);
    let mut ttl = policy
        .valid
        .get(&status)
        .or_else(|| policy.valid.get(&0))
        .copied();
    let controls = headers
        .get_all(http::header::CACHE_CONTROL)
        .iter()
        .map(|v| v.to_str())
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?
        .join(",");
    let mut max_age: Option<u64> = None;
    let mut shared_age: Option<u64> = None;
    for control in controls.split(',').map(str::trim) {
        let (name, value) = control.split_once('=').unwrap_or((control, ""));
        let name = name.trim().to_ascii_lowercase();
        if matches!(name.as_str(), "private" | "no-store" | "no-cache") {
            return None;
        }
        if name == "max-age" || name == "s-maxage" {
            let seconds = value.trim().trim_matches('"').parse::<u64>().ok()?;
            if name == "s-maxage" {
                shared_age = Some(shared_age.map_or(seconds, |prev| prev.min(seconds)));
            } else {
                max_age = Some(max_age.map_or(seconds, |prev| prev.min(seconds)));
            }
        }
    }
    let sensitive_error_status = matches!(status, 401 | 403 | 407 | 500..=599);
    if !sensitive_error_status || explicit_status_valid {
        if let Some(seconds) = shared_age.or(max_age) {
            let age = initial_age(headers, stored);
            ttl = Some(Duration::from_secs(seconds.saturating_sub(age)));
        } else {
            let mut earliest_expires: Option<Duration> = None;
            let stored_time = UNIX_EPOCH
                .checked_add(Duration::from_millis(stored))
                .unwrap_or_else(SystemTime::now);
            let origin_date = headers
                .get(http::header::DATE)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| httpdate::parse_http_date(v).ok())
                .unwrap_or(stored_time);
            let age = Duration::from_secs(initial_age(headers, stored));
            for expires in headers.get_all(http::header::EXPIRES) {
                // RFC 9111 §5.3: invalid Expires value represents a time in the past.
                let remaining = expires
                    .to_str()
                    .ok()
                    .and_then(|s| httpdate::parse_http_date(s).ok())
                    .map_or(Duration::ZERO, |expires_time| {
                        expires_time
                            .duration_since(origin_date)
                            .unwrap_or_default()
                            .saturating_sub(age)
                    });
                earliest_expires = Some(match earliest_expires {
                    Some(prev) => prev.min(remaining),
                    None => remaining,
                });
            }
            if let Some(remaining) = earliest_expires {
                ttl = Some(remaining);
            }
        }
    }
    if let Some(expires) = headers.get("x-accel-expires") {
        let expires = expires.to_str().ok()?.trim();
        ttl = Some(if let Some(absolute) = expires.strip_prefix('@') {
            Duration::from_millis(
                absolute
                    .trim()
                    .parse::<u64>()
                    .ok()?
                    .saturating_mul(1000)
                    .saturating_sub(stored),
            )
        } else {
            Duration::from_secs(expires.parse().ok()?)
        });
    }
    let ttl = ttl?;
    if ttl.is_zero() {
        return None;
    }
    let forbids_stale = forbids_stale(headers);
    let headers = stored_headers
        .iter()
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let meta = Metadata {
        resource: Some(key.clone()),
        client_resource: Some(key.clone()),
        key,
        // Immutable generations keep a concurrent lookup's headers paired with
        // its own body even if a new fill replaces that Vary representation.
        generation: rand::random(),
        vary,
        status,
        headers,
        forbids_stale,
        length: 0,
        stored,
        expires: stored.saturating_add(ttl.as_millis().min(u64::MAX as u128) as u64),
    };
    if serde_json::to_vec(&meta).ok()?.len() as u64 > meta_limit() {
        return None;
    }
    Some(meta)
}
