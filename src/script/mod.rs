#[cfg(feature = "cli-tools")]
pub mod agent;
#[cfg(all(
    test,
    feature = "cli-tools",
    feature = "wasm-jit",
    feature = "kubernetes"
))]
mod agent_tests;
pub mod artifact;
#[cfg(feature = "wasm-jit")]
pub(crate) mod budget;
#[cfg(feature = "wasm-jit")]
mod codegen;
pub mod config;
pub use config::PluginConfig;
#[cfg(feature = "wasm-jit")]
mod engine;
#[cfg(not(feature = "wasm-jit"))]
#[path = "engine_stub.rs"]
mod engine;
pub(crate) mod fast;
mod headers;
pub use headers::RequestHeaders;
mod host;
pub(crate) mod json;
#[cfg(feature = "wasm-jit")]
mod queue;
pub(crate) mod rcu;
pub(crate) mod syntax;
#[cfg(all(test, feature = "wasm-jit"))]
mod tests;
#[cfg(feature = "cli-tools")]
pub mod tools;
pub mod trust;
#[cfg(feature = "wasm-jit")]
pub(crate) mod v2;

#[cfg(feature = "wasm-jit")]
pub use codegen::{
    CompileDiagnostic, CompileError, CompileOptions, compile, compile_with_options,
    extract_diagnostic,
};
pub use engine::{CompiledScript, Compiler, Execution, read_source};
#[cfg(feature = "wasm-jit")]
pub use host::Host;
#[cfg(feature = "wasm-jit")]
pub(crate) use host::{
    effective_cookie_find, effective_header_count, effective_header_nth_bytes,
    effective_resp_header_count, effective_resp_header_nth_bytes,
};
#[cfg(test)]
pub(crate) use host::{
    effective_header_nth, effective_header_values, effective_resp_header_last,
    effective_resp_header_nth, effective_resp_header_values,
};
pub(crate) use host::{
    validate_and_normalize_path, validate_header_edit, validate_header_edit_for,
    validate_rewrite_uri,
};

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, sync::Arc};

const HOST_LIMIT: usize = 1024 * 1024;
pub const FUEL: u64 = 100_000;
pub const FUEL_V2: u64 = 200_000;
const MEMORY_LIMIT: usize = 8 * 1024 * 1024;
pub const MAX_HOST_BYTES_V2: usize = HOST_LIMIT;
pub const WASM_MAGIC: &[u8; 4] = b"\0asm";

pub(crate) const FORBIDDEN_TRANSPORT_HEADERS: &[&str] = &[
    "connection",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "trailer",
    "te",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "http2-settings",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PluginAbi {
    #[default]
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginFormat {
    #[default]
    Rgl,
    Wasm,
}

impl PluginFormat {
    pub fn is_wasm(self) -> bool {
        matches!(self, Self::Wasm)
    }
}

pub fn has_wasm_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(WASM_MAGIC)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    crate::crypto::base64_encode(bytes)
}

pub fn decode_base64(encoded: &str) -> Result<Vec<u8>> {
    let trimmed: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    ensure!(!trimmed.is_empty(), "empty base64 payload");
    crate::crypto::base64_decode(&trimmed)
}

#[derive(Debug)]
pub(crate) struct PendingCompilation(pub &'static str);
impl std::fmt::Display for PendingCompilation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}
impl std::error::Error for PendingCompilation {}

static EMPTY_CLAIMS: BTreeMap<String, String> = BTreeMap::new();

/// Zero-copy shared JWT claims map for a request.
///
/// Empty claims remain `None` (avoiding heap allocation and cross-core atomic
/// refcount traffic on non-JWT requests), while verified JWT claims store the
/// shared `Arc<BTreeMap<String, String>>` returned by `Jwt::verify_arc` with
/// zero deep clones on cache hits.
#[derive(Clone, Debug, Default, Eq)]
pub struct RequestClaims(Option<Arc<BTreeMap<String, String>>>);

impl RequestClaims {
    #[inline]
    pub const fn new() -> Self {
        Self(None)
    }

    #[inline]
    pub fn from_arc(claims: Arc<BTreeMap<String, String>>) -> Self {
        if claims.is_empty() {
            Self(None)
        } else {
            Self(Some(claims))
        }
    }

    #[inline]
    pub fn as_map(&self) -> &BTreeMap<String, String> {
        self.0.as_deref().unwrap_or(&EMPTY_CLAIMS)
    }

    #[inline]
    pub fn as_arc(&self) -> Option<&Arc<BTreeMap<String, String>>> {
        self.0.as_ref()
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0 = None;
    }
}

impl PartialEq for RequestClaims {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) if Arc::ptr_eq(a, b) => true,
            _ => self.as_map() == other.as_map(),
        }
    }
}

impl std::ops::Deref for RequestClaims {
    type Target = BTreeMap<String, String>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_map()
    }
}

impl From<Arc<BTreeMap<String, String>>> for RequestClaims {
    #[inline]
    fn from(claims: Arc<BTreeMap<String, String>>) -> Self {
        Self::from_arc(claims)
    }
}

impl From<BTreeMap<String, String>> for RequestClaims {
    #[inline]
    fn from(claims: BTreeMap<String, String>) -> Self {
        if claims.is_empty() {
            Self(None)
        } else {
            Self(Some(Arc::new(claims)))
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RequestData {
    pub claims: RequestClaims,
    pub method: String,
    pub path: String,
    pub query: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub now_ms: u64,
    pub headers: RequestHeaders,
    pub body: Option<crate::body::BodyView>,
    pub backend_health: BTreeMap<String, bool>,
    pub defense: crate::defense::DefenseContext,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum HeaderOp {
    Set(String, String),
    Append(String, String),
    Remove(String),
}
impl HeaderOp {
    pub fn name(&self) -> &str {
        match self {
            Self::Set(name, _) | Self::Append(name, _) | Self::Remove(name) => name,
        }
    }
}

/// Applies validated plugin header edits to an `http::HeaderMap`.
pub(crate) fn apply_header_ops(headers: &mut http::HeaderMap, ops: &[HeaderOp]) {
    for op in ops {
        match op {
            HeaderOp::Set(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    headers.insert(hn, hv);
                }
            }
            HeaderOp::Append(name, val) => {
                if let (Ok(hn), Ok(hv)) = (
                    http::header::HeaderName::from_bytes(name.as_bytes()),
                    http::HeaderValue::from_str(val),
                ) {
                    if hn == http::header::HOST {
                        headers.insert(hn, hv);
                    } else {
                        headers.append(hn, hv);
                    }
                }
            }
            HeaderOp::Remove(name) => {
                if let Ok(hn) = http::header::HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(hn);
                }
            }
        }
    }
}

/// Deterministic unbiased cohort bucket matching RGL `cohort.bucket(key, salt, buckets)`
/// bit-for-bit across Wasmtime, FastRequestPlan, and declarative `params.json`.
pub(crate) fn cohort_bucket_u32(key: &str, salt: &str, buckets: u32) -> u32 {
    if buckets == 0 {
        return 0;
    }
    let mut digest = Sha256::new();
    digest.update(salt.as_bytes());
    digest.update([0]);
    digest.update(key.as_bytes());
    let hash: [u8; 32] = digest.finalize().into();
    let raw = u64::from_be_bytes(hash[..8].try_into().unwrap());
    crate::rollout::cohort_bucket(raw, u64::from(buckets), crate::rollout::CohortHash::Full64)
        as u32
}

/// Extracts a JSON string at RFC 6901 `pointer` using streaming single-pass validation.
pub(crate) fn json_string_at(bytes: &[u8], pointer: &str) -> Option<String> {
    let raw = json::value_at(bytes, pointer)?;
    serde_json::from_str::<String>(raw.get()).ok()
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Edits {
    pub path: Option<String>,
    pub query: Option<String>,
    pub headers: Vec<HeaderOp>,
}
impl Edits {
    pub fn set_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers.push(HeaderOp::Set(name.into(), value.into()));
    }
    pub fn append_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.headers
            .push(HeaderOp::Append(name.into(), value.into()));
    }
    pub fn remove_header(&mut self, name: impl Into<String>) {
        self.headers.push(HeaderOp::Remove(name.into()));
    }
    pub fn get_last(&self, name: &str) -> Option<Option<&str>> {
        let mut seen = None;
        for op in &self.headers {
            match op {
                HeaderOp::Set(k, v) | HeaderOp::Append(k, v) if k.eq_ignore_ascii_case(name) => {
                    seen = Some(Some(v.as_str()));
                }
                HeaderOp::Remove(k) if k.eq_ignore_ascii_case(name) => {
                    seen = Some(None);
                }
                _ => {}
            }
        }
        seen
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplySpec {
    pub status: u16,
    pub headers: Vec<(String, String, bool)>,
    pub body: Vec<u8>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    #[default]
    Pass,
    Proxy(String),
    Reply {
        status: u16,
        headers: Vec<(String, String, bool)>,
        body: Vec<u8>,
        reason: Option<String>,
    },
}
impl Decision {
    pub fn reply(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self::Reply {
            status,
            headers: Vec::new(),
            body: body.into(),
            reason: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RequestOutcome {
    pub edits: Edits,
    pub decision: Decision,
    pub mirrors: Vec<String>,
    pub fuel_used: u64,
    pub phase_ctx: Option<Box<[u8]>>,
    pub logs: Vec<(u8, String)>,
    pub dropped_logs: u64,
    pub trace_attrs: Vec<(String, String)>,
    pub metrics: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct ResponseOutcome {
    pub edits: Vec<HeaderOp>,
    pub logs: Vec<(u8, String)>,
    pub dropped_logs: u64,
    pub trace_attrs: Vec<(String, String)>,
    pub metrics: Vec<(String, u64)>,
}
