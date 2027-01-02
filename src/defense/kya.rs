//! Phase 3 cryptographic authorization bypasses:
//! 1. KYA (Know Your Agent) Host/audience-bound HMAC-SHA256 headers (`X-KYA-*`) with ±60s freshness,
//!    collision-free bounded anti-replay nonce cache, fail-closed body SHA-256 verification,
//!    multi-scope authorization, and Kubernetes `Secret` (`secretRef`) support.
//! 2. Authorized Scanner Allowlist (verified CIDRs or constant-time shared token header).

use super::gossip;
use crate::script::RequestData;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const KYA_HEADER_KEY_ID: &str = "x-kya-key-id";
pub const KYA_HEADER_PRINCIPAL: &str = "x-kya-principal";
pub const KYA_HEADER_SCOPE: &str = "x-kya-scope";
pub const KYA_HEADER_TIMESTAMP: &str = "x-kya-timestamp";
pub const KYA_HEADER_NONCE: &str = "x-kya-nonce";
pub const KYA_HEADER_CONTENT_SHA256: &str = "x-kya-content-sha256";
pub const KYA_HEADER_SIGNATURE: &str = "x-kya-signature";

pub const DEFAULT_SCANNER_HEADER: &str = "x-rgnix-scanner-token";
const MAX_KYA_KEYS: usize = 32;
const MAX_SCANNER_TOKENS: usize = 32;
const NONCE_SHARDS: usize = 16;
const NONCE_MAX_PER_SHARD: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretKeyRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub key: String,
}

impl SecretKeyRef {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            crate::tenancy::dns_subdomain_name(&self.name)
                && !self.key.is_empty()
                && self.key.len() <= 253
                && !self.key.chars().any(char::is_control),
            "invalid kya.keys[].secretRef"
        );
        if let Some(ns) = &self.namespace {
            ensure!(
                crate::tenancy::namespace_name(ns),
                "invalid kya.keys[].secretRef.namespace {ns:?}"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct KyaKeySpec {
    pub key_id: String,
    /// Inline shared secret (16..=4096 bytes) OR use `secretEnv` / `secretRef`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Optional environment variable name supplying the shared secret (preferred in standalone/GitOps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_env: Option<String>,
    /// Optional Kubernetes Secret key reference (enforces `ReferenceGrant` when cross-namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretKeyRef>,
    /// Allowed scope tokens (supports multi-scope space/comma headers and `"*"` wildcard).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_scopes: Vec<String>,
    /// Optional allowed Host audience patterns (exact lowercase host or `*.domain` suffix).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
}

impl KyaKeySpec {
    pub fn validate(&self) -> Result<()> {
        let valid_id = !self.key_id.is_empty()
            && self.key_id.len() <= 64
            && self
                .key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        ensure!(valid_id, "invalid kya.keys[].keyId {:?}", self.key_id);
        let has_inline = self.secret.as_deref().is_some_and(|s| !s.is_empty());
        let has_env = self.secret_env.as_deref().is_some_and(|s| !s.is_empty());
        let has_ref = self.secret_ref.is_some();
        ensure!(
            has_inline || has_env || has_ref,
            "kya key {:?} requires secret, secretEnv, or secretRef",
            self.key_id
        );
        if let Some(s) = &self.secret {
            ensure!(
                (16..=4096).contains(&s.len()),
                "kya key {:?} inline secret must be 16..=4096 bytes",
                self.key_id
            );
        }
        if let Some(ev) = &self.secret_env {
            ensure!(
                !ev.is_empty()
                    && ev.len() <= 128
                    && ev.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid kya secretEnv {ev:?}"
            );
        }
        if let Some(sr) = &self.secret_ref {
            sr.validate()?;
        }
        ensure!(
            self.allowed_scopes.len() <= 32,
            "kya key {:?} allowedScopes max 32",
            self.key_id
        );
        ensure!(
            self.allowed_hosts.len() <= 32,
            "kya key {:?} allowedHosts max 32",
            self.key_id
        );
        for h in &self.allowed_hosts {
            ensure!(
                !h.is_empty()
                    && h.len() <= 253
                    && h.bytes().all(|b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'.' | b'-' | b'*' | b':' | b'[' | b']')
                    }),
                "invalid kya allowedHosts entry {h:?}"
            );
        }
        Ok(())
    }

    pub fn resolve_secret_bytes(&self) -> Option<Vec<u8>> {
        if let Some(env_name) = &self.secret_env
            && let Ok(val) = std::env::var(env_name)
        {
            let trimmed = val.trim();
            if (16..=4096).contains(&trimmed.len()) {
                return Some(trimmed.as_bytes().to_vec());
            }
        }
        self.secret
            .as_deref()
            .filter(|s| (16..=4096).contains(&s.len()))
            .map(|s| s.as_bytes().to_vec())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct KyaPolicy {
    pub enabled: bool,
    pub keys: Vec<KyaKeySpec>,
    pub max_skew_secs: u64,
    pub require_body_sha256: bool,
}

impl Default for KyaPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            keys: Vec::new(),
            max_skew_secs: 60,
            require_body_sha256: true,
        }
    }
}

impl KyaPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (5..=300).contains(&self.max_skew_secs) && self.keys.len() <= MAX_KYA_KEYS,
            "invalid kya policy"
        );
        let mut seen = std::collections::BTreeSet::new();
        for k in &self.keys {
            k.validate()?;
            ensure!(
                seen.insert(k.key_id.as_str()),
                "duplicate kya keyId {:?}",
                k.key_id
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ScannerAllowlistPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cidrs: Vec<String>,
    pub header_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<String>,
    /// Environment variable names supplying shared scanner tokens (avoids plaintext tokens in configs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_envs: Vec<String>,
    /// Kubernetes Secret key references supplying shared scanner tokens (enforces `ReferenceGrant` cross-namespace).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub token_secret_refs: Vec<SecretKeyRef>,
}

impl Default for ScannerAllowlistPolicy {
    fn default() -> Self {
        Self {
            cidrs: Vec::new(),
            header_name: DEFAULT_SCANNER_HEADER.into(),
            tokens: Vec::new(),
            token_envs: Vec::new(),
            token_secret_refs: Vec::new(),
        }
    }
}

impl ScannerAllowlistPolicy {
    pub fn is_active(&self) -> bool {
        !self.cidrs.is_empty()
            || !self.tokens.is_empty()
            || !self.token_envs.is_empty()
            || !self.token_secret_refs.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        let total_tokens = self
            .tokens
            .len()
            .saturating_add(self.token_envs.len())
            .saturating_add(self.token_secret_refs.len());
        ensure!(
            self.cidrs.len() <= 64 && total_tokens <= MAX_SCANNER_TOKENS,
            "invalid scannerAllowlist limits"
        );
        for raw in &self.cidrs {
            let net: IpNet = raw
                .parse()
                .with_context(|| format!("invalid scannerAllowlist cidr {raw:?}"))?;
            ensure!(
                crate::identity::canonical_net(net).prefix_len() > 0,
                "catch-all scannerAllowlist cidr {raw:?}"
            );
        }
        if total_tokens > 0 {
            http::header::HeaderName::from_bytes(self.header_name.as_bytes())
                .context("invalid scannerAllowlist.headerName")?;
            for tok in &self.tokens {
                ensure!(
                    (16..=256).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_graphic()),
                    "scannerAllowlist tokens must be 16..=256 printable ASCII bytes"
                );
            }
            for ev in &self.token_envs {
                ensure!(
                    !ev.is_empty()
                        && ev.len() <= 128
                        && ev.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "invalid scannerAllowlist tokenEnv {ev:?}"
                );
            }
            for sr in &self.token_secret_refs {
                sr.validate()?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct CompiledKyaKey {
    secret: Vec<u8>,
    allowed_scopes: Vec<String>,
    allowed_hosts: Vec<String>,
}

fn strip_host_port(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host[..=end + 1];
        }
        return host;
    }
    if host.matches(':').count() == 1 {
        host.split(':').next().unwrap_or(host)
    } else {
        host
    }
}

impl CompiledKyaKey {
    fn host_allowed(&self, host_lower: &str) -> bool {
        if self.allowed_hosts.is_empty() {
            return true;
        }
        let host_no_port = strip_host_port(host_lower);
        self.allowed_hosts.iter().any(|pat| {
            if let Some(sfx) = pat.strip_prefix("*.") {
                host_no_port.len() > sfx.len() + 1
                    && host_no_port.ends_with(sfx)
                    && host_no_port.as_bytes()[host_no_port.len() - sfx.len() - 1] == b'.'
            } else {
                host_lower == pat || host_no_port == pat
            }
        })
    }

    fn scopes_allowed(&self, scope_header: &str) -> bool {
        if self.allowed_scopes.is_empty() {
            return true;
        }
        if self.allowed_scopes.iter().any(|s| s == "*") {
            return !scope_header.trim().is_empty();
        }
        let mut saw_any = false;
        for tok in scope_header
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|t| !t.is_empty())
        {
            saw_any = true;
            if !self.allowed_scopes.iter().any(|a| a == tok) {
                return false;
            }
        }
        saw_any
    }
}

#[derive(Clone, Debug)]
pub struct CompiledKya {
    keys: BTreeMap<String, CompiledKyaKey>,
    pub max_skew_secs: u64,
    pub require_body_sha256: bool,
}

impl CompiledKya {
    pub fn compile(policy: &KyaPolicy) -> Result<Option<Self>> {
        policy.validate()?;
        if !policy.enabled {
            return Ok(None);
        }
        let mut keys = BTreeMap::new();
        for k in &policy.keys {
            if let Some(secret) = k.resolve_secret_bytes() {
                keys.insert(
                    k.key_id.clone(),
                    CompiledKyaKey {
                        secret,
                        allowed_scopes: k.allowed_scopes.clone(),
                        allowed_hosts: k
                            .allowed_hosts
                            .iter()
                            .map(|h| h.trim().to_ascii_lowercase())
                            .collect(),
                    },
                );
            } else {
                log::warn!(
                    "kya key {:?} has no resolved secret at compile time (secretEnv/secretRef unresolved); requests signed with this key will fail verification",
                    k.key_id
                );
            }
        }
        Ok(Some(Self {
            keys,
            max_skew_secs: policy.max_skew_secs,
            require_body_sha256: policy.require_body_sha256,
        }))
    }
}

#[derive(Clone, Debug)]
pub struct CompiledScannerAllowlist {
    pub cidrs: Vec<IpNet>,
    pub header_lower: String,
    tokens: Vec<String>,
}

impl CompiledScannerAllowlist {
    pub fn compile(policy: &ScannerAllowlistPolicy) -> Result<Option<Self>> {
        policy.validate()?;
        if !policy.is_active() {
            return Ok(None);
        }
        let cidrs = policy
            .cidrs
            .iter()
            .map(|s| s.parse().map(crate::identity::canonical_net))
            .collect::<std::result::Result<_, _>>()?;
        let mut tokens = policy.tokens.clone();
        for ev in &policy.token_envs {
            match std::env::var(ev) {
                Ok(val) => {
                    let trimmed = val.trim();
                    if (16..=256).contains(&trimmed.len())
                        && trimmed.bytes().all(|b| b.is_ascii_graphic())
                    {
                        if !tokens.iter().any(|t| t == trimmed) {
                            tokens.push(trimmed.to_owned());
                        }
                    } else {
                        log::warn!(
                            "scannerAllowlist tokenEnv {ev:?} must be 16..=256 printable ASCII bytes; ignoring"
                        );
                    }
                }
                Err(_) => {
                    log::warn!("scannerAllowlist tokenEnv {ev:?} is not set; ignoring");
                }
            }
        }
        if !policy.token_secret_refs.is_empty() && tokens.is_empty() && policy.cidrs.is_empty() {
            log::warn!(
                "scannerAllowlist tokenSecretRefs has {} unresolved Secret reference(s) outside Kubernetes controller",
                policy.token_secret_refs.len()
            );
        }
        Ok(Some(Self {
            cidrs,
            header_lower: policy.header_name.to_ascii_lowercase(),
            tokens,
        }))
    }

    #[inline]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let c = crate::identity::canonical_ip(ip);
        self.cidrs.iter().any(|n| n.contains(&c))
    }

    pub fn matches_token(&self, header_val: &str) -> bool {
        let val = header_val.trim().as_bytes();
        self.tokens.iter().any(|t| gossip::ct_eq(t.as_bytes(), val))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KyaVerified {
    pub key_id: String,
    pub principal: String,
    pub scope: String,
}

fn hex_lower_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[allow(clippy::too_many_arguments)]
fn kya_canonical_string(
    method: &str,
    host_lower: &str,
    raw_uri: &str,
    key_id: &str,
    principal: &str,
    scope: &str,
    timestamp: u64,
    nonce: &str,
    content_sha256_lower: &str,
) -> String {
    format!(
        "v1\n{}\n{host_lower}\n{raw_uri}\n{key_id}\n{principal}\n{scope}\n{timestamp}\n{nonce}\n{content_sha256_lower}",
        method.to_ascii_uppercase()
    )
}

/// Computes audience-bound signed `X-KYA-*` request headers for authorized AI agents, CI, and tests.
#[allow(clippy::too_many_arguments)]
pub fn sign_kya_headers(
    key_id: &str,
    secret: &[u8],
    principal: &str,
    scope: &str,
    method: &str,
    host: &str,
    raw_uri: &str,
    body: &[u8],
    timestamp: u64,
    nonce: &str,
) -> BTreeMap<String, String> {
    let body_hash: [u8; 32] = Sha256::digest(body).into();
    let content_sha256 = hex_lower_32(&body_hash);
    let host_lower = host.trim().to_ascii_lowercase();
    let canonical = kya_canonical_string(
        method,
        &host_lower,
        raw_uri,
        key_id,
        principal,
        scope,
        timestamp,
        nonce,
        &content_sha256,
    );
    let sig = gossip::hmac_sha256_any_key(secret, canonical.as_bytes());
    let sig_hex = hex_lower_32(&sig);

    BTreeMap::from([
        (KYA_HEADER_KEY_ID.into(), key_id.into()),
        (KYA_HEADER_PRINCIPAL.into(), principal.into()),
        (KYA_HEADER_SCOPE.into(), scope.into()),
        (KYA_HEADER_TIMESTAMP.into(), timestamp.to_string()),
        (KYA_HEADER_NONCE.into(), nonce.into()),
        (KYA_HEADER_CONTENT_SHA256.into(), content_sha256),
        (KYA_HEADER_SIGNATURE.into(), sig_hex),
    ])
}

/// Bounded sharded collision-free anti-replay cache for verified KYA nonces.
pub struct KyaNonceCache {
    shards: [Mutex<HashMap<String, Instant>>; NONCE_SHARDS],
}

impl Default for KyaNonceCache {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

impl KyaNonceCache {
    /// Returns `true` if the nonce is fresh and records it; `false` on replay.
    pub fn consume(&self, key_id: &str, nonce: &str, ttl: Duration, now: Instant) -> bool {
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in key_id
            .as_bytes()
            .iter()
            .chain(std::iter::once(&b':'))
            .chain(nonce.as_bytes())
        {
            h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        let idx = (h as usize) & (NONCE_SHARDS - 1);
        let composite = format!("{key_id}\0{nonce}");
        let mut map = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&exp) = map.get(&composite)
            && exp > now
        {
            return false;
        }
        if map.len() >= NONCE_MAX_PER_SHARD {
            map.retain(|_, exp| *exp > now);
            if map.len() >= NONCE_MAX_PER_SHARD
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(composite, now + ttl);
        true
    }
}

/// Verifies `X-KYA-*` headers on an incoming request against compiled KYA policy.
/// Fail-closed on duplicate KYA headers, Host mismatch, truncated/unbuffered body, invalid scope,
/// clock skew, signature mismatch, or nonce replay.
pub fn verify_kya_request(
    kya: &CompiledKya,
    req: &RequestData,
    raw_uri: Option<&str>,
    nonces: Option<&KyaNonceCache>,
    now: Instant,
    now_unix: u64,
) -> Option<KyaVerified> {
    // Reject duplicate KYA headers fail-closed.
    for h in [
        KYA_HEADER_KEY_ID,
        KYA_HEADER_PRINCIPAL,
        KYA_HEADER_SCOPE,
        KYA_HEADER_TIMESTAMP,
        KYA_HEADER_NONCE,
        KYA_HEADER_CONTENT_SHA256,
        KYA_HEADER_SIGNATURE,
    ] {
        if req.headers.count_raw_all(h) > 1 {
            return None;
        }
    }
    let key_id = req.headers.get(KYA_HEADER_KEY_ID)?;
    let sig_hex = req.headers.get(KYA_HEADER_SIGNATURE)?;
    let principal = req.headers.get(KYA_HEADER_PRINCIPAL).unwrap_or("");
    let scope = req.headers.get(KYA_HEADER_SCOPE).unwrap_or("");
    let ts_str = req.headers.get(KYA_HEADER_TIMESTAMP)?;
    let nonce = req.headers.get(KYA_HEADER_NONCE)?;
    let content_sha = req.headers.get(KYA_HEADER_CONTENT_SHA256).unwrap_or("");

    if !(16..=128).contains(&nonce.len())
        || !nonce.bytes().all(|b| b.is_ascii_graphic())
        || sig_hex.len() != 64
        || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let ts: u64 = ts_str.parse().ok()?;
    if now_unix.abs_diff(ts) > kya.max_skew_secs {
        return None;
    }
    let key = kya.keys.get(key_id)?;
    let host_lower = req.host.trim().to_ascii_lowercase();
    if !key.host_allowed(&host_lower) || !key.scopes_allowed(scope) {
        return None;
    }

    const EMPTY_BODY_SHA256: &str =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let content_sha_lower = content_sha.to_ascii_lowercase();
    let verify_body = kya.require_body_sha256 || !content_sha.is_empty();
    let canonical_body_sha = if verify_body {
        // Fail-closed if body was truncated or declared on the wire without being buffered.
        let body_bytes = match &req.body {
            Some(b) => {
                if !b.complete {
                    return None;
                }
                b.bytes.as_ref()
            }
            None => {
                let has_wire_body = req
                    .headers
                    .get("content-length")
                    .is_some_and(|cl| cl.trim() != "0")
                    || req.headers.contains_key("transfer-encoding");
                if has_wire_body {
                    return None;
                }
                &[][..]
            }
        };
        let actual_hash: [u8; 32] = Sha256::digest(body_bytes).into();
        let actual_hex = hex_lower_32(&actual_hash);
        if !gossip::ct_eq(content_sha_lower.as_bytes(), actual_hex.as_bytes()) {
            return None;
        }
        content_sha_lower
    } else {
        // Unambiguous empty digest when `requireBodySha256: false` and header is omitted,
        // independent of unrelated WAF body buffering.
        EMPTY_BODY_SHA256.to_owned()
    };
    let uri = match raw_uri {
        Some(u) if !u.is_empty() => std::borrow::Cow::Borrowed(u),
        _ if !req.query.is_empty() => {
            std::borrow::Cow::Owned(format!("{}?{}", req.path, req.query))
        }
        _ => std::borrow::Cow::Borrowed(req.path.as_str()),
    };
    let canonical = kya_canonical_string(
        &req.method,
        &host_lower,
        uri.as_ref(),
        key_id,
        principal,
        scope,
        ts,
        nonce,
        &canonical_body_sha,
    );
    let expected = gossip::hmac_sha256_any_key(&key.secret, canonical.as_bytes());
    let expected_hex = hex_lower_32(&expected);
    if !gossip::ct_eq(
        sig_hex.to_ascii_lowercase().as_bytes(),
        expected_hex.as_bytes(),
    ) {
        return None;
    }
    if let Some(cache) = nonces {
        let ttl = Duration::from_secs(kya.max_skew_secs.saturating_mul(2).max(120));
        if !cache.consume(key_id, nonce, ttl, now) {
            return None;
        }
    }
    Some(KyaVerified {
        key_id: key_id.to_owned(),
        principal: principal.to_owned(),
        scope: scope.to_owned(),
    })
}
