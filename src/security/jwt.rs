use super::monotonic_ns;
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{AlgorithmParameters, Jwk},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    io::Read,
    sync::{
        Arc, OnceLock, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

const JWT_CACHE_SHARDS: usize = 16;
const DEFAULT_JWT_CACHE_CAPACITY: usize = 4096;
const TLS_JWT_CACHE_CAP: usize = 4;

fn jwt_cache_shard_cap() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_JWT_CACHE_CAPACITY",
            DEFAULT_JWT_CACHE_CAPACITY,
            256,
            1_048_576,
        )
        .div_ceil(JWT_CACHE_SHARDS)
        .max(16)
    })
}

fn jwks_refresh_interval_ns() -> u64 {
    static NS: OnceLock<u64> = OnceLock::new();
    *NS.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_JWKS_REFRESH_SECS", 30u64, 5, 3600)
            .saturating_mul(1_000_000_000)
    })
}

fn jwks_fetch_timeout() -> std::time::Duration {
    static TIMEOUT: OnceLock<std::time::Duration> = OnceLock::new();
    *TIMEOUT.get_or_init(|| {
        std::time::Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_JWKS_FETCH_TIMEOUT_SECS",
            5u64,
            1,
            60,
        ))
    })
}

fn jwks_max_keys() -> usize {
    static MAX: OnceLock<usize> = OnceLock::new();
    *MAX.get_or_init(|| crate::runtime::env_parse_clamped("RGNIX_JWKS_MAX_KEYS", 64usize, 16, 1024))
}

pub const DEFAULT_JWKS_MAX_STALE_SECS: u64 = 3600;
const MIN_JWKS_MAX_STALE_SECS: u64 = 60;
const MAX_JWKS_MAX_STALE_SECS: u64 = 86_400;

pub const DEFAULT_MAX_JWT_CLAIMS: usize = 256;
const MAX_JWT_CLAIMS_CEILING: usize = 2048;

pub const DEFAULT_MAX_JWT_CLAIM_VALUE_BYTES: usize = 16 * 1024;
const MIN_JWT_CLAIM_VALUE_BYTES: usize = 64;
const MAX_JWT_CLAIM_VALUE_BYTES_CEILING: usize = 64 * 1024;

pub const DEFAULT_JWT_LEEWAY_SECS: u64 = 5;
const MAX_JWT_LEEWAY_SECS: u64 = 300;

fn is_single_supported_algorithm(alg: &str) -> bool {
    matches!(
        alg,
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "EdDSA"
    )
}

pub fn is_supported_algorithm(alg: &str) -> bool {
    let mut count = 0usize;
    for part in alg.split(',').map(str::trim) {
        if !is_single_supported_algorithm(part) {
            return false;
        }
        count += 1;
        if count > 9 {
            return false;
        }
    }
    count > 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JwtLimits {
    pub max_stale_secs: u64,
    pub max_claims: usize,
    pub max_claim_value_bytes: usize,
    pub leeway_secs: u64,
}

impl Default for JwtLimits {
    fn default() -> Self {
        Self {
            max_stale_secs: DEFAULT_JWKS_MAX_STALE_SECS,
            max_claims: DEFAULT_MAX_JWT_CLAIMS,
            max_claim_value_bytes: DEFAULT_MAX_JWT_CLAIM_VALUE_BYTES,
            leeway_secs: DEFAULT_JWT_LEEWAY_SECS,
        }
    }
}

impl JwtLimits {
    pub fn from_env() -> Self {
        Self {
            max_stale_secs: crate::runtime::env_parse_clamped(
                "RGNIX_JWKS_MAX_STALE_SECS",
                DEFAULT_JWKS_MAX_STALE_SECS,
                MIN_JWKS_MAX_STALE_SECS,
                MAX_JWKS_MAX_STALE_SECS,
            ),
            max_claims: crate::runtime::env_parse_clamped(
                "RGNIX_JWT_MAX_CLAIMS",
                DEFAULT_MAX_JWT_CLAIMS,
                1,
                MAX_JWT_CLAIMS_CEILING,
            ),
            max_claim_value_bytes: crate::runtime::env_parse_clamped(
                "RGNIX_JWT_MAX_CLAIM_VALUE_BYTES",
                DEFAULT_MAX_JWT_CLAIM_VALUE_BYTES,
                MIN_JWT_CLAIM_VALUE_BYTES,
                MAX_JWT_CLAIM_VALUE_BYTES_CEILING,
            ),
            leeway_secs: crate::runtime::env_parse_clamped(
                "RGNIX_JWT_LEEWAY_SECS",
                DEFAULT_JWT_LEEWAY_SECS,
                0,
                MAX_JWT_LEEWAY_SECS,
            ),
        }
    }

    fn normalized(self) -> Self {
        Self {
            max_stale_secs: self
                .max_stale_secs
                .clamp(MIN_JWKS_MAX_STALE_SECS, MAX_JWKS_MAX_STALE_SECS),
            max_claims: self.max_claims.clamp(1, MAX_JWT_CLAIMS_CEILING),
            max_claim_value_bytes: self
                .max_claim_value_bytes
                .clamp(MIN_JWT_CLAIM_VALUE_BYTES, MAX_JWT_CLAIM_VALUE_BYTES_CEILING),
            leeway_secs: self.leeway_secs.min(MAX_JWT_LEEWAY_SECS),
        }
    }

    fn max_token_bytes(self) -> usize {
        self.max_claim_value_bytes
            .saturating_mul(2)
            .clamp(32 * 1024, 128 * 1024)
    }
}

static NEXT_JWT_ID: AtomicU64 = AtomicU64::new(1);

struct CachedJwt {
    jwks_gen: u64,
    exp: i64,
    nbf: Option<i64>,
    claims: Arc<BTreeMap<String, String>>,
}

struct TlsJwtEntry {
    jwt_id: u64,
    jwks_gen: u64,
    exp: i64,
    nbf: Option<i64>,
    token: String,
    claims: Arc<BTreeMap<String, String>>,
}

thread_local! {
    static TLS_JWT_CACHE: RefCell<Vec<TlsJwtEntry>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn now_unix_secs() -> i64 {
    crate::controls::now_unix_secs()
}

fn parse_numeric_date_claim(val: &serde_json::Value, name: &str, round_up: bool) -> Result<i64> {
    if let Some(i) = val.as_i64() {
        ensure!(i >= 0, "JWT {name} claim must be non-negative");
        return Ok(i);
    }
    if let Some(u) = val.as_u64() {
        return i64::try_from(u).with_context(|| format!("JWT {name} claim out of range"));
    }
    if let Some(f) = val.as_f64() {
        ensure!(
            f.is_finite() && f >= 0.0 && f <= (i64::MAX as f64),
            "JWT {name} claim out of range"
        );
        let rounded = if round_up { f.ceil() } else { f.floor() };
        ensure!(
            rounded.is_finite() && rounded >= 0.0 && rounded <= (i64::MAX as f64),
            "JWT {name} claim out of range"
        );
        return Ok(rounded as i64);
    }
    anyhow::bail!("JWT {name} claim must be numeric")
}

#[derive(Clone, Debug, Serialize)]
pub struct Spec {
    pub source: String,
    pub issuer: String,
    pub audience: String,
    pub algorithm: String,
}
pub struct Jwt {
    id: u64,
    pub spec: Spec,
    ca_pem: Option<String>,
    ca_client: OnceLock<std::result::Result<crate::http_client::Client, String>>,
    digest: String,
    limits: JwtLimits,
    max_token_bytes: usize,
    keys: ArcSwap<Keys>,
    jwks_generation: AtomicU64,
    verified_cache: [RwLock<HashMap<[u8; 32], CachedJwt>>; JWT_CACHE_SHARDS],
    next_refresh_ns: AtomicU64,
    last_refreshed_ns: AtomicU64,
}
struct Keys {
    validations: HashMap<Algorithm, Validation>,
    keys: BTreeMap<String, (DecodingKey, Vec<Algorithm>)>,
}
impl std::fmt::Debug for Jwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwt")
            .field("spec", &self.spec)
            .finish_non_exhaustive()
    }
}
impl Serialize for Jwt {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serde_json::json!({"spec":self.spec,"sha256":self.digest}).serialize(serializer)
    }
}
impl Jwt {
    pub fn load(spec: Spec) -> Result<Arc<Self>> {
        Self::load_with_ca(spec, None)
    }

    pub fn load_with_ca(spec: Spec, ca_pem: Option<String>) -> Result<Arc<Self>> {
        let bytes = if spec.source.starts_with("https://") {
            let url = url::Url::parse(&spec.source)?;
            ensure!(
                url.username().is_empty() && url.password().is_none() && url.fragment().is_none(),
                "JWKS URL cannot contain credentials or fragments"
            );
            let source_url = spec.source.clone();
            let ca_clone = ca_pem.clone();
            let fetch = move || -> Result<Vec<u8>> {
                crate::tls_policy::init_crypto_provider();
                let mut builder = crate::http_client::blocking::Client::builder()
                    .redirect(crate::http_client::redirect::Policy::none())
                    .timeout(jwks_fetch_timeout());
                if let Some(pem) = &ca_clone {
                    for cert in crate::http_client::Certificate::from_pem_bundle(pem.as_bytes())? {
                        builder = builder.add_root_certificate(cert);
                    }
                }
                let client = builder.build()?;
                let mut response = client.get(&source_url).send()?.error_for_status()?;
                let mut bytes = Vec::new();
                std::io::Read::take(&mut response, 1024 * 1024 + 1).read_to_end(&mut bytes)?;
                Ok(bytes)
            };
            // Dropping crate::http_client::blocking::Client inside a Tokio runtime context
            // (including spawn_blocking during SIGHUP reload) panics; isolate it
            // on a dedicated OS thread when a Tokio runtime is entered.
            if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::Builder::new()
                    .name("rgnix-jwks-load".into())
                    .spawn(fetch)?
                    .join()
                    .map_err(|_| anyhow::anyhow!("JWKS fetch thread panicked"))??
            } else {
                fetch()?
            }
        } else {
            ensure!(!spec.source.contains("://"), "remote JWKS requires HTTPS");
            let file = std::fs::File::open(&spec.source)?;
            let mut bytes = Vec::new();
            std::io::Read::take(file, 1024 * 1024 + 1).read_to_end(&mut bytes)?;
            bytes
        };
        Self::from_bytes_with_options(spec, &bytes, JwtLimits::from_env(), ca_pem)
    }
    pub fn from_bytes(spec: Spec, bytes: &[u8]) -> Result<Arc<Self>> {
        Self::from_bytes_with_options(spec, bytes, JwtLimits::from_env(), None)
    }
    pub fn from_bytes_with_limits(
        spec: Spec,
        bytes: &[u8],
        limits: JwtLimits,
    ) -> Result<Arc<Self>> {
        Self::from_bytes_with_options(spec, bytes, limits, None)
    }
    fn from_bytes_with_options(
        spec: Spec,
        bytes: &[u8],
        limits: JwtLimits,
        ca_pem: Option<String>,
    ) -> Result<Arc<Self>> {
        let limits = limits.normalized();
        let keys = Keys::parse(&spec, bytes, limits.leeway_secs)?;
        let now_ns = monotonic_ns();
        use sha2::Digest;
        Ok(Arc::new(Self {
            id: NEXT_JWT_ID.fetch_add(1, Ordering::Relaxed),
            spec,
            ca_pem,
            ca_client: OnceLock::new(),
            digest: format!("{:x}", sha2::Sha256::digest(bytes)),
            max_token_bytes: limits.max_token_bytes(),
            limits,
            keys: ArcSwap::from_pointee(keys),
            jwks_generation: AtomicU64::new(1),
            verified_cache: std::array::from_fn(|_| RwLock::new(HashMap::new())),
            next_refresh_ns: AtomicU64::new(now_ns.saturating_add(jwks_refresh_interval_ns())),
            last_refreshed_ns: AtomicU64::new(now_ns),
        }))
    }
    pub fn verify(&self, token: &str) -> Result<BTreeMap<String, String>> {
        self.verify_arc(token).map(|claims| (*claims).clone())
    }

    pub fn verify_arc(&self, token: &str) -> Result<Arc<BTreeMap<String, String>>> {
        self.verify_arc_at(token, monotonic_ns())
    }

    #[cfg(test)]
    pub(crate) fn verify_arc_at_for_test(
        &self,
        token: &str,
        now_ns: u64,
    ) -> Result<Arc<BTreeMap<String, String>>> {
        self.verify_arc_at(token, now_ns)
    }

    #[cfg(test)]
    pub(crate) fn bump_jwks_generation_for_test(&self) {
        self.jwks_generation.fetch_add(1, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(crate) fn last_refreshed_ns_for_test(&self) -> u64 {
        self.last_refreshed_ns.load(Ordering::Acquire)
    }

    fn verify_arc_at(&self, token: &str, now_ns: u64) -> Result<Arc<BTreeMap<String, String>>> {
        ensure!(
            token.len() <= self.max_token_bytes,
            "JWT exceeds {} bytes",
            self.max_token_bytes
        );
        if self.spec.source.starts_with("https://") {
            let last_ns = self.last_refreshed_ns.load(Ordering::Acquire);
            let max_stale_ns = self.limits.max_stale_secs.saturating_mul(1_000_000_000);
            ensure!(
                now_ns.saturating_sub(last_ns) <= max_stale_ns,
                "JWKS is stale"
            );
        }
        let jwks_gen = self.jwks_generation.load(Ordering::Acquire);
        let now = now_unix_secs();
        // L1 thread-local exact-token cache: skips SHA-256 and cross-core lock contention
        // on hot valid Bearer tokens while respecting jwks_gen, exp, nbf, and staleness.
        let tls_hit = TLS_JWT_CACHE.with(|cell| {
            let mut entries = cell.borrow_mut();
            if let Some(pos) = entries
                .iter()
                .position(|e| e.jwt_id == self.id && e.token == token)
            {
                let e = &entries[pos];
                if e.jwks_gen == jwks_gen && now < e.exp && e.nbf.is_none_or(|n| now >= n) {
                    let claims = Arc::clone(&e.claims);
                    if pos > 0 {
                        entries.swap(0, pos);
                    }
                    return Some(claims);
                }
                entries.swap_remove(pos);
            }
            None
        });
        if let Some(claims) = tls_hit {
            return Ok(claims);
        }
        // L2 sharded verified-token cache (RwLock allows concurrent readers across workers).
        use sha2::Digest;
        let token_hash: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
        let shard = (token_hash[0] as usize) & (JWT_CACHE_SHARDS - 1);
        let l2_hit = self.verified_cache[shard]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&token_hash)
            .filter(|c| c.jwks_gen == jwks_gen && now < c.exp && c.nbf.is_none_or(|n| now >= n))
            .map(|c| (c.exp, c.nbf, Arc::clone(&c.claims)));
        if let Some((exp, nbf, claims)) = l2_hit {
            Self::insert_tls(self.id, jwks_gen, exp, nbf, token, &claims);
            return Ok(claims);
        }
        let header = decode_header(token)?;
        let keys = self.keys.load();
        let validation = keys
            .validations
            .get(&header.alg)
            .context("JWT algorithm mismatch")?;
        let (key, key_algs) = header
            .kid
            .as_ref()
            .and_then(|kid| keys.keys.get(kid))
            .or_else(|| {
                if header.kid.is_none() && keys.keys.len() == 1 {
                    keys.keys.values().next()
                } else {
                    None
                }
            })
            .context("unknown JWT key")?;
        ensure!(key_algs.contains(&header.alg), "JWT key algorithm mismatch");
        let decoded = decode::<BTreeMap<String, serde_json::Value>>(token, key, validation)?;
        ensure!(
            decoded.claims.len() <= self.limits.max_claims,
            "too many JWT claims"
        );
        let exp = parse_numeric_date_claim(
            decoded.claims.get("exp").context("missing JWT exp claim")?,
            "exp",
            false,
        )?;
        let nbf = match decoded.claims.get("nbf") {
            Some(v) => Some(parse_numeric_date_claim(v, "nbf", true)?),
            None => None,
        };
        let mut claims = BTreeMap::new();
        for (key, value) in decoded.claims {
            let value = match value {
                serde_json::Value::String(s) => s,
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                    serde_json::to_string(&value)?
                }
                serde_json::Value::Null => continue,
            };
            ensure!(
                key.len() <= 128 && value.len() <= self.limits.max_claim_value_bytes,
                "JWT claim too large"
            );
            claims.insert(key, value);
        }
        let claims = Arc::new(claims);
        if now < exp && nbf.is_none_or(|n| now >= n) {
            Self::insert_tls(self.id, jwks_gen, exp, nbf, token, &claims);
            let mut cache = self.verified_cache[shard]
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let shard_cap = jwt_cache_shard_cap();
            if cache.len() >= shard_cap {
                cache.retain(|_, v| v.jwks_gen == jwks_gen && now < v.exp);
                if cache.len() >= shard_cap {
                    // Evict earliest-expiring quarter instead of clearing the entire shard.
                    let drop_n = (shard_cap / 4).max(1);
                    let mut by_exp: Vec<([u8; 32], i64)> =
                        cache.iter().map(|(k, v)| (*k, v.exp)).collect();
                    by_exp.sort_unstable_by_key(|(_, e)| *e);
                    for (k, _) in by_exp.into_iter().take(drop_n) {
                        cache.remove(&k);
                    }
                }
            }
            cache.insert(
                token_hash,
                CachedJwt {
                    jwks_gen,
                    exp,
                    nbf,
                    claims: Arc::clone(&claims),
                },
            );
        }
        Ok(claims)
    }

    #[inline]
    fn insert_tls(
        jwt_id: u64,
        jwks_gen: u64,
        exp: i64,
        nbf: Option<i64>,
        token: &str,
        claims: &Arc<BTreeMap<String, String>>,
    ) {
        TLS_JWT_CACHE.with(|cell| {
            let mut entries = cell.borrow_mut();
            if entries.len() >= TLS_JWT_CACHE_CAP {
                entries.pop();
            }
            entries.insert(
                0,
                TlsJwtEntry {
                    jwt_id,
                    jwks_gen,
                    exp,
                    nbf,
                    token: token.to_owned(),
                    claims: Arc::clone(claims),
                },
            );
        });
    }
    pub async fn refresh(&self) {
        if !self.spec.source.starts_with("https://") {
            return;
        }
        let now_ns = monotonic_ns();
        let next_ns = self.next_refresh_ns.load(Ordering::Acquire);
        if now_ns < next_ns
            || self
                .next_refresh_ns
                .compare_exchange(
                    next_ns,
                    now_ns.saturating_add(jwks_refresh_interval_ns()),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        {
            return;
        }
        let result = async {
            let client = if let Some(pem) = &self.ca_pem {
                self.ca_client
                    .get_or_init(|| {
                        crate::tls_policy::init_crypto_provider();
                        let mut builder = crate::http_client::Client::builder()
                            .redirect(crate::http_client::redirect::Policy::none())
                            .timeout(jwks_fetch_timeout());
                        let certs =
                            crate::http_client::Certificate::from_pem_bundle(pem.as_bytes())
                                .map_err(|e| e.to_string())?;
                        for cert in certs {
                            builder = builder.add_root_certificate(cert);
                        }
                        builder.build().map_err(|e| e.to_string())
                    })
                    .as_ref()
                    .map_err(|e| anyhow::anyhow!("build JWKS custom-CA HTTP client: {e}"))?
                    .clone()
            } else {
                static JWKS_CLIENT: OnceLock<
                    std::result::Result<crate::http_client::Client, String>,
                > = OnceLock::new();
                JWKS_CLIENT
                    .get_or_init(|| {
                        crate::tls_policy::init_crypto_provider();
                        crate::http_client::Client::builder()
                            .redirect(crate::http_client::redirect::Policy::none())
                            .timeout(jwks_fetch_timeout())
                            .build()
                            .map_err(|e| e.to_string())
                    })
                    .as_ref()
                    .map_err(|e| anyhow::anyhow!("build JWKS HTTP client: {e}"))?
                    .clone()
            };
            let mut response = client
                .get(&self.spec.source)
                .send()
                .await?
                .error_for_status()?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                ensure!(
                    bytes.len() + chunk.len() <= 1024 * 1024,
                    "JWKS exceeds 1 MiB"
                );
                bytes.extend_from_slice(&chunk);
            }
            Keys::parse(&self.spec, &bytes, self.limits.leeway_secs)
        }
        .await;
        match result {
            Ok(keys) => {
                self.keys.store(Arc::new(keys));
                self.jwks_generation.fetch_add(1, Ordering::Release);
                self.last_refreshed_ns
                    .store(monotonic_ns(), Ordering::Release);
            }
            Err(error) => {
                log::warn!(
                    "JWKS refresh failed; cached keys remain valid up to {}s: {error}",
                    self.limits.max_stale_secs
                )
            }
        }
    }
}
impl Keys {
    fn parse(spec: &Spec, bytes: &[u8], leeway_secs: u64) -> Result<Self> {
        ensure!(bytes.len() <= 1024 * 1024, "JWKS exceeds 1 MiB");
        ensure!(
            !spec.issuer.is_empty() && spec.issuer.len() <= 1024,
            "JWT requires bounded issuer"
        );
        let audiences: Vec<&str> = spec.audience.split(',').map(str::trim).collect();
        ensure!(
            !audiences.is_empty()
                && audiences.len() <= 16
                && audiences.iter().all(|a| !a.is_empty() && a.len() <= 1024),
            "JWT requires 1..=16 bounded non-empty audiences"
        );
        let mut alg_names: Vec<&str> = Vec::new();
        let mut algorithms: Vec<Algorithm> = Vec::new();
        for raw_alg in spec.algorithm.split(',').map(str::trim) {
            let alg = match raw_alg {
                "RS256" => Algorithm::RS256,
                "RS384" => Algorithm::RS384,
                "RS512" => Algorithm::RS512,
                "PS256" => Algorithm::PS256,
                "PS384" => Algorithm::PS384,
                "PS512" => Algorithm::PS512,
                "ES256" => Algorithm::ES256,
                "ES384" => Algorithm::ES384,
                "EdDSA" => Algorithm::EdDSA,
                _ => anyhow::bail!(
                    "JWT algorithm must be RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, or EdDSA"
                ),
            };
            if !algorithms.contains(&alg) {
                alg_names.push(raw_alg);
                algorithms.push(alg);
            }
        }
        ensure!(
            !algorithms.is_empty(),
            "JWT requires at least one algorithm"
        );
        let mut validations = HashMap::with_capacity(algorithms.len());
        for &alg in &algorithms {
            let mut validation = Validation::new(alg);
            validation.set_issuer(&[&spec.issuer]);
            validation.set_audience(&audiences);
            validation.set_required_spec_claims(&["exp", "iss", "aud"]);
            validation.validate_nbf = true;
            validation.leeway = leeway_secs;
            validations.insert(alg, validation);
        }
        #[derive(Deserialize)]
        struct RawJwkSet {
            keys: Vec<serde_json::Value>,
        }
        let set: RawJwkSet = serde_json::from_slice(bytes)?;
        let max_keys = jwks_max_keys();
        ensure!(
            !set.keys.is_empty() && set.keys.len() <= max_keys.saturating_mul(4),
            "JWKS key array is empty or exceeds ceiling"
        );
        let mut keys = BTreeMap::new();
        for raw_key in set.keys {
            // Deserialize each JWK individually so modern IdPs publishing encryption keys
            // (e.g. RSA-OAEP-256 / ECDH-ES) or unsupported curves (P-521 / secp256k1)
            // alongside valid signing keys do not break the entire JWKS load.
            let Ok(key) = serde_json::from_value::<Jwk>(raw_key) else {
                continue;
            };
            if key
                .common
                .public_key_use
                .as_ref()
                .is_some_and(|v| *v != jsonwebtoken::jwk::PublicKeyUse::Signature)
            {
                continue;
            }
            if key
                .common
                .key_operations
                .as_ref()
                .is_some_and(|ops| !ops.contains(&jsonwebtoken::jwk::KeyOperations::Verify))
            {
                continue;
            }
            let declared_alg = key.common.key_algorithm.map(|d| d.to_string());
            if let Some(ref declared_str) = declared_alg
                && !alg_names.iter().any(|a| *a == declared_str)
            {
                // Skip keys in a multi-algorithm JWKS published for other algorithms
                // instead of failing the entire key set.
                continue;
            }
            let key_algs: Vec<Algorithm> = algorithms
                .iter()
                .zip(alg_names.iter())
                .filter(|(algorithm, alg_name)| {
                    if let Some(ref declared_str) = declared_alg
                        && declared_str != *alg_name
                    {
                        return false;
                    }
                    match &key.algorithm {
                        AlgorithmParameters::RSA(rsa) => {
                            matches!(
                                algorithm,
                                Algorithm::RS256
                                    | Algorithm::RS384
                                    | Algorithm::RS512
                                    | Algorithm::PS256
                                    | Algorithm::PS384
                                    | Algorithm::PS512
                            ) && rsa.n.len() >= 342
                                && rsa.n.len() <= 1368
                        }
                        AlgorithmParameters::EllipticCurve(ec) => {
                            (**algorithm == Algorithm::ES256
                                && ec.curve == jsonwebtoken::jwk::EllipticCurve::P256)
                                || (**algorithm == Algorithm::ES384
                                    && ec.curve == jsonwebtoken::jwk::EllipticCurve::P384)
                        }
                        AlgorithmParameters::OctetKeyPair(okp) => {
                            **algorithm == Algorithm::EdDSA
                                && okp.curve == jsonwebtoken::jwk::EllipticCurve::Ed25519
                        }
                        _ => false,
                    }
                })
                .map(|(&alg, _)| alg)
                .collect();
            if key_algs.is_empty() {
                continue;
            }
            ensure!(
                keys.len() < max_keys,
                "JWKS exceeds maximum of {max_keys} compatible signing keys"
            );
            let id = key.common.key_id.clone().unwrap_or_default();
            ensure!(
                id.len() <= 256 && !keys.contains_key(&id),
                "duplicate or oversized JWKS kid"
            );
            keys.insert(id, (DecodingKey::from_jwk(&key)?, key_algs));
        }
        ensure!(!keys.is_empty(), "JWKS has no usable signing keys");
        Ok(Self { validations, keys })
    }
}

#[cfg(test)]
pub(crate) fn test_rsa_jwks() -> (jsonwebtoken::EncodingKey, serde_json::Value, Vec<u8>) {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let enc_key =
        jsonwebtoken::EncodingKey::from_rsa_pem(&rsa.private_key_to_pem().unwrap()).unwrap();
    let b64 = |b: &[u8]| {
        openssl::base64::encode_block(b)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_owned()
    };
    let key_obj = serde_json::json!({
        "kty": "RSA",
        "kid": "k1",
        "alg": "RS256",
        "n": b64(&rsa.n().to_vec()),
        "e": b64(&rsa.e().to_vec()),
    });
    let bytes = serde_json::to_vec(&serde_json::json!({ "keys": [&key_obj] })).unwrap();
    (enc_key, key_obj, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_tls_cache_isolates_distinct_instances_and_respects_jwks_generation() {
        let (enc_key, _, jwks_bytes) = test_rsa_jwks();
        let make_spec = |aud: &str| Spec {
            source: "inline.json".into(),
            issuer: "https://iss.test".into(),
            audience: aud.into(),
            algorithm: "RS256".into(),
        };
        let jwt_a = Jwt::from_bytes(make_spec("aud-a"), &jwks_bytes).unwrap();
        let jwt_b = Jwt::from_bytes(make_spec("aud-b"), &jwks_bytes).unwrap();
        let exp = now_unix_secs() + 300;
        let mut hdr = jsonwebtoken::Header::new(Algorithm::RS256);
        hdr.kid = Some("k1".into());
        let tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://iss.test",
                "aud": "aud-a",
                "sub": "user-1",
                "exp": exp,
            }),
            &enc_key,
        )
        .unwrap();

        // First call populates L2 & TLS L1; second call hits TLS L1 via `verify_arc`.
        let c1 = jwt_a.verify_arc(&tok).unwrap();
        let c2 = jwt_a.verify_arc(&tok).unwrap();
        assert!(Arc::ptr_eq(&c1, &c2));
        assert_eq!(c1.get("sub").map(String::as_str), Some("user-1"));

        // Distinct Jwt instance with different audience MUST NOT hit jwt_a's TLS L1 cache.
        assert!(jwt_b.verify_arc(&tok).is_err());

        // Bumping jwks_generation invalidates TLS L1 cache entry cleanly.
        jwt_a.jwks_generation.fetch_add(1, Ordering::AcqRel);
        let c3 = jwt_a.verify_arc(&tok).unwrap();
        assert_eq!(c3.get("sub").map(String::as_str), Some("user-1"));
    }

    #[test]
    fn jwt_raised_claim_defaults_leeway_and_configurable_jwks_stale_ttl() {
        let (enc_key, _, jwks_bytes) = test_rsa_jwks();
        let mut hdr = jsonwebtoken::Header::new(Algorithm::RS256);
        hdr.kid = Some("k1".into());
        let spec = Spec {
            source: "https://idp.example.test/.well-known/jwks.json".into(),
            issuer: "https://idp.example.test".into(),
            audience: "api".into(),
            algorithm: "RS256".into(),
        };

        // Default limits support up to 256 claims and 16 KiB claim values (e.g., large OAuth scopes).
        let jwt_default =
            Jwt::from_bytes_with_limits(spec.clone(), &jwks_bytes, JwtLimits::default()).unwrap();
        let mut payload = serde_json::Map::new();
        payload.insert("iss".into(), serde_json::json!("https://idp.example.test"));
        payload.insert("aud".into(), serde_json::json!("api"));
        payload.insert("exp".into(), serde_json::json!(now_unix_secs() + 300));
        payload.insert("scope".into(), serde_json::json!("a ".repeat(6000))); // 12 KiB > old 1 KiB
        for i in 0..120 {
            payload.insert(format!("c{i}"), serde_json::json!(format!("v{i}")));
        }
        let big_tok =
            jsonwebtoken::encode(&hdr, &serde_json::Value::Object(payload), &enc_key).unwrap();
        let claims = jwt_default.verify_arc(&big_tok).unwrap();
        assert_eq!(claims.get("scope").map(String::len), Some(12_000));
        assert_eq!(claims.get("c119").map(String::as_str), Some("v119"));

        // Configurable leeway accepts a slightly expired token within leeway and rejects outside it.
        let expired_20s = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://idp.example.test",
                "aud": "api",
                "sub": "u-leeway",
                "exp": now_unix_secs() - 20,
            }),
            &enc_key,
        )
        .unwrap();
        assert!(jwt_default.verify_arc(&expired_20s).is_err());
        let jwt_leeway = Jwt::from_bytes_with_limits(
            spec.clone(),
            &jwks_bytes,
            JwtLimits {
                leeway_secs: 30,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            jwt_leeway
                .verify_arc(&expired_20s)
                .unwrap()
                .get("sub")
                .map(String::as_str),
            Some("u-leeway")
        );

        // Configurable max_stale_secs (default 3600s > old 300s) survives 10-minute IdP outages
        // and still fails closed once the configured stale window elapses.
        let fresh_tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://idp.example.test",
                "aud": "api",
                "sub": "u-stale",
                "exp": now_unix_secs() + 300,
            }),
            &enc_key,
        )
        .unwrap();
        let last_default = jwt_default.last_refreshed_ns.load(Ordering::Acquire);
        assert!(
            jwt_default
                .verify_arc_at(&fresh_tok, last_default.saturating_add(600_000_000_000))
                .is_ok()
        );
        assert!(
            jwt_default
                .verify_arc_at(&fresh_tok, last_default.saturating_add(3_601_000_000_000))
                .is_err()
        );
        let jwt_short_stale = Jwt::from_bytes_with_limits(
            spec,
            &jwks_bytes,
            JwtLimits {
                max_stale_secs: 60,
                ..Default::default()
            },
        )
        .unwrap();
        let last_short = jwt_short_stale.last_refreshed_ns.load(Ordering::Acquire);
        assert!(
            jwt_short_stale
                .verify_arc_at(&fresh_tok, last_short.saturating_add(30_000_000_000))
                .is_ok()
        );
        assert!(
            jwt_short_stale
                .verify_arc_at(&fresh_tok, last_short.saturating_add(120_000_000_000))
                .is_err()
        );
        assert_eq!(
            jwt_default.limits.max_stale_secs,
            DEFAULT_JWKS_MAX_STALE_SECS
        );
    }

    #[test]
    fn jwks_skips_unsupported_encryption_or_curve_keys_alongside_valid_signing_key() {
        let (enc_key, valid_rsa, _) = test_rsa_jwks();
        let mixed = serde_json::to_vec(&serde_json::json!({
            "keys": [
                {
                    "kty": "RSA",
                    "kid": "enc-1",
                    "use": "enc",
                    "alg": "RSA-OAEP-256",
                    "n": "AQAB",
                    "e": "AQAB"
                },
                {
                    "kty": "EC",
                    "kid": "secp-1",
                    "crv": "secp256k1",
                    "x": "AAAA",
                    "y": "BBBB"
                },
                valid_rsa
            ]
        }))
        .unwrap();
        let spec = Spec {
            source: "inline.json".into(),
            issuer: "https://idp.test".into(),
            audience: "api".into(),
            algorithm: "RS256".into(),
        };
        let jwt = Jwt::from_bytes(spec.clone(), &mixed).unwrap();
        let mut hdr = jsonwebtoken::Header::new(Algorithm::RS256);
        hdr.kid = Some("k1".into());
        let tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://idp.test",
                "aud": "api",
                "sub": "ok-user",
                "exp": now_unix_secs() + 300,
            }),
            &enc_key,
        )
        .unwrap();
        assert_eq!(
            jwt.verify_arc(&tok).unwrap().get("sub").map(String::as_str),
            Some("ok-user")
        );

        // JWKS with ONLY unsupported keys must still fail closed.
        let only_enc = serde_json::to_vec(&serde_json::json!({
            "keys": [{ "kty": "RSA", "kid": "enc-1", "use": "enc", "alg": "RSA-OAEP-256", "n": "AQAB", "e": "AQAB" }]
        }))
        .unwrap();
        assert!(Jwt::from_bytes(spec, &only_enc).is_err());
    }

    #[test]
    fn jwt_rejects_malformed_nbf_and_preserves_float_nbf_cache_bounds() {
        let (enc_key, _, jwks_bytes) = test_rsa_jwks();
        let spec = Spec {
            source: "inline.json".into(),
            issuer: "https://iss.test".into(),
            audience: "api".into(),
            algorithm: "RS256".into(),
        };
        let jwt = Jwt::from_bytes_with_limits(
            spec,
            &jwks_bytes,
            JwtLimits {
                leeway_secs: 10,
                ..Default::default()
            },
        )
        .unwrap();
        let mut hdr = jsonwebtoken::Header::new(Algorithm::RS256);
        hdr.kid = Some("k1".into());
        let now = now_unix_secs();
        let exp = now + 300;

        // 1. CVE-2026-25537: Non-numeric / malformed `nbf` claims must ALWAYS be rejected.
        for bad_nbf in [
            serde_json::json!("4102444800"),
            serde_json::json!("2099-01-01T00:00:00Z"),
            serde_json::json!(null),
            serde_json::json!(true),
            serde_json::json!(-5),
            serde_json::json!([now + 600]),
            serde_json::json!({"ts": now + 600}),
        ] {
            let tok = jsonwebtoken::encode(
                &hdr,
                &serde_json::json!({
                    "iss": "https://iss.test",
                    "aud": "api",
                    "sub": "bad-nbf-user",
                    "exp": exp,
                    "nbf": bad_nbf,
                }),
                &enc_key,
            )
            .unwrap();
            assert!(
                jwt.verify_arc(&tok).is_err(),
                "malformed nbf `{bad_nbf}` must be rejected"
            );
        }

        // 2. Future float `nbf` outside leeway must be rejected.
        let future_float_tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://iss.test",
                "aud": "api",
                "sub": "future-float",
                "exp": (exp as f64) + 0.5,
                "nbf": ((now + 120) as f64) + 0.5,
            }),
            &enc_key,
        )
        .unwrap();
        assert!(jwt.verify_arc(&future_float_tok).is_err());

        // 3. Past float `nbf` & float `exp` verify cleanly AND store non-None `nbf` in L2 cache.
        let past_nbf = (now - 10) as f64 + 0.25;
        let past_float_tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://iss.test",
                "aud": "api",
                "sub": "past-float",
                "exp": (exp as f64) + 0.75,
                "nbf": past_nbf,
            }),
            &enc_key,
        )
        .unwrap();
        let claims = jwt.verify_arc(&past_float_tok).unwrap();
        assert_eq!(claims.get("sub").map(String::as_str), Some("past-float"));
        use sha2::Digest;
        let tok_hash: [u8; 32] = sha2::Sha256::digest(past_float_tok.as_bytes()).into();
        let shard = (tok_hash[0] as usize) & (JWT_CACHE_SHARDS - 1);
        let cached_nbf = jwt.verified_cache[shard]
            .read()
            .unwrap()
            .get(&tok_hash)
            .and_then(|c| c.nbf);
        assert_eq!(
            cached_nbf,
            Some(now - 9),
            "float nbf must be preserved (rounded up) in cache, never None"
        );

        // 4. Slightly-future float `nbf` within leeway must NOT be cached prematurely with `nbf: None`.
        let leeway_float_tok = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://iss.test",
                "aud": "api",
                "sub": "leeway-float",
                "exp": exp,
                "nbf": ((now + 4) as f64) + 0.5,
            }),
            &enc_key,
        )
        .unwrap();
        assert!(jwt.verify_arc(&leeway_float_tok).is_ok());
        let lhash: [u8; 32] = sha2::Sha256::digest(leeway_float_tok.as_bytes()).into();
        let lshard = (lhash[0] as usize) & (JWT_CACHE_SHARDS - 1);
        assert!(
            jwt.verified_cache[lshard]
                .read()
                .unwrap()
                .get(&lhash)
                .is_none(),
            "token with future float nbf within leeway must not be cached prematurely"
        );
    }

    #[test]
    fn jwt_supports_rs384_rs512_ps256_es384_and_eddsa_algorithms() {
        for alg in [
            "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
        ] {
            assert!(is_supported_algorithm(alg), "expected {alg} supported");
        }
        assert!(!is_supported_algorithm("HS256"));
        assert!(!is_supported_algorithm("none"));

        // Full EdDSA (Ed25519) JWKS + JWT sign/verify roundtrip.
        let pkey = openssl::pkey::PKey::generate_ed25519().unwrap();
        let raw_pub = pkey.raw_public_key().unwrap();
        let pem_priv = pkey.private_key_to_pem_pkcs8().unwrap();
        let x_b64 = base64_url_no_pad(&raw_pub);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": "ed1",
                "use": "sig",
                "alg": "EdDSA",
                "x": x_b64,
            }]
        });
        let spec = Spec {
            source: "inline".into(),
            issuer: "https://ed.test".into(),
            audience: "edge-api".into(),
            algorithm: "EdDSA".into(),
        };
        let jwt = Jwt::from_bytes(spec, jwks.to_string().as_bytes()).unwrap();
        let now = now_unix_secs() as u64;
        let mut hdr = jsonwebtoken::Header::new(Algorithm::EdDSA);
        hdr.kid = Some("ed1".into());
        let enc_key = jsonwebtoken::EncodingKey::from_ed_pem(&pem_priv).unwrap();
        let token = jsonwebtoken::encode(
            &hdr,
            &serde_json::json!({
                "iss": "https://ed.test",
                "aud": "edge-api",
                "sub": "ed-user",
                "exp": now + 300,
            }),
            &enc_key,
        )
        .unwrap();
        let claims = jwt.verify_arc(&token).unwrap();
        assert_eq!(claims.get("sub").map(String::as_str), Some("ed-user"));
    }

    #[test]
    fn jwt_preserves_array_object_claims_and_supports_multi_audience_and_multi_algorithm() {
        let (rsa_enc, rsa_jwk, _) = test_rsa_jwks();
        let ed_pkey = openssl::pkey::PKey::generate_ed25519().unwrap();
        let ed_jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "ed-multi",
            "use": "sig",
            "alg": "EdDSA",
            "x": base64_url_no_pad(&ed_pkey.raw_public_key().unwrap()),
        });
        let jwks = serde_json::json!({ "keys": [rsa_jwk, ed_jwk] });
        let spec = Spec {
            source: "inline".into(),
            issuer: "https://idp.multi.test".into(),
            audience: "api-v1, api-v2".into(),
            algorithm: "RS256, EdDSA".into(),
        };
        let jwt = Jwt::from_bytes(spec, jwks.to_string().as_bytes()).unwrap();
        let exp = now_unix_secs() + 300;

        let mut h1 = jsonwebtoken::Header::new(Algorithm::RS256);
        h1.kid = Some("k1".into());
        let t1 = jsonwebtoken::encode(
            &h1,
            &serde_json::json!({
                "iss": "https://idp.multi.test",
                "aud": "api-v1",
                "sub": "alice",
                "roles": ["admin", "ops"],
                "realm_access": {"tier": "gold"},
                "exp": exp,
            }),
            &rsa_enc,
        )
        .unwrap();
        let c1 = jwt.verify_arc(&t1).unwrap();
        assert_eq!(
            c1.get("roles").map(String::as_str),
            Some(r#"["admin","ops"]"#)
        );
        assert_eq!(
            c1.get("realm_access").map(String::as_str),
            Some(r#"{"tier":"gold"}"#)
        );

        let mut h2 = jsonwebtoken::Header::new(Algorithm::EdDSA);
        h2.kid = Some("ed-multi".into());
        let ed_enc =
            jsonwebtoken::EncodingKey::from_ed_pem(&ed_pkey.private_key_to_pem_pkcs8().unwrap())
                .unwrap();
        let t2 = jsonwebtoken::encode(
            &h2,
            &serde_json::json!({
                "iss": "https://idp.multi.test",
                "aud": "api-v2",
                "sub": "bob",
                "exp": exp,
            }),
            &ed_enc,
        )
        .unwrap();
        let c2 = jwt.verify_arc(&t2).unwrap();
        assert_eq!(c2.get("sub").map(String::as_str), Some("bob"));
    }

    fn base64_url_no_pad(bytes: &[u8]) -> String {
        const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        let mut i = 0;
        while i + 3 <= bytes.len() {
            let n =
                ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(TBL[((n >> 6) & 63) as usize] as char);
            out.push(TBL[(n & 63) as usize] as char);
            i += 3;
        }
        let rem = bytes.len() - i;
        if rem == 1 {
            let n = (bytes[i] as u32) << 16;
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
        } else if rem == 2 {
            let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
            out.push(TBL[((n >> 18) & 63) as usize] as char);
            out.push(TBL[((n >> 12) & 63) as usize] as char);
            out.push(TBL[((n >> 6) & 63) as usize] as char);
        }
        out
    }
}
